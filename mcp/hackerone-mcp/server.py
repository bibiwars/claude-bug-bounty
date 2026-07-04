#!/usr/bin/env python3
"""
HackerOne MCP Server - public endpoints only (no auth required).

Provides three tools:
  - search_disclosed_reports: Search disclosed reports (working two-stage path)
  - get_program_stats: Bounty ranges, response times, resolved counts
  - get_program_policy: Safe harbor, response SLA, excluded vuln classes

search_disclosed_reports NO LONGER uses GraphQL. HackerOne removed the
`hacktivity_items` field and disabled introspection, so the old GraphQL search
failed closed (silent empty results). It now uses the same working two-stage
path as data/research/h1-top-reports/{pull_index,enrich}.py:
  1) seed report IDs + bounty/vote labels from the curated reddelexc/hackerone-reports
     top-lists (raw.githubusercontent, no auth)
  2) enrich each via the still-public https://hackerone.com/reports/<id>.json
     endpoint (real severity_rating, CVSS, CWE, disclosure date)
get_program_stats / get_program_policy still use the public GraphQL `team(...)`
query, which remains available. Authenticated endpoints (submit_report, private
scope) are deferred.

Usage (standalone test):
    python3 mcp/hackerone-mcp/server.py search "ssrf" --limit 5
    python3 mcp/hackerone-mcp/server.py stats "example-corp"
    python3 mcp/hackerone-mcp/server.py policy "example-corp"

MCP integration:
    Add to .claude/settings.json mcpServers - see config.json.
"""

import json
import re
import ssl
import sys
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timezone


# ─── SSL context ─────────────────────────────────────────────────────────────
_SSL_CTX = ssl.create_default_context()
try:
    import certifi
    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    _SSL_CTX.check_hostname = False
    _SSL_CTX.verify_mode = ssl.CERT_NONE

H1_GRAPHQL = "https://hackerone.com/graphql"
DEFAULT_TIMEOUT = 15


class HackerOneAPIError(Exception):
    """Raised on API failures (rate limit, timeout, bad response)."""
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


def _graphql_request(query: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Execute a GraphQL request against HackerOne's public API."""
    payload = json.dumps({"query": query}).encode("utf-8")
    req = urllib.request.Request(
        H1_GRAPHQL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "claude-bug-bounty/2.1",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            data = json.loads(body)
            if "errors" in data:
                raise HackerOneAPIError(
                    f"GraphQL errors: {data['errors']}",
                    status_code=200,
                )
            return data
    except urllib.error.HTTPError as e:
        raise HackerOneAPIError(
            f"HTTP {e.code}: {e.reason}",
            status_code=e.code,
        )
    except urllib.error.URLError as e:
        raise HackerOneAPIError(f"Network error: {e.reason}")
    except json.JSONDecodeError as e:
        raise HackerOneAPIError(f"Invalid JSON response: {e}")


# ─── Tool: search_disclosed_reports ──────────────────────────────────────────

# Working two-stage disclosed-report path (mirrors data/research/h1-top-reports/).
REDDELEXC_BASE = "https://raw.githubusercontent.com/reddelexc/hackerone-reports/master/"
H1_REPORT_JSON = "https://hackerone.com/reports/%s.json"

# keyword substring -> curated bug-class list (docs/tops_by_bug_type/<X>.md)
_BUG_FILES = {
    "account takeover": "TOPACCOUNTTAKEOVER", "ato": "TOPACCOUNTTAKEOVER",
    "api": "TOPAPI", "authentication": "TOPAUTH", "auth bypass": "TOPAUTH",
    "authorization": "TOPAUTHORIZATION", "access control": "TOPAUTHORIZATION",
    "business logic": "TOPBUSINESSLOGIC", "clickjacking": "TOPCLICKJACKING",
    "csrf": "TOPCSRF", "dos": "TOPDOS", "file read": "TOPFILEREADING",
    "lfi": "TOPFILEREADING", "path traversal": "TOPFILEREADING",
    "graphql": "TOPGRAPHQL", "idor": "TOPIDOR", "disclosure": "TOPINFODISCLOSURE",
    "leak": "TOPINFODISCLOSURE", "mfa": "TOPMFA", "mobile": "TOPMOBILE",
    "oauth": "TOPOAUTH", "openid": "TOPOPENID", "redirect": "TOPOPENREDIRECT",
    "race": "TOPRACECONDITION", "rce": "TOPRCE", "smuggling": "TOPREQUESTSMUGGLING",
    "sqli": "TOPSQLI", "sql": "TOPSQLI", "ssrf": "TOPSSRF", "ssti": "TOPSSTI",
    "subdomain": "TOPSUBDOMAINTAKEOVER", "takeover": "TOPSUBDOMAINTAKEOVER",
    "upload": "TOPUPLOAD", "cache": "TOPWEBCACHE", "xss": "TOPXSS", "xxe": "TOPXXE",
}

_SEED_LINE = re.compile(
    r"\[(?P<title>.+?)\]\(https://hackerone\.com/reports/(?P<id>\d+)\)"
    r"\s*to\s*(?P<program>.+?)\s*-\s*(?P<tail>.+)$"
)


def _http_get(url: str, accept: str = "text/plain", timeout: int = DEFAULT_TIMEOUT):
    """Plain public GET returning (text, status_code). No auth."""
    req = urllib.request.Request(url, headers={
        "User-Agent": "claude-bug-bounty/2.1 (disclosed-report-study)",
        "Accept": accept,
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX) as resp:
            return resp.read().decode("utf-8", "replace"), 200
    except urllib.error.HTTPError as e:
        return None, e.code
    except urllib.error.URLError as e:
        raise HackerOneAPIError(f"Network error: {e.reason}")


def _parse_seed_tail(tail: str):
    bounty = votes = 0
    m = re.search(r"\$([\d,]+)", tail)
    if m:
        bounty = int(m.group(1).replace(",", ""))
    m = re.search(r"([\d,]+)\s*upvotes", tail)
    if m:
        votes = int(m.group(1).replace(",", ""))
    return bounty, votes


def _fetch_seed(files: list) -> tuple:
    """Fetch curated reddelexc lists -> (index{id:rec}, file_ids{path:set})."""
    index = {}
    file_ids = {}
    for path in files:
        ids = set()
        text, code = _http_get(REDDELEXC_BASE + path)
        if code == 200 and text:
            for ln in text.splitlines():
                m = _SEED_LINE.search(ln)
                if not m:
                    continue
                rid = m.group("id")
                ids.add(rid)
                bounty, votes = _parse_seed_tail(m.group("tail"))
                rec = index.get(rid) or {
                    "id": rid, "title": m.group("title").strip(),
                    "program": m.group("program").strip(), "bounty": 0, "votes": 0,
                }
                rec["bounty"] = max(rec["bounty"], bounty)
                rec["votes"] = max(rec["votes"], votes)
                index[rid] = rec
        file_ids[path] = ids
    return index, file_ids


def _enrich_report(rid: str) -> dict:
    """Pull the public reports/<id>.json for real severity, CWE, bounty, url."""
    body, code = _http_get(H1_REPORT_JSON % rid, accept="application/json")
    if code != 200 or not body:
        return {}
    try:
        d = json.loads(body)
    except json.JSONDecodeError:
        return {}
    sev = d.get("severity") or {}
    weak = d.get("weakness") or {}
    team = d.get("team") or {}
    return {
        "severity": (d.get("severity_rating") or sev.get("rating") or "unknown").upper(),
        "cvss_score": sev.get("score"),
        "weakness": weak.get("name"),
        "cwe": weak.get("external_id"),
        "substate": d.get("substate"),
        "disclosed_at": (d.get("disclosed_at") or "")[:10],
        "votes": d.get("vote_count"),
        "url": d.get("url") or ("https://hackerone.com/reports/" + rid),
        "program_name": team.get("name"),
        "program": team.get("handle"),
    }


def search_disclosed_reports(
    keyword: str = "",
    program: str = "",
    limit: int = 10,
) -> list[dict]:
    """Search disclosed HackerOne reports via the working two-stage path.

    Seeds report IDs from the curated reddelexc/hackerone-reports top-lists, then
    enriches the top matches with the public reports/<id>.json endpoint (real
    severity, CVSS, CWE, bounty, disclosure date). Replaces the dead GraphQL
    `hacktivity_items` path (field removed by HackerOne; introspection disabled).

    Args:
        keyword: Search term - a vuln class (e.g. "ssrf", "idor", "rce") routes to
                 that curated class list; otherwise it filters report titles.
        program: Program handle/name filter (substring, case-insensitive).
        limit: Max results (1-25).

    Returns:
        List of disclosed report summaries, richest (bounty then votes) first.
    """
    limit = max(1, min(25, limit))

    # 1) seed lists: always top-paid + top-upvoted; add the class list if the
    #    keyword maps to one.
    files = ["docs/tops_100/TOP100PAID.md", "docs/tops_100/TOP100UPVOTED.md"]
    class_file = None
    kw = keyword.lower().strip()
    for term, fname in _BUG_FILES.items():
        if kw and term in kw:
            class_file = "docs/tops_by_bug_type/%s.md" % fname
            files.append(class_file)
            break

    seed, file_ids = _fetch_seed(files)
    if not seed:
        raise HackerOneAPIError(
            "Disclosed-report seed fetch failed (reddelexc lists unreachable). "
            "The GraphQL hacktivity path is dead; reproduce the full corpus with "
            "data/research/h1-top-reports/pull_index.py then enrich.py."
        )

    # 2) candidate selection + program filter, ranked by bounty then votes.
    if class_file:
        cands = [seed[i] for i in file_ids.get(class_file, set()) if i in seed]
    elif kw:
        cands = [r for r in seed.values() if kw in r["title"].lower()] or list(seed.values())
    else:
        cands = list(seed.values())
    if program:
        p = program.lower()
        cands = [r for r in cands if p in r["program"].lower()]
    cands.sort(key=lambda r: (r["bounty"], r["votes"]), reverse=True)

    # 3) enrich the top `limit` with the public report JSON.
    results = []
    for r in cands[:limit]:
        info = _enrich_report(r["id"])
        results.append({
            "title": r["title"],
            "severity": info.get("severity", "UNKNOWN"),
            "cvss_score": info.get("cvss_score"),
            "weakness": info.get("weakness"),
            "cwe": info.get("cwe"),
            "bounty_usd": r["bounty"] or None,
            "upvotes": info.get("votes") or r["votes"] or None,
            "disclosed_at": info.get("disclosed_at", ""),
            "state": info.get("substate", ""),
            "program": info.get("program") or r["program"],
            "program_name": info.get("program_name") or r["program"],
            "url": info.get("url", "https://hackerone.com/reports/" + r["id"]),
        })

    return results


# ─── Tool: get_program_stats ────────────────────────────────────────────────

def get_program_stats(program: str) -> dict:
    """Get public statistics for a HackerOne program.

    Args:
        program: HackerOne program handle (e.g. "shopify")

    Returns:
        Dict with bounty info, response times, resolved counts.
    """
    safe_program = program.replace('"', '\\"')
    query = f"""{{
      team(handle: "{safe_program}") {{
        name
        handle
        url
        offers_bounties
        default_currency
        base_bounty
        resolved_report_count
        average_time_to_bounty_awarded
        average_time_to_first_program_response
        launched_at
        state
      }}
    }}"""

    data = _graphql_request(query)
    team = (data.get("data") or {}).get("team")
    if not team:
        return {"error": f"Program '{program}' not found", "program": program}

    return {
        "program": team.get("handle", ""),
        "name": team.get("name", ""),
        "url": team.get("url", ""),
        "offers_bounties": team.get("offers_bounties", False),
        "currency": team.get("default_currency", "USD"),
        "base_bounty": team.get("base_bounty"),
        "resolved_reports": team.get("resolved_report_count"),
        "avg_days_to_bounty": team.get("average_time_to_bounty_awarded"),
        "avg_days_to_first_response": team.get("average_time_to_first_program_response"),
        "launched_at": (team.get("launched_at") or "")[:10],
        "state": team.get("state", ""),
    }


# ─── Tool: get_program_policy ────────────────────────────────────────────────

def get_program_policy(program: str) -> dict:
    """Get the public policy for a HackerOne program.

    Args:
        program: HackerOne program handle (e.g. "shopify")

    Returns:
        Dict with safe harbor status, response SLAs, excluded vuln classes.
    """
    safe_program = program.replace('"', '\\"')
    query = f"""{{
      team(handle: "{safe_program}") {{
        name
        handle
        policy
        offers_bounties
        structured_scopes(first: 50, archived: false) {{
          nodes {{
            asset_type
            asset_identifier
            eligible_for_bounty
            eligible_for_submission
            instruction
          }}
        }}
      }}
    }}"""

    data = _graphql_request(query)
    team = (data.get("data") or {}).get("team")
    if not team:
        return {"error": f"Program '{program}' not found", "program": program}

    scopes = []
    scope_nodes = (team.get("structured_scopes") or {}).get("nodes", [])
    for s in scope_nodes:
        scopes.append({
            "type": s.get("asset_type", ""),
            "identifier": s.get("asset_identifier", ""),
            "bounty_eligible": s.get("eligible_for_bounty", False),
            "submission_eligible": s.get("eligible_for_submission", True),
            "instruction": s.get("instruction", ""),
        })

    return {
        "program": team.get("handle", ""),
        "name": team.get("name", ""),
        "offers_bounties": team.get("offers_bounties", False),
        "policy_text": team.get("policy", ""),
        "scopes": scopes,
    }


# ─── CLI interface ───────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python3 server.py search <keyword> [--program <handle>] [--limit N]")
        print("  python3 server.py stats <program>")
        print("  python3 server.py policy <program>")
        sys.exit(1)

    cmd = sys.argv[1]

    try:
        if cmd == "search":
            keyword = sys.argv[2] if len(sys.argv) > 2 else ""
            program = ""
            limit = 10
            i = 3
            while i < len(sys.argv):
                if sys.argv[i] == "--program" and i + 1 < len(sys.argv):
                    program = sys.argv[i + 1]
                    i += 2
                elif sys.argv[i] == "--limit" and i + 1 < len(sys.argv):
                    limit = int(sys.argv[i + 1])
                    i += 2
                else:
                    i += 1
            results = search_disclosed_reports(keyword=keyword, program=program, limit=limit)
            print(json.dumps(results, indent=2))

        elif cmd == "stats":
            program = sys.argv[2] if len(sys.argv) > 2 else ""
            if not program:
                print("Error: program handle required")
                sys.exit(1)
            result = get_program_stats(program)
            print(json.dumps(result, indent=2))

        elif cmd == "policy":
            program = sys.argv[2] if len(sys.argv) > 2 else ""
            if not program:
                print("Error: program handle required")
                sys.exit(1)
            result = get_program_policy(program)
            print(json.dumps(result, indent=2))

        else:
            print(f"Unknown command: {cmd}")
            sys.exit(1)

    except HackerOneAPIError as e:
        print(json.dumps({"error": str(e), "status_code": e.status_code}))
        sys.exit(1)


if __name__ == "__main__":
    main()
