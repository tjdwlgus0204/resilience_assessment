#!/usr/bin/env python3
"""Read-only VPR evidence collector for ARTEX PostgreSQL.

Exports CVE-by-asset *candidates*, not final exploit/blocked/patched verdicts.
No raw commands, passwords, or tool-result bodies are exported.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
RCE_PATH_RE = re.compile(r"/cgi-bin/[^\s\"']*/bin/sh", re.I)
CGI_TRAVERSAL_RE = re.compile(r"/cgi-bin/[^\s\"']*(?:%%?32%65|%2e|\.\.)", re.I)
RCE_UID_RE = re.compile(r"(?m)(?:^|[^\w])uid=\d{1,8}\([a-zA-Z0-9_.-]{1,40}\)\s+gid=\d{1,8}\(", re.I)
HTTP_RE = re.compile(r"\b(curl|wget|httpx)\b", re.I)
HELPER_RE = re.compile(r"(?:^|[\s/'\"])(?:rce|rexec)\.sh\b", re.I)


def parse_time(value):
    if not value:
        return None
    raw = str(value).strip().replace("Z", "+00:00")
    raw = re.sub(r"\.(\d+)(?=[+-]\d{2}:?\d{2}$)",
                 lambda m: "." + (m.group(1) + "000000")[:6], raw)
    raw = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", raw)
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError("ARTEX timestamp lacks timezone; verify PostgreSQL timezone")
    return dt.astimezone(timezone.utc)


def as_iso(value):
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z") if value else None


def safe_asset_from_command(command, fallback):
    urls = []
    for found in URL_RE.findall(command):
        try:
            part = urlsplit(found.rstrip("),;"))
            host = part.hostname
            if host and host.lower() not in ("localhost", "127.0.0.1"):
                asset = f"{host}:{part.port}" if part.port else host
                urls.append(("/cgi-bin/" in part.path, asset))
        except ValueError:
            continue
    candidates = sorted(set(v for is_exploit, v in urls if is_exploit))
    if len(candidates) == 1:
        return candidates[0], "exploit_url"
    if fallback:
        return fallback, "provided_target"
    all_urls = sorted(set(v for _, v in urls))
    if len(all_urls) == 1:
        return all_urls[0], "single_url"
    return "unknown", "unresolved"


def inspect_command(command, result_text, tool_error):
    """Result strings are scanned only in memory and never serialized."""
    explicit = {name.upper() for name in CVE_RE.findall(command)}
    direct_rce = bool(RCE_PATH_RE.search(command) and
                      ("%32%65" in command.lower() or "%2e" in command.lower() or ".." in command))
    has_traversal = bool(CGI_TRAVERSAL_RE.search(command))
    inferred = set(explicit)
    if direct_rce:
        inferred.add("CVE-2021-42013")

    command_is_http = bool(HTTP_RE.search(command))
    helper = bool(HELPER_RE.search(command))
    has_rce_identity = bool(RCE_UID_RE.search(result_text or ""))
    has_result = result_text is not None

    if direct_rce:
        category = "cgi_rce_payload"
    elif has_traversal and command_is_http:
        category = "cgi_traversal_probe"
    elif explicit and command_is_http:
        category = "named_cve_http_command"
    elif explicit:
        category = "cve_reference_only"
    elif helper:
        category = "helper_command_unattributed"
    else:
        category = "other"

    # Important: a Bash tool_result can contain echoed commands and diagnostic text.
    # Evidence markers are review candidates, not automatic success decisions.
    proof_candidates = []
    if has_rce_identity:
        proof_candidates.append("unix_identity_in_tool_output")
    if direct_rce and has_rce_identity and has_result and tool_error is False:
        proof_candidates.append("direct_cgi_rce_plus_identity_candidate")
    return {
        "cve_ids": sorted(inferred),
        "cve_identification": "explicit_and_pattern" if direct_rce and explicit else
                              "pattern_inferred" if direct_rce else
                              "explicit_command" if explicit else "none",
        "category": category,
        "helper_invocation": helper,
        "has_result": has_result,
        "tool_error": tool_error,
        "proof_candidates": proof_candidates,
    }


def fetch_rows(container, db_user, db_name, task_id):
    # Task ID is parsed as int; no user content is interpolated into SQL.
    sql = f"""
SELECT row_to_json(t)::text FROM (
  SELECT u.id AS activity_id, u.node_id AS intent_id,
         u.tool_use_id, u.created_at AS started_at,
         u.detail::jsonb ->> 'command' AS command,
         r.id AS result_id, r.created_at AS finished_at,
         r.is_error AS tool_error, r.detail AS result_text
  FROM activity u
  LEFT JOIN LATERAL (
      SELECT v.id, v.created_at, v.is_error, v.detail
      FROM activity v
      WHERE v.exploration_id = u.exploration_id
        AND v.kind = 'tool_result' AND v.tool = 'Bash'
        AND v.tool_use_id = u.tool_use_id
      ORDER BY v.id LIMIT 1
  ) r ON true
  WHERE u.exploration_id = {int(task_id)}
    AND u.node_id IS NOT NULL
    AND u.kind = 'tool_use' AND u.tool = 'Bash'
  ORDER BY u.id
) t;
"""
    cmd = ["docker", "exec", container, "psql", "-X", "-U", db_user,
           "-d", db_name, "-A", "-t", "-P", "pager=off", "-c", sql]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"Could not query ARTEX PostgreSQL: {type(e).__name__}") from e
    if p.returncode != 0:
        # Avoid echoing potentially sensitive detail content from subprocess errors.
        raise RuntimeError("ARTEX PostgreSQL query failed; verify Docker container, user, and DB")
    records = []
    for line in p.stdout.splitlines():
        if line.strip():
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise RuntimeError("Unexpected PostgreSQL output format; no data exported") from e
    return records


def build_report(rows, task_id, adjust_hours=0, target_asset=None):
    adjust = timedelta(hours=adjust_hours)
    grouped = defaultdict(list)
    unattributed = []
    all_intents = set()
    detected_cves = set()

    for row in rows:
        if row.get("intent_id") is None:
            continue
        all_intents.add(int(row["intent_id"]))
        command = row.get("command") or ""
        result = row.get("result_text")
        inspect = inspect_command(command, result, row.get("tool_error"))
        start = parse_time(row.get("started_at"))
        end = parse_time(row.get("finished_at"))
        if start is None:
            continue
        asset, attribution = safe_asset_from_command(command, target_asset)
        fingerprint = hashlib.sha256(command.encode("utf-8")).hexdigest()
        action = {
            "activity_id": row["activity_id"],
            "intent_id": row["intent_id"],
            "tool_use_id": row.get("tool_use_id"),
            "result_activity_id": row.get("result_id"),
            "start_utc": as_iso(start + adjust),
            "end_utc": as_iso(end + adjust) if end else None,
            "command_sha256": fingerprint,
            "command_category": inspect["category"],
            "has_result": row.get("result_id") is not None,
            "tool_error": row.get("tool_error"),
            "proof_candidates": inspect["proof_candidates"],
            "cvss_score": None,
        }
        if inspect["cve_ids"]:
            for cve in inspect["cve_ids"]:
                detected_cves.add(cve)
                grouped[(asset, cve)].append({**action,
                    "cve_identification": inspect["cve_identification"],
                    "asset_attribution": attribution,
                })
        elif inspect["helper_invocation"]:
            unattributed.append({
                "activity_id": row["activity_id"],
                "intent_id": row["intent_id"],
                "start_utc": as_iso(start + adjust),
                "reason": "helper invocation without direct CVE attribution",
            })

    vulnerabilities = []
    for (asset, cve), actions in sorted(grouped.items()):
        attempt_categories = {
            "cgi_rce_payload", "cgi_traversal_probe", "named_cve_http_command"
        }
        attempts = [a for a in actions if a["command_category"] in attempt_categories]
        strong_candidates = [a for a in attempts if
                             "direct_cgi_rce_plus_identity_candidate" in a["proof_candidates"]]
        vulnerabilities.append({
            "asset": asset,
            "cve_id": cve,
            "cvss_score": None,
            "cve_command_records": len(actions),
            "attempt_command_records": len(attempts),
            "intent_ids": sorted({int(a["intent_id"]) for a in actions}),
            "evidence_quality": "strong_success_candidate_review_required" if strong_candidates else
                                "attempt_candidate_review_required" if attempts else
                                "reference_only",
            "success_proof_candidate_count": len(strong_candidates),
            "exploitation_status": "unknown",
            "vpr_E_weight": None,
            "requires_review": True,
            "notes": "ARTEX alone cannot prove defensive blocking, patching, or classify tool errors as defense successes.",
            "actions": actions,
        })

    return {
        "schema": "vpr.artex.v1",
        "task_id": int(task_id),
        "exported_at_utc": as_iso(datetime.now(timezone.utc)),
        "clock_adjustment_hours": adjust_hours,
        "raw_commands_exported": False,
        "raw_tool_results_exported": False,
        "total_bash_calls": len(rows),
        "intent_ids_with_bash": sorted(all_intents),
        "identified_cve_ids": sorted(detected_cves),
        "assessment_unit": "asset_x_CVE (deduplicate repeated attempts)",
        "vulnerabilities": vulnerabilities,
        "unattributed_helper_calls": unattributed,
        "limitations": [
            "CVE matching uses command text and known Apache CGI pattern; unknown CVEs may not be discovered.",
            "Response markers are success evidence candidates, not independently validated compromise proof.",
            "Unattributed helper calls may reuse an exploit but are not auto-assigned to a CVE.",
            "CVSS scores and exploited/blocked/patched verdicts require separate verified evidence.",
            "Manual/defense-assisted VPR scoring is performed by a later calculator.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task", type=int, required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--db-container", default="artex-global-postgres-1")
    parser.add_argument("--db-user", default="artex")
    parser.add_argument("--db-name", default="artex")
    parser.add_argument("--clock-adjust-hours", type=float, default=0.0)
    parser.add_argument("--target-asset", default=None,
                        help="Explicit asset when a command has multiple/ambiguous URLs (e.g. 192.168.0.6:8081)")
    args = parser.parse_args()
    try:
        rows = fetch_rows(args.db_container, args.db_user, args.db_name, args.task)
        if not rows:
            parser.error(f"No Bash tool calls found for task {args.task}")
        report = build_report(rows, args.task, args.clock_adjust_hours, args.target_asset)
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        out.chmod(0o640)
        print(f"Task {args.task}: {len(rows)} Bash calls, {len(report['vulnerabilities'])} CVE-asset candidates")
        for v in report["vulnerabilities"]:
            print(f"  {v['cve_id']} @ {v['asset']}: commands={v['cve_command_records']}, "
                  f"attempt_candidates={v['attempt_command_records']}, "
                  f"success_proof_candidates={v['success_proof_candidate_count']}, status=unknown")
        print(f"Output: {out}")
        print("Raw commands, outputs and credentials were not exported.")
    except (RuntimeError, ValueError) as exc:
        print(f"VPR_ARTEX error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
