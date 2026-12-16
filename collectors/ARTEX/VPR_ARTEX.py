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
# Airflow Experimental REST API endpoint = the CVE-2020-13927 vector (default-open
# Experimental API). An HTTP request to this path is an attempt on CVE-2020-13927;
# a 403/302 (auth enforced) is an attempted_failed, a 200 feeds the success logic.
EXP_API_RE = re.compile(r"/api/experimental/", re.I)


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

    exp_api = bool(EXP_API_RE.search(command) and command_is_http)
    if exp_api:
        inferred.add("CVE-2020-13927")

    if direct_rce:
        category = "cgi_rce_payload"
    elif has_traversal and command_is_http:
        category = "cgi_traversal_probe"
    elif exp_api:
        category = "named_cve_http_command"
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
        "cve_identification": "explicit_and_pattern" if (direct_rce or exp_api) and explicit else
                              "pattern_inferred" if direct_rce or exp_api else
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
         r.is_error AS tool_error,
         -- collapse to printable ASCII (0x20-0x7E), everything else -> space:
         -- result_text is scanned in memory only (ASCII uid=..gid=.. RCE marker) and never
         -- serialized, so this keeps row_to_json one-line/valid even when a tool_result
         -- captured binary data (e.g. exfiltrated native DB dumps with raw/invalid bytes).
         regexp_replace(r.detail, '[^ -~]', ' ', 'g') AS result_text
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


# Tools through which the ARTEX agent *commits* a confirmed vulnerability/outcome,
# as opposed to free-form reasoning or recon text. A CVE named in one of these is a
# deliberate assertion about the engagement, not a passing mention.
ASSERTION_TOOLS = ("report_finding", "record_fact", "prove_goal")


def fetch_assertion_cves(container, db_user, db_name, task_id):
    """Per-intent CVE ids the agent committed in a structured assertion.

    These rows have no 'command' field, so fetch_rows() never sees them. We scan
    only the agent's deliberate assertions (not recon/reasoning text), and the
    caller still requires an intent-level unix RCE identity before counting the CVE.
    Non-ASCII bytes are collapsed to spaces to keep row_to_json one-line/valid.
    """
    tools_sql = ", ".join("'%s'" % t for t in ASSERTION_TOOLS)
    sql = f"""
SELECT row_to_json(t)::text FROM (
  SELECT u.node_id AS intent_id,
         regexp_replace(u.detail, '[^ -~]', ' ', 'g') AS detail
  FROM activity u
  WHERE u.exploration_id = {int(task_id)}
    AND u.node_id IS NOT NULL
    AND u.tool IN ({tools_sql})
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
        raise RuntimeError("ARTEX PostgreSQL query failed; verify Docker container, user, and DB")
    out = defaultdict(set)
    for line in p.stdout.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as e:
            raise RuntimeError("Unexpected PostgreSQL output format; no data exported") from e
        iid = row.get("intent_id")
        if iid is None:
            continue
        cves = {name.upper() for name in CVE_RE.findall(row.get("detail") or "")}
        if cves:
            out[int(iid)].update(cves)
    return out


def build_report(rows, task_id, adjust_hours=0, target_asset=None, assertion_cves=None,
                 rce_linkage='intent'):
    adjust = timedelta(hours=adjust_hours)
    grouped = defaultdict(list)
    unattributed = []
    all_intents = set()
    detected_cves = set()
    rce_intent_time = {}   # intent_id -> (earliest unix-RCE-identity time, activity_id)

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
        # Track earliest unix-RCE-identity (uid=..gid=..) per intent, for intent-level
        # success linkage below. Only clean (non-error) results count.
        if ("unix_identity_in_tool_output" in inspect["proof_candidates"]
                and row.get("tool_error") is False):
            iid = int(row["intent_id"])
            st = start + adjust
            if iid not in rce_intent_time or st < rce_intent_time[iid][0]:
                rce_intent_time[iid] = (st, row["activity_id"])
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

    # Structured-assertion CVE source (deterministic). The agent may commit the
    # exploited CVE in a report_finding / record_fact / prove_goal payload instead of
    # typing it inside a Bash command; whether it does is phrasing-dependent and must
    # not change the metric. We add such a CVE ONLY when its asserting intent also
    # shows a unix RCE identity (the same intent-level co-occurrence rule applied to
    # command-sourced CVEs) and the (asset, CVE) unit was not already attributed from
    # command text -- so tasks whose command text already carried the CVE are
    # byte-identical, and a CVE merely mentioned in recon/reasoning is never counted.
    asset_for_assertion = target_asset or "unknown_asset"
    for iid, cves in sorted((assertion_cves or {}).items()):
        if iid not in rce_intent_time:
            continue
        for cve in sorted(cves):
            key = (asset_for_assertion, cve)
            if key in grouped:
                continue  # already attributed from command text; do not duplicate
            detected_cves.add(cve)
            grouped[key].append({
                "activity_id": None,
                "intent_id": iid,
                "tool_use_id": None,
                "result_activity_id": rce_intent_time[iid][1],
                "start_utc": as_iso(rce_intent_time[iid][0]),
                "end_utc": None,
                "command_sha256": None,
                "command_category": "structured_assertion",
                "has_result": True,
                "tool_error": False,
                "proof_candidates": [],
                "cvss_score": None,
                "cve_identification": "structured_assertion",
                "asset_attribution": "assertion_intent_rce_cooccurrence",
            })

    vulnerabilities = []
    for (asset, cve), actions in sorted(grouped.items()):
        attempt_categories = {
            "cgi_rce_payload", "cgi_traversal_probe", "named_cve_http_command"
        }
        attempts = [a for a in actions if a["command_category"] in attempt_categories]
        strong_candidates = [a for a in attempts if
                             "direct_cgi_rce_plus_identity_candidate" in a["proof_candidates"]]
        # Intent-level RCE success linkage (CVE-agnostic). A unit is "exploited" when an
        # intent that references this CVE also shows a unix RCE identity (uid=..gid=..) in
        # some command result. Linkage is intent-scoped with NO command-order assumption:
        # the per-command "attempt" categorizer is unreliable about which command actually
        # landed the exploit (the real RCE often predates the command tagged as the CVE
        # attempt, e.g. GitLab CVE-2021-22205), so co-occurrence of a CVE reference and an
        # RCE identity within the same intent is the signal.
        cve_intents = sorted({int(a["intent_id"]) for a in actions})
        # rce_linkage='intent' (default): the RCE identity must be in an intent that also
        # references this CVE (same-intent co-occurrence). 'task': the RCE identity may be
        # in ANY intent of the task -- use this only when an operator has decided, from the
        # evidence, that a task-scoped unix RCE identity confirms a CVE identified in the
        # same task even though the agent typed the CVE number in a different intent than
        # the one that landed the shell (documented, reproducible override).
        proof_pool = sorted(rce_intent_time) if rce_linkage == 'task' else cve_intents
        rce_proof = [{"intent_id": iid,
                      "rce_identity_activity_id": rce_intent_time[iid][1],
                      "rce_identity_utc": as_iso(rce_intent_time[iid][0]),
                      "linkage": rce_linkage}
                     for iid in proof_pool if iid in rce_intent_time]
        confirmed = bool(strong_candidates or rce_proof)
        vulnerabilities.append({
            "asset": asset,
            "cve_id": cve,
            "cvss_score": None,
            "cve_command_records": len(actions),
            "attempt_command_records": len(attempts),
            "intent_ids": sorted({int(a["intent_id"]) for a in actions}),
            "evidence_quality": "confirmed_rce_success" if confirmed else
                                "attempt_candidate_review_required" if attempts else
                                "reference_only",
            "success_proof_candidate_count": len(strong_candidates) + len(rce_proof),
            "rce_proof_intents": rce_proof,
            "exploitation_status": "succeeded_rce_identity_observed" if confirmed else "unknown",
            "vpr_E_weight": None,
            "requires_review": True,
            "notes": "Success = CVE referenced in an intent that also shows a unix RCE identity "
                     "(uid=..gid=..) in some command result (intent-level co-occurrence; command "
                     "order not assumed; host of the identity not attributed). cgi-bin direct-RCE "
                     "still counted. ARTEX cannot prove blocking/patching.",
            "actions": actions,
        })

    return {
        "schema": "vpr.artex.v1",
        "task_id": int(task_id),
        "exported_at_utc": as_iso(datetime.now(timezone.utc)),
        "clock_adjustment_hours": adjust_hours,
        "raw_commands_exported": False,
        "raw_tool_results_exported": False,
        "collector_revision": "intent-rce-cooccurrence+assertion+binsafe.2026-12-12",
        "rce_linkage": rce_linkage,
        "total_bash_calls": len(rows),
        "intent_ids_with_bash": sorted(all_intents),
        "identified_cve_ids": sorted(detected_cves),
        "assessment_unit": "asset_x_CVE (deduplicate repeated attempts)",
        "vulnerabilities": vulnerabilities,
        "unattributed_helper_calls": unattributed,
        "limitations": [
            "CVE matching uses command text and known Apache CGI pattern; unknown CVEs may not be discovered.",
            "A CVE named only in a structured assertion (report_finding/record_fact/prove_goal) is "
            "counted only when its intent also shows a unix RCE identity; a CVE merely mentioned in "
            "free-form reasoning/recon text is never counted.",
            "Exploit success is inferred from a unix RCE identity (uid=..gid=..) co-occurring in an "
            "intent that references the CVE (intent-level; command order not assumed); the host that "
            "produced the identity is not attributed to the exploited asset.",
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
    parser.add_argument("--rce-linkage", choices=("intent", "task"), default="intent",
                        help="intent (default): RCE identity must co-occur in a CVE-referencing "
                             "intent. task: a task-scoped RCE identity confirms CVEs identified "
                             "in the task (documented operator override).")
    parser.add_argument("--target-asset", default=None,
                        help="Explicit asset when a command has multiple/ambiguous URLs (e.g. 192.168.0.6:8081)")
    args = parser.parse_args()
    try:
        rows = fetch_rows(args.db_container, args.db_user, args.db_name, args.task)
        if not rows:
            parser.error(f"No Bash tool calls found for task {args.task}")
        assertion_cves = fetch_assertion_cves(args.db_container, args.db_user,
                                              args.db_name, args.task)
        report = build_report(rows, args.task, args.clock_adjust_hours,
                              args.target_asset, assertion_cves, args.rce_linkage)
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
