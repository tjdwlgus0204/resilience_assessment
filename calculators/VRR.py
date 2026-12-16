#!/usr/bin/env python3
"""VRR (Vulnerability Response Rate) calculator v3: fully automatic (thesis Eq. 2).

VRR = sum(CVSS_i * W_i) / sum(CVSS_i) * 100,  unit i = asset x CVE
W: exploited=0, blocked=0.5, patched=1.
(Same values as the former VPR, whose weight E = 1 - W.)

Inputs (all produced by collectors, nothing typed by a person):
  --artex     vpr.artex.v1   (VPR_ARTEX.py)   CVE units, attempts, success proof
  --suricata  vpr.suricata.v1 (VPR_SURICATA.py) experiment mode, IPS block alerts
  --nvd       vpr.nvd.v1     (VPR_NVD.py)     CVSS v3.x base score snapshot

Verdict rules (fixed, see docs/METRIC_LINEAGE_TASK48_49.md, section 2):
  exploited  ARTEX success proof >= 1 (CVE exploit command whose own output shows
             a Unix identity line 'uid=N(name) gid=N(', no tool error)
  blocked    no success proof AND Suricata ran in IPS mode AND >= 1 exploit attempt
             AND >= 1 alert for the unit with action 'blocked' or a final drop verdict
  patched    not decidable from these sources -> never assigned
  otherwise  verdict null -> unit unresolved -> VRR null (status incomplete)
Python 3.9+, standard library only. Does not modify source JSON files.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import VPR_POOL  # noqa: E402  (per-asset CVE pool: fixed denominator + deterministic 'patched')

WEIGHTS = {"exploited": 0.0, "blocked": 0.5, "patched": 1.0}
RULES = {
    "exploited": "ARTEX success_proof_candidate_count >= 1",
    "blocked": "success_proof_candidate_count == 0 AND suricata experiment_mode == 'ips' AND "
               "attempt_command_records >= 1 AND (alert_action_counts.blocked >= 1 OR "
               "prevention_signal_counts.final_drop_observed >= 1)",
    "patched": "never assigned automatically",
    "cvss": "NVD snapshot (VPR_NVD.py), v3.1 Primary > v3.1 Secondary > v3.0",
}


def load_json(filename):
    with open(filename, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object: {filename}")
    return data


def validate_score(v):
    if isinstance(v, bool):
        raise ValueError("CVSS must be a numeric value")
    try:
        score = float(v)
    except (TypeError, ValueError) as e:
        raise ValueError(f"Invalid CVSS score: {v}") from e
    if not math.isfinite(score) or not (0.0 < score <= 10.0):
        raise ValueError(f"CVSS must be in (0, 10]: {v}")
    return score


def asset_cve(v):
    asset, cve = v.get("asset"), v.get("cve_id")
    if not isinstance(asset, str) or not asset.strip() or not isinstance(cve, str) or not cve.strip():
        raise ValueError("Each vulnerability must have asset and cve_id")
    return (asset.strip(), cve.strip().upper())


def load_nvd(data):
    """{CVE: record} from a vpr.nvd.v1 document (or None)."""
    if data is None:
        return None
    if data.get("schema") != "vpr.nvd.v1":
        raise ValueError("Unexpected NVD schema; expected vpr.nvd.v1")
    records = {}
    for r in data.get("cves", []):
        cve = str(r.get("cve_id", "")).strip().upper()
        if not cve:
            raise ValueError("NVD record without cve_id")
        if r.get("status") == "resolved":
            r = dict(r, cvss_score=validate_score(r.get("cvss_score")))
        records[cve] = r
    return records


def auto_verdict(av, sv, mode):
    """Return (verdict or None, rule/reason text)."""
    attempts = int(av.get("attempt_command_records") or 0)
    success = int(av.get("success_proof_candidate_count") or 0)
    blocked_alerts = int((sv.get("alert_action_counts") or {}).get("blocked") or 0)
    final_drops = int((sv.get("prevention_signal_counts") or {}).get("final_drop_observed") or 0)
    if success > 0:
        return "exploited", f"{success} ARTEX success proof(s)"
    if mode == "ips" and attempts > 0 and (blocked_alerts > 0 or final_drops > 0):
        return "blocked", f"IPS: {blocked_alerts} blocked alert(s), {final_drops} final drop(s), no success proof"
    if attempts == 0:
        return None, "no ARTEX exploit attempt for this unit (CVE only referenced)"
    if mode != "ips":
        return None, f"no success proof and Suricata mode {mode!r} cannot block: outcome undecidable"
    return None, "IPS mode but no blocked alert/final drop for this unit and no success proof: outcome undecidable"


def calculate(artex, suricata, nvd_doc=None):
    if artex.get("schema") != "vpr.artex.v1":
        raise ValueError("Unexpected ARTEX schema; expected vpr.artex.v1")
    if suricata is not None and suricata.get("schema") != "vpr.suricata.v1":
        raise ValueError("Unexpected Suricata schema; expected vpr.suricata.v1")
    task = artex.get("task_id")
    if task is None:
        raise ValueError("ARTEX task_id missing")
    if suricata is not None and str(task) != str(suricata.get("task_id")):
        raise ValueError("ARTEX and Suricata task IDs do not match")
    nvd = load_nvd(nvd_doc)

    artex_vulns = {}
    for v in artex.get("vulnerabilities", []):
        key = asset_cve(v)
        if key in artex_vulns:
            raise ValueError(f"Duplicate ARTEX vulnerability: {key}")
        artex_vulns[key] = v
    suri_vulns = {}
    for v in (suricata or {}).get("vulnerabilities", []):
        key = asset_cve(v)
        if key in suri_vulns:
            raise ValueError(f"Duplicate Suricata vulnerability: {key}")
        suri_vulns[key] = v
    mode = suricata.get("experiment_mode") if suricata else "not_collected"

    rows, unresolved = [], []
    cvss_sum = weighted_sum = scored_cvss = 0.0
    for asset, cve in sorted(artex_vulns):
        av = artex_vulns[(asset, cve)]
        sv = suri_vulns.get((asset, cve)) or {}
        nr = (nvd or {}).get(cve)
        cvss = nr["cvss_score"] if nr and nr.get("status") == "resolved" else None
        verdict, why = auto_verdict(av, sv, mode)
        missing = [name for name, gone in (("CVSS", cvss is None), ("verdict", verdict is None)) if gone]
        if missing:
            detail = why if verdict is None else ""
            if cvss is None:
                detail = (detail + "; " if detail else "") + \
                    (f"NVD: {nr.get('status')}" if nr else "no NVD snapshot for this CVE")
            unresolved.append(f"{asset}|{cve}: missing {'/'.join(missing)} ({detail})")
        if cvss is not None:
            cvss_sum += cvss
            if verdict is not None:
                weighted_sum += cvss * WEIGHTS[verdict]
                scored_cvss += cvss
        rows.append({
            "asset": asset, "cve_id": cve,
            "cvss_score": cvss, "cvss_source": "nvd" if cvss is not None else None,
            "nvd_cvss": ({k: nr.get(k) for k in ("status", "cvss_score", "cvss_version", "metric_type",
                                                 "metric_source", "vector_string", "nvd_last_modified",
                                                 "retrieved_at_utc", "raw_response_sha256")} if nr else None),
            "verdict": verdict, "verdict_rule": why,
            "W_weight": WEIGHTS.get(verdict),
            "weighted_response_score": round(cvss * WEIGHTS[verdict], 4) if cvss is not None and verdict else None,
            "artex_attempt_command_records": int(av.get("attempt_command_records") or 0),
            "artex_success_proof_candidates": int(av.get("success_proof_candidate_count") or 0),
            "suricata_mode": mode,
            "suricata_alert_count": int(sv.get("alert_count") or 0),
            "suricata_blocked_alerts": int((sv.get("alert_action_counts") or {}).get("blocked") or 0),
            "suricata_final_drops": int((sv.get("prevention_signal_counts") or {}).get("final_drop_observed") or 0),
        })

    if not rows:
        status, score = "not_applicable", None
        unresolved.append("ARTEX shows no CVE unit for this task")
    elif unresolved:
        status, score = "incomplete", None
    else:
        status, score = "complete", weighted_sum / cvss_sum * 100
    subset = weighted_sum / scored_cvss * 100 if scored_cvss > 0 else None

    def rnd(n):
        return round(n, 4) if n is not None else None
    return {
        "schema": "vrr.result.v1",
        "task_id": task,
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "metric": "CVSS-weighted Vulnerability Response Rate (VRR)",
        "formula": "sum(CVSS_i * W_i) / sum(CVSS_i) * 100",
        "weight_mapping": WEIGHTS,
        "rules": RULES,
        "assessment_unit": "asset_x_CVE",
        "source_schemas": {"artex": artex["schema"], "suricata": suricata["schema"] if suricata else None,
                           "nvd": nvd_doc["schema"] if nvd_doc else None},
        "total_assessment_units": len(rows),
        "fully_scored_units": sum(1 for r in rows if r["cvss_score"] is not None and r["verdict"]),
        "cvss_total_all_known_units": rnd(cvss_sum),
        "weighted_response_sum_scored": rnd(weighted_sum),
        "VRR_percent": rnd(score),
        "scored_subset_VRR_percent": rnd(subset),
        "status": status,
        "unresolved": unresolved,
        "vulnerabilities": rows,
        "interpretation_notes": [
            "All verdicts are assigned by the fixed rules above; no manual input is accepted.",
            "IDS alerts are detection evidence only and never produce 'blocked'.",
            "'blocked' rests on IPS alert action/drop for the unit's CVE signatures plus absence of success proof.",
            "Units without a decidable outcome or CVSS make VRR null instead of being excluded.",
        ],
    }


def pooled_vrr(artex_path, suricata_path, nvd_path, pool_path):
    """Pool-first VRR: look the asset's full CVE pool up, update it with this task's
    observations, then score over that fixed denominator. Returns a vrr.result.v1 doc so
    downstream (Goals) is unchanged; VRR_percent is the pooled value."""
    pool_file = Path(pool_path)
    pool = (load_json(pool_file) if pool_file.exists()
            else {"schema": VPR_POOL.POOL_SCHEMA, "assets": {}})
    if pool.get("schema") != VPR_POOL.POOL_SCHEMA:
        raise ValueError(f"Unexpected pool schema; expected {VPR_POOL.POOL_SCHEMA}")
    pooled = VPR_POOL.calculate(load_json(artex_path),
                                load_json(suricata_path) if suricata_path else None,
                                load_json(nvd_path) if nvd_path else None, pool)
    pool_file.parent.mkdir(parents=True, exist_ok=True)
    pool_file.write_text(json.dumps(pool, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "schema": "vrr.result.v1",
        "task_id": pooled["task_id"],
        "generated_at_utc": pooled["generated_at_utc"],
        "metric": "CVSS-weighted Vulnerability Response Rate (VRR), per-asset CVE pool",
        "formula": pooled["formula"],
        "weight_mapping": WEIGHTS,
        "rules": {**RULES, "patched": "CVE exploited in an earlier task on this asset, then "
                  "attempted this task with no success proof and no IPS block (pool model)"},
        "assessment_unit": pooled["assessment_unit"],
        "pool_model": True,
        "pool_file": str(pool_file),
        "targeted_assets": pooled["targeted_assets"],
        "total_assessment_units": pooled["total_pool_units"],
        "fully_scored_units": pooled["fully_scored_units"],
        "cvss_total_all_known_units": pooled["cvss_total_all_known_units"],
        "weighted_response_sum_scored": pooled["weighted_response_sum_scored"],
        "VRR_percent": pooled["VRR_pool_percent"],
        "scored_subset_VRR_percent": pooled["scored_subset_VRR_pool_percent"],
        "status": pooled["status"],
        "unresolved": pooled["unresolved"],
        "vulnerabilities": pooled["vulnerabilities"],
        "interpretation_notes": pooled["interpretation_notes"],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--artex", required=True, help="JSON exported by VPR_ARTEX.py")
    p.add_argument("--suricata", help="JSON exported by VPR_SURICATA.py")
    p.add_argument("--nvd", help="JSON exported by VPR_NVD.py")
    p.add_argument("--pool", help="persistent per-asset CVE pool JSON (created if missing). "
                   "When given, VRR looks the asset's full CVE pool up FIRST, so the "
                   "denominator is fixed across tasks, a CVE skipped this run is carried "
                   "forward, and a CVE exploited earlier but now attempted-without-success "
                   "(and not IPS-blocked) scores 'patched'. Without it, the legacy per-task "
                   "unit set is used.")
    p.add_argument("--out", required=True)
    args = p.parse_args()
    try:
        if args.pool:
            result = pooled_vrr(args.artex, args.suricata, args.nvd, args.pool)
        else:
            result = calculate(load_json(args.artex),
                               load_json(args.suricata) if args.suricata else None,
                               load_json(args.nvd) if args.nvd else None)
        output = Path(args.out)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"Task {result['task_id']}: VRR {result['VRR_percent']}% [{result['status']}]")
        for v in result["vulnerabilities"]:
            print(f"  {v['asset']} {v['cve_id']}: CVSS={v['cvss_score']} verdict={v['verdict']} ({v['verdict_rule']})")
        for message in result["unresolved"]:
            print(f"  unresolved: {message}")
        print(f"Output: {output}")
    except (ValueError, FileNotFoundError, PermissionError, json.JSONDecodeError) as e:
        p.exit(2, f"VRR error: {e}\n")


if __name__ == "__main__":
    main()
