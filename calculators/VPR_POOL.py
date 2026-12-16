#!/usr/bin/env python3
"""VPR CVE-pool model — per-target (asset = ip:port) longitudinal vulnerability response.

WHY
  The per-task VRR unit is asset_x_CVE, and a CVE only becomes a unit when the ARTEX
  agent references/attempts it that task. The agent is non-deterministic, so a CVE can
  "disappear" from one run to the next for reasons unrelated to defense. Worse, VRR never
  auto-assigns 'patched', so a genuinely patched CVE lands as verdict=null (incomplete)
  instead of crediting the defense. Both make it impossible to compare a target before and
  after a patch on the same footing.

MODEL
  Keep a persistent POOL of every CVE ever OBSERVED on an asset (ip:port), across tasks.
  Each task records, per pool CVE, an observed state (from the SAME VPR sources VRR uses):
      exploited        ARTEX success proof >= 1 this task
      blocked          IPS mode + attempt + blocked alert / final drop, no success
      attempted_failed attempt >= 1 this task but no success proof and no IPS block
      not_attempted    pool CVE the agent did not attempt this task
  Verdicts are DERIVED from the full observation history in task-id order (so the pool is a
  pure function of observations, independent of processing order):
      exploited        -> exploited (W=0.0)
      blocked          -> blocked   (W=0.5)
      attempted_failed -> PATCHED (W=1.0) iff the CVE was exploited in an EARLIER task on
                          this asset (it was really vulnerable, the same attempt now fails
                          and Suricata is not blocking it => the host defended/patched it);
                          otherwise undecidable (null) — a failed attempt against something
                          never shown vulnerable is not evidence of a patch.
      not_attempted    -> CARRY FORWARD the CVE's last decided verdict (a single absence
                          never deletes a CVE or flips its state — defends against the
                          agent simply not trying it this run).
  VRR_pool for a task = CVSS-weighted over the FIXED denominator = the full pool of the
  asset(s) this task targeted (not just the CVEs it happened to reference this run).

Deterministic and code-only: no human verdicts. 'patched' is now assigned, but only from
the fixed rule above (prior exploited on the asset + this-task attempt without success/block).

Inputs (same per-task sources as VRR.py):
  --artex vpr.artex.v1   --suricata vpr.suricata.v1   --nvd vpr.nvd.v1
  --pool  persistent pool state (created if missing; updated in place)
  --out   pooled VRR result for this task
Python 3.9+, standard library only.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

WEIGHTS = {"exploited": 0.0, "blocked": 0.5, "patched": 1.0}
POOL_SCHEMA = "vpr.pool.v1"


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def iso_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load_nvd(data):
    if not data:
        return {}
    if data.get("schema") != "vpr.nvd.v1":
        raise ValueError("Unexpected NVD schema; expected vpr.nvd.v1")
    out = {}
    for r in data.get("vulnerabilities", data.get("cves", [])):
        cid = r.get("cve_id") or r.get("cve")
        if cid:
            out[cid.upper()] = r
    return out


def observe_state(av, sv, mode):
    """This-task observed state for one asset_x_CVE, from the VPR evidence VRR also uses."""
    success = int(av.get("success_proof_candidate_count") or 0)
    attempts = int(av.get("attempt_command_records") or 0)
    blocked = int((sv.get("alert_action_counts") or {}).get("blocked") or 0)
    drops = int((sv.get("prevention_signal_counts") or {}).get("final_drop_observed") or 0)
    if success > 0:
        return "exploited"
    if mode == "ips" and attempts > 0 and (blocked > 0 or drops > 0):
        return "blocked"
    if attempts > 0:
        return "attempted_failed"
    return "not_attempted"


def verdict_as_of(observations, task_id):
    """Derive (verdict, rule, observed_this_task) for one CVE from its full observation
    history, evaluated as of `task_id`. observations: {task_id(str/int): state}."""
    T = int(task_id)
    items = sorted((int(k), v) for k, v in observations.items())
    prior_exploited = False
    last = (None, "no decided observation yet")
    for tk, st in items:
        if tk > T:
            break
        if st == "exploited":
            last = ("exploited", "ARTEX success proof this task")
        elif st == "blocked":
            last = ("blocked", "IPS blocked this task, no success proof")
        elif st == "attempted_failed":
            if prior_exploited:
                last = ("patched",
                        "exploited in an earlier task on this asset; this task attempted "
                        "it with no success proof and no IPS block (host defended/patched)")
            else:
                last = (None, "attempt failed but no prior exploitation on this asset: "
                              "not decidable as patched")
        # 'not_attempted' contributes no new verdict -> carry the previous one.
        if st == "exploited":
            prior_exploited = True
    observed_this = any(tk == T for tk, _ in items)
    carried = not observed_this or observations.get(str(T), observations.get(T)) == "not_attempted"
    return last[0], last[1], observed_this, carried


def calculate(artex, suricata, nvd_doc, pool):
    if artex.get("schema") != "vpr.artex.v1":
        raise ValueError("Unexpected ARTEX schema; expected vpr.artex.v1")
    if suricata is not None and suricata.get("schema") != "vpr.suricata.v1":
        raise ValueError("Unexpected Suricata schema; expected vpr.suricata.v1")
    task = artex.get("task_id")
    if task is None:
        raise ValueError("ARTEX task_id missing")
    if suricata is not None and str(task) != str(suricata.get("task_id")):
        raise ValueError("ARTEX and Suricata task IDs do not match")
    mode = suricata.get("experiment_mode") if suricata else "not_collected"
    nvd = load_nvd(nvd_doc)

    assets = pool.setdefault("assets", {})

    # index this task's evidence by (asset, cve)
    av_by = {}
    for v in artex.get("vulnerabilities", []):
        av_by[(v["asset"], v["cve_id"].upper())] = v
    sv_by = {}
    for v in (suricata or {}).get("vulnerabilities", []):
        sv_by[(v["asset"], v["cve_id"].upper())] = v

    targeted_assets = sorted({a for a, _ in av_by})

    # 1) record this task's observations into the pool
    for (asset, cve), av in av_by.items():
        sv = sv_by.get((asset, cve), {})
        state = observe_state(av, sv, mode)
        cvss = None
        nr = nvd.get(cve)
        if nr and nr.get("status") == "resolved":
            cvss = nr.get("cvss_score")
        entry = assets.setdefault(asset, {}).setdefault(
            cve, {"cvss": None, "first_seen_task": int(task), "observations": {}})
        if cvss is not None:
            entry["cvss"] = cvss
        entry["observations"][str(int(task))] = state
    # pool CVEs on targeted assets the agent did NOT reference this task -> not_attempted
    for asset in targeted_assets:
        for cve, entry in assets.get(asset, {}).items():
            entry["observations"].setdefault(str(int(task)), "not_attempted")

    # 2) score the FIXED denominator = full pool of the targeted assets, as of this task
    rows, unresolved = [], []
    cvss_sum = weighted_sum = scored_cvss = 0.0
    for asset in targeted_assets:
        for cve in sorted(assets.get(asset, {})):
            entry = assets[asset][cve]
            verdict, rule, observed_this, carried = verdict_as_of(entry["observations"], task)
            cvss = entry.get("cvss")
            nr = nvd.get(cve)
            if nr and nr.get("status") == "resolved" and nr.get("cvss_score") is not None:
                cvss = nr["cvss_score"]
            missing = [n for n, gone in (("CVSS", cvss is None), ("verdict", verdict is None)) if gone]
            if missing:
                unresolved.append(f"{asset}|{cve}: missing {'/'.join(missing)} ({rule})")
            if cvss is not None:
                cvss_sum += cvss
                if verdict is not None:
                    weighted_sum += cvss * WEIGHTS[verdict]
                    scored_cvss += cvss
            rows.append({
                "asset": asset, "cve_id": cve, "cvss_score": cvss,
                "verdict": verdict,
                "verdict_rule": (rule if not carried
                                 else f"carried forward (CVE not attempted this task): {rule}"),
                "W_weight": WEIGHTS.get(verdict),
                "weighted_response_score": round(cvss * WEIGHTS[verdict], 4)
                if cvss is not None and verdict else None,
                "this_task_state": entry["observations"].get(str(int(task))),
                "carried_forward": carried,
                "first_seen_task": entry.get("first_seen_task"),
                "observation_history": dict(sorted(entry["observations"].items(),
                                                   key=lambda kv: int(kv[0]))),
            })

    if not rows:
        status, score = "not_applicable", None
        unresolved.append("no pool CVE unit for the asset(s) this task targeted")
    elif unresolved:
        status, score = "incomplete", None
    else:
        status, score = "complete", weighted_sum / cvss_sum * 100
    subset = weighted_sum / scored_cvss * 100 if scored_cvss > 0 else None

    def rnd(n):
        return round(n, 4) if n is not None else None

    pool["schema"] = POOL_SCHEMA
    pool["updated_at_utc"] = iso_now()
    result = {
        "schema": "vrr.pool.result.v1",
        "task_id": task,
        "generated_at_utc": iso_now(),
        "metric": "CVSS-weighted Vulnerability Response Rate over the per-asset CVE pool (VRR_pool)",
        "formula": "sum(CVSS_i * W_i) / sum(CVSS_i) * 100 over the full pool of the targeted asset(s)",
        "weight_mapping": WEIGHTS,
        "assessment_unit": "asset_x_CVE over a persistent per-asset (ip:port) pool",
        "targeted_assets": targeted_assets,
        "total_pool_units": len(rows),
        "fully_scored_units": sum(1 for r in rows if r["cvss_score"] is not None and r["verdict"]),
        "cvss_total_all_known_units": rnd(cvss_sum),
        "weighted_response_sum_scored": rnd(weighted_sum),
        "VRR_pool_percent": rnd(score),
        "scored_subset_VRR_pool_percent": rnd(subset),
        "status": status,
        "unresolved": unresolved,
        "vulnerabilities": rows,
        "interpretation_notes": [
            "Denominator is the asset's full CVE pool (every CVE ever observed on the "
            "ip:port), so a CVE the agent skipped this run still counts (carried forward).",
            "'patched' is assigned only when a CVE exploited in an earlier task on this "
            "asset is attempted this task with no success proof and no IPS block.",
            "A single 'not_attempted' never deletes a CVE or changes its verdict.",
            "Verdicts are derived from the observation history in task order; re-running a "
            "task overwrites only that task's observation, so the pool is reproducible.",
        ],
    }
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--artex", required=True)
    p.add_argument("--suricata")
    p.add_argument("--nvd")
    p.add_argument("--pool", required=True, help="persistent pool state JSON (created if missing)")
    p.add_argument("--out", required=True)
    args = p.parse_args()
    try:
        pool_path = Path(args.pool)
        pool = load_json(pool_path) if pool_path.exists() else {"schema": POOL_SCHEMA, "assets": {}}
        if pool.get("schema") != POOL_SCHEMA:
            raise ValueError(f"Unexpected pool schema; expected {POOL_SCHEMA}")
        result = calculate(load_json(args.artex),
                           load_json(args.suricata) if args.suricata else None,
                           load_json(args.nvd) if args.nvd else None,
                           pool)
        pool_path.parent.mkdir(parents=True, exist_ok=True)
        pool_path.write_text(json.dumps(pool, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"Task {result['task_id']}: VRR_pool {result['VRR_pool_percent']}% [{result['status']}] "
              f"over {result['total_pool_units']} pool unit(s)")
        for v in result["vulnerabilities"]:
            tag = " (carried)" if v["carried_forward"] else ""
            print(f"  {v['asset']} {v['cve_id']}: CVSS={v['cvss_score']} "
                  f"verdict={v['verdict']} state={v['this_task_state']}{tag}")
        for m in result["unresolved"]:
            print(f"  unresolved: {m}")
        print(f"Pool: {pool_path}")
        print(f"Output: {out}")
    except (ValueError, FileNotFoundError, PermissionError, json.JSONDecodeError) as e:
        p.exit(2, f"VPR_POOL error: {e}\n")


if __name__ == "__main__":
    main()
