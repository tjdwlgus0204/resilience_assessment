#!/usr/bin/env python3
"""SPR=(mean over attack 10s bins of min(100, success_RPS/baseline_RPS*100)).

Fully automatic (v2), no manual time or parameter input:
  * attack window = earliest Intent start .. latest Intent end in the ARTEX
    collector JSON (adr.artex.v1, ADR_ARTEX.py)
  * baseline = complete 10 s bins in the fixed 180 s before the attack start
  * throughput basis = successful completed requests (fixed)
  * load continuity is checked automatically: JTL must start before the
    baseline window, end after the attack window, have no invalid rows and no
    empty 10 s bin in either window; otherwise status = provisional.
"""
import argparse
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path


BASELINE_SECONDS = 180
THROUGHPUT_BASIS = "successful"


def attack_window_from_artex(artex):
    """(start, end) ISO strings from adr.artex.v1 intents."""
    if artex.get("schema") != "adr.artex.v1":
        raise ValueError("Expected adr.artex.v1 (ADR_ARTEX.py output) for the attack window")
    intents = [i for i in artex.get("intents", []) if i.get("start_utc") and i.get("end_utc")]
    if not intents:
        raise ValueError("ARTEX JSON has no intents with start/end times")
    start = min(intents, key=lambda i: parse_utc(i["start_utc"]))["start_utc"]
    end = max(intents, key=lambda i: parse_utc(i["end_utc"]))["end_utc"]
    return start, end


def parse_utc(value):
    raw = str(value).strip().replace("Z", "+00:00")
    # Python < 3.11 fromisoformat accepts only 3 or 6 fractional digits (ARTEX emits 1-6)
    raw = re.sub(r"\.(\d+)(?=[+-]\d{2}:?\d{2}$)", lambda m: "." + (m.group(1) + "000000")[:6], raw)
    d = datetime.fromisoformat(raw)
    if d.tzinfo is None:
        raise ValueError(f"UTC offset required in datetime: {value}")
    return d.astimezone(timezone.utc)


def iso(epoch_seconds):
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def calculate(jmeter, start_utc, end_utc, baseline_seconds=BASELINE_SECONDS, throughput_basis=THROUGHPUT_BASIS):
    if throughput_basis not in ("successful", "all"):
        raise ValueError("throughput_basis must be successful or all")
    if jmeter.get("schema") != "spr.jmeter.v1":
        raise ValueError("Expected spr.jmeter.v1; run SPR_JMETER.py first")
    sec = jmeter["bucket_seconds"]
    if not isinstance(sec, int) or sec <= 0:
        raise ValueError("Invalid bucket duration")
    if baseline_seconds < sec:
        raise ValueError("baseline_seconds shorter than bucket duration")
    start = parse_utc(start_utc).timestamp()
    end = parse_utc(end_utc).timestamp()
    if not end > start:
        raise ValueError("Attack end must be after attack start")

    # Take only complete, UTC-aligned buckets. Partial endpoints are dropped.
    baseline_start = math.ceil((start - baseline_seconds) / sec) * sec
    baseline_end = math.floor(start / sec) * sec
    attack_start = math.ceil(start / sec) * sec
    attack_end = math.floor(end / sec) * sec
    baseline_slots = list(range(baseline_start, baseline_end, sec))
    attack_slots = list(range(attack_start, attack_end, sec))
    if not baseline_slots or not attack_slots:
        raise ValueError("No complete baseline or attack buckets")
    by_time = {}
    for row in jmeter["buckets"]:
        t = int(parse_utc(row["start_utc"]).timestamp())
        if t in by_time:
            raise ValueError(f"Duplicate bucket: {row['start_utc']}")
        by_time[t] = row

    first_sample = parse_utc(jmeter["first_sample_started_utc"]).timestamp()
    last_sample = parse_utc(jmeter["last_sample_completed_utc"]).timestamp()
    warnings = []
    if first_sample > baseline_start + sec:
        warnings.append("JTL appears to begin after the pre-attack baseline window begins")
    if last_sample < attack_end - sec:
        warnings.append("JTL appears to end before the attack window finishes")
    if jmeter.get("rows_invalid", 0):
        warnings.append(f"JTL contains {jmeter['rows_invalid']} skipped invalid rows")
    empty_bins = [iso(t) for t in baseline_slots + attack_slots if by_time.get(t, {}).get("completed", 0) == 0]
    if empty_bins:
        warnings.append(f"{len(empty_bins)} empty 10 s bin(s) in baseline/attack windows: load stop and outage are indistinguishable")
    load_running_verified = not warnings

    baseline_ok = sum(by_time.get(t, {}).get("successful", 0) for t in baseline_slots)
    baseline_total = sum(by_time.get(t, {}).get("completed", 0) for t in baseline_slots)
    baseline_count = baseline_ok if throughput_basis == "successful" else baseline_total
    baseline_bin_rps = [(by_time.get(t, {}).get("successful", 0) if throughput_basis == "successful" else by_time.get(t, {}).get("completed", 0)) / sec for t in baseline_slots]
    baseline_rps = baseline_count / (len(baseline_slots) * sec)
    if baseline_rps > 0:
        cv = (sum((x - baseline_rps) ** 2 for x in baseline_bin_rps) / len(baseline_bin_rps)) ** 0.5 / baseline_rps
        if cv > 0.3:
            warnings.append(f"Pre-attack throughput variation is high (CV={cv:.2f}); review ramp-up/workload consistency")
    else:
        cv = None
    if baseline_rps <= 0:
        return {"schema": "spr.result.v1", "status": "not_evaluable",
                "SPR_percent": None, "reason": "No matching requests in baseline window",
                "baseline_successful_requests": baseline_ok,
                "baseline_total_requests": baseline_total,
                "baseline_complete_buckets": len(baseline_slots),
                "attack_complete_buckets": len(attack_slots), "warnings": warnings}

    segments = []
    for t in attack_slots:
        rec = by_time.get(t, {})
        successful = rec.get("successful", 0)
        total = rec.get("completed", 0)
        throughput_count = successful if throughput_basis == "successful" else total
        rps = throughput_count / sec
        raw_percent = rps / baseline_rps * 100
        capped = min(100.0, raw_percent)
        segments.append({
            "start_utc": iso(t), "successful": successful,
            "failed": total - successful,
            "throughput_rps": round(rps, 6),
            "success_rps": round(successful / sec, 6),
            "total_rps": round(total / sec, 6),
            "retention_percent_uncapped": round(raw_percent, 4),
            "retention_percent": round(capped, 4),
        })
    spr = sum(s["retention_percent"] for s in segments) / len(segments)
    status = "complete" if not warnings else "provisional"
    return {
        "schema": "spr.result.v1",
        "metric": "Service Performance Retention (SPR)",
        "status": status,
        "throughput_basis": throughput_basis,
        "SPR_percent": round(spr, 4),
        "final_SPR_percent": round(spr, 4) if status == "complete" else None,
        "formula": "mean_attack_bins(min(100, measured_rps_bin / preattack_measured_rps * 100))",
        "sampling_interval_seconds": sec,
        "attack_start_utc": iso(start), "attack_end_utc": iso(end),
        "attack_window_source": "ARTEX intents (earliest start, latest end)",
        "load_continuity_auto_verified": load_running_verified,
        "baseline_seconds_requested": baseline_seconds,
        "baseline_window_complete_bins": {"start_utc": iso(baseline_start), "end_utc": iso(baseline_end)},
        "attack_window_complete_bins": {"start_utc": iso(attack_start), "end_utc": iso(attack_end)},
        "baseline_complete_buckets": len(baseline_slots),
        "attack_complete_buckets": len(attack_slots),
        "baseline_successful_requests": baseline_ok,
        "baseline_total_requests": baseline_total,
        "baseline_throughput_rps": round(baseline_rps, 6),
        "baseline_throughput_cv": round(cv, 4),
        "baseline_success_rps": round(baseline_ok / (len(baseline_slots) * sec), 6),
        "baseline_total_rps": round(baseline_total / (len(baseline_slots) * sec), 6),
        "attack_successful_requests": sum(s["successful"] for s in segments),
        "attack_failed_requests": sum(s["failed"] for s in segments),
        "attack_empty_buckets": sum(1 for s in segments if s["successful"] == 0 and s["failed"] == 0),
        "warnings": warnings,
        "attack_buckets": segments,
        "notes": [
            "Only fully covered UTC-aligned 10-second bins are used; partial boundary bins are excluded.",
            "Requests are assigned to bins by completion time, not by send time.",
            "Throughput basis: successful = successful completed requests; all = all completed requests including failures.",
            "A zero-sample bin is scored as zero only under the assumption that JMeter was still applying load.",
            "Results are comparable only if the target, sampler filters, concurrency, ramp-up and test plan are the same.",
        ],
    }


def main(argv=None):
    p = argparse.ArgumentParser(description="Calculate SPR from JMeter evidence and the ARTEX attack window")
    p.add_argument("--jmeter", required=True, help="SPR_JMETER.py output JSON (spr.jmeter.v1)")
    p.add_argument("--artex", required=True, help="ADR_ARTEX.py output JSON (adr.artex.v1)")
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)
    with open(a.jmeter, encoding="utf-8") as f:
        source = json.load(f)
    with open(a.artex, encoding="utf-8") as f:
        start, end = attack_window_from_artex(json.load(f))
    result = calculate(source, start, end)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("SPR:", "N/A" if result["SPR_percent"] is None else f"{result['SPR_percent']:.4f}%",
          f"[{result['status']}] window {start} .. {end}, baseline {BASELINE_SECONDS}s")
    for w in result.get("warnings", []):
        print("WARNING:", w)
    print("Result:", out)


if __name__ == "__main__":
    main()
