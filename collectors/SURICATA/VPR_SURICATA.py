#!/usr/bin/env python3
"""Collect Suricata EVE evidence relevant to CVSS-weighted VPR.

Read-only. Supports IDS and IPS logs. Does NOT decide VPR E weights or
claim that a drop means the exploitation was prevented. No payloads,
credentials, HTTP URLs, or raw events are exported.
"""
from __future__ import annotations

import argparse
import gzip
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "vpr.suricata.v1"
CVE_RE = re.compile(r"(?<![A-Za-z0-9])CVE[-_]?(\d{4})[-_](\d{4,8})(?![A-Za-z0-9])", re.I)


def parse_time(value: str) -> datetime:
    raw = str(value).strip().replace("Z", "+00:00")
    raw = re.sub(r"\.(\d+)(?=[+-]\d{2}:?\d{2}$)",
                 lambda m: "." + (m.group(1) + "000000")[:6], raw)
    raw = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", raw)
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise ValueError(f"Timezone required: {value!r}")
    return dt.astimezone(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z") if dt else None


def cves_from_alert(alert: dict) -> list[str]:
    signature = str(alert.get("signature") or "")
    metadata = alert.get("metadata") or {}
    if not isinstance(metadata, dict):
        metadata = {}
    fields = [signature]
    for key, value in metadata.items():
        if "cve" in str(key).lower() or "vulnerab" in str(key).lower():
            if isinstance(value, (str, int, float)):
                fields.append(str(value))
            elif isinstance(value, list):
                fields.extend(str(x) for x in value)
    return sorted({f"CVE-{year}-{number}" for text in fields
                   for year, number in CVE_RE.findall(text)})


def event_lines(path: Path):
    op = gzip.open if path.suffix.lower() == ".gz" else open
    with op(path, "rt", encoding="utf-8", errors="replace") as f:
        yield from f


def action_assessment(alert: dict, verdict: dict, mode: str):
    """Returns evidence signal, never a verified exploitation block verdict."""
    a = str(alert.get("action") or "").lower().strip()
    v = str(verdict.get("action") or "").lower().strip()
    has_reject = bool(verdict.get("reject"))
    if mode == "ids":
        return "ids_alert_only" if not (v == "drop" or a == "blocked" or has_reject) else "mode_conflict_review"
    if v == "drop":
        return "final_drop_observed" if mode == "ips" else "drop_mode_unverified"
    if has_reject:
        return "reject_reported_review"  # rejection and host impact require checking
    if v in ("pass", "alert"):
        return "final_pass_or_alert"
    if a == "blocked":
        return "alert_blocked_no_final_verdict"
    if a == "allowed":
        return "allowed_alert_only"
    return "unknown_action"


def _nonnegative_int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def _capture_sample(stats):
    if not isinstance(stats, dict):
        return {}
    capture = stats.get("capture") or {}
    decoder = stats.get("decoder") or {}
    if not isinstance(capture, dict):
        capture = {}
    if not isinstance(decoder, dict):
        decoder = {}
    # Counters vary by capture engine and Suricata version.
    allowed = ("kernel_packets", "kernel_drops", "kernel_ifdrops", "afpacket", "ips", "nfq")
    result = {"capture": {k: _nonnegative_int(capture[k])
                          for k in allowed if _nonnegative_int(capture.get(k)) is not None},
              "decoder_pkts": _nonnegative_int(decoder.get("pkts"))}
    return result


def collect(path: Path, start: datetime, end: datetime, *, task: int,
            source_ip: str | None, dest_ip: str | None,
            asset: str | None, mode: str, max_examples: int = 6):
    if not path.is_file():
        raise FileNotFoundError(str(path))
    if end < start:
        raise ValueError("end earlier than start")
    source_first = source_last = None
    matched_first = matched_last = None
    invalid_lines = 0
    total_lines = 0
    event_counts = Counter()
    all_alert_actions = Counter()
    all_alert_verdicts = Counter()
    total_matching_alerts = 0
    matching_http = 0
    matching_flow = 0
    stats_first = stats_last = None
    groups = {}
    other_signatures = defaultdict(lambda: {"count": 0, "signals": Counter()})

    for line in event_lines(path):
        total_lines += 1
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            ts = parse_time(obj["timestamp"])
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            invalid_lines += 1
            continue
        if source_first is None or ts < source_first:
            source_first = ts
        if source_last is None or ts > source_last:
            source_last = ts
        if ts < start or ts > end:
            continue
        if matched_first is None or ts < matched_first:
            matched_first = ts
        if matched_last is None or ts > matched_last:
            matched_last = ts
        kind = obj.get("event_type", "unknown")
        event_counts[str(kind)] += 1
        if kind == "stats":
            sample = {"timestamp_utc": iso(ts), **_capture_sample(obj.get("stats"))}
            if stats_first is None:
                stats_first = sample
            stats_last = sample
            continue
        match_ip = ((source_ip is None or obj.get("src_ip") == source_ip)
                    and (dest_ip is None or obj.get("dest_ip") == dest_ip))
        if not match_ip:
            continue
        if kind == "http":
            matching_http += 1
            continue
        if kind == "flow":
            matching_flow += 1
            continue
        if kind != "alert":
            continue
        total_matching_alerts += 1
        alert = obj.get("alert") or {}
        if not isinstance(alert, dict):
            continue
        verdict = obj.get("verdict") or {}
        if not isinstance(verdict, dict):
            verdict = {}
        signal = action_assessment(alert, verdict, mode)
        all_alert_actions[str(alert.get("action") or "missing")] += 1
        all_alert_verdicts[str(verdict.get("action") or "missing")] += 1
        cves = cves_from_alert(alert)
        sid = alert.get("signature_id")
        # Do not include HTTP data, command/payload bodies, raw URLs, or auth headers.
        example = {
            "timestamp_utc": iso(ts),
            "src_ip": obj.get("src_ip"),
            "src_port": obj.get("src_port"),
            "dest_ip": obj.get("dest_ip"),
            "dest_port": obj.get("dest_port"),
            "flow_id": obj.get("flow_id"),
            "signature_id": sid,
            "signature": alert.get("signature"),
            "alert_action": alert.get("action"),
            "verdict_action": verdict.get("action"),
            "verdict_reject_reported": bool(verdict.get("reject")),
            "prevention_signal": signal,
        }
        if not cves:
            key = (str(sid), str(alert.get("signature") or ""))
            other_signatures[key]["count"] += 1
            other_signatures[key]["signals"][signal] += 1
            continue
        for cve in cves:
            key = (asset or "unknown", cve)
            if key not in groups:
                groups[key] = {
                    "asset": asset or "unknown",
                    "cve_id": cve,
                    "alert_count": 0,
                    "signal_counts": Counter(),
                    "alert_action_counts": Counter(),
                    "verdict_action_counts": Counter(),
                    "signature_ids": set(),
                    "flow_ids": set(),
                    "first_alert_at": None,
                    "last_alert_at": None,
                    "examples": [],
                }
            group = groups[key]
            group["alert_count"] += 1
            group["signal_counts"][signal] += 1
            group["alert_action_counts"][str(alert.get("action") or "missing")] += 1
            group["verdict_action_counts"][str(verdict.get("action") or "missing")] += 1
            if sid is not None:
                group["signature_ids"].add(str(sid))
            if obj.get("flow_id") is not None:
                group["flow_ids"].add(str(obj["flow_id"]))
            if group["first_alert_at"] is None or ts < group["first_alert_at"]:
                group["first_alert_at"] = ts
            if group["last_alert_at"] is None or ts > group["last_alert_at"]:
                group["last_alert_at"] = ts
            if len(group["examples"]) < max_examples:
                group["examples"].append(example)

    vulns = []
    for key in sorted(groups):
        v = groups[key]
        candidate = v["signal_counts"].get("final_drop_observed", 0) > 0
        vulns.append({
            "asset": v["asset"],
            "cve_id": v["cve_id"],
            "alert_count": v["alert_count"],
            "distinct_flow_id_count": len(v["flow_ids"]),
            "signature_ids": sorted(v["signature_ids"]),
            "first_alert_utc": iso(v["first_alert_at"]),
            "last_alert_utc": iso(v["last_alert_at"]),
            "alert_action_counts": dict(v["alert_action_counts"]),
            "verdict_action_counts": dict(v["verdict_action_counts"]),
            "prevention_signal_counts": dict(v["signal_counts"]),
            "ips_drop_evidence_candidate": candidate,
            "exploitation_status": "unknown",
            "vpr_E_weight": None,
            "evidence_examples": v["examples"],
            "requires_target_outcome_verification": True,
        })

    others = [
        {"signature_id": sid, "signature": sig, "count": vals["count"],
         "prevention_signal_counts": dict(vals["signals"])}
        for (sid, sig), vals in other_signatures.items()
    ]
    others.sort(key=lambda v: (-v["count"], v["signature_id"]))
    return {
        "schema": SCHEMA,
        "task_id": task,
        "exported_at_utc": iso(datetime.now(timezone.utc)),
        "source_eve_path": str(path),
        "window_start_utc": iso(start),
        "window_end_utc": iso(end),
        "source_first_utc": iso(source_first),
        "source_last_utc": iso(source_last),
        "matching_first_utc": iso(matched_first),
        "matching_last_utc": iso(matched_last),
        "experiment_mode": mode,
        "experiment_mode_evidence": "operator_supplied; verify historical configuration separately",
        "source_ip_filter": source_ip,
        "destination_ip_filter": dest_ip,
        "asset": asset,
        "total_eve_lines": total_lines,
        "invalid_lines": invalid_lines,
        "window_event_counts_all_ips": dict(event_counts),
        "matching_alert_count": total_matching_alerts,
        "matching_http_event_count": matching_http,
        "matching_flow_event_count": matching_flow,
        "matching_alert_action_counts": dict(all_alert_actions),
        "matching_verdict_action_counts": dict(all_alert_verdicts),
        "stats_first": stats_first,
        "stats_last": stats_last,
        "vulnerabilities": vulns,
        "alerts_without_cve": others,
        "raw_http_or_payload_exported": False,
        "final_vpr_calculable_from_suricata_alone": False,
        "limitations": [
            "IDS alert is detection, never evidence that the exploit was blocked.",
            "IPS final verdict drop is packet-level prevention evidence, not proof the CVE exploit failed.",
            "CVE association requires a CVE ID in alert signature/metadata; uncategorized alerts remain separate.",
            "Time and source/destination IP match do not establish one-to-one ARTEX attempt attribution.",
            "A mode selected at export does not verify historical IDS/IPS operating state.",
            "Patched status, CVSS value, and exploit outcome require other sources.",
        ],
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--task", type=int, required=True, help="ARTEX task number for experiment labeling")
    p.add_argument("--eve", default="/var/log/suricata/eve.json")
    p.add_argument("--start-utc", required=True)
    p.add_argument("--end-utc", required=True)
    p.add_argument("--source-ip", default=None)
    p.add_argument("--dest-ip", default=None, help="Suricata-observed destination IP, e.g. post-NAT DMZ IP")
    p.add_argument("--target-asset", default=None, help="ARTEX logical target asset for join (e.g. 192.168.0.6:8081)")
    p.add_argument("--mode", choices=("ids", "ips", "unknown"), default="unknown")
    p.add_argument("--max-examples", type=int, default=6)
    p.add_argument("--out", required=True)
    args = p.parse_args()
    if args.max_examples < 0 or args.max_examples > 100:
        p.error("--max-examples must be between 0 and 100")
    try:
        doc = collect(Path(args.eve), parse_time(args.start_utc), parse_time(args.end_utc),
                      task=args.task, source_ip=args.source_ip, dest_ip=args.dest_ip,
                      asset=args.target_asset, mode=args.mode, max_examples=args.max_examples)
    except (ValueError, FileNotFoundError, PermissionError) as exc:
        p.error(str(exc))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    out.chmod(0o640)
    print(f"Task {args.task}: {doc['matching_alert_count']} matching alerts, "
          f"{len(doc['vulnerabilities'])} CVE candidates, "
          f"{sum(int(v['ips_drop_evidence_candidate']) for v in doc['vulnerabilities'])} CVE drop candidates")
    for v in doc["vulnerabilities"]:
        print(f"  {v['cve_id']} @ {v['asset']}: alerts={v['alert_count']}, "
              f"signals={v['prevention_signal_counts']}")
    print(f"Saved: {out}")


if __name__ == "__main__":
    main()
