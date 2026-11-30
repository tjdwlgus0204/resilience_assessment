#!/usr/bin/env python3
"""Extract 10-second *completed* HTTP sampler throughput from JMeter CSV JTL.

No network, no mutation of the input file. The timestamp meaning must match the
JMeter sampleresult.timestamp.start property (start=true, end=false).
"""
import argparse
import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


def utc_iso_ms(epoch_ms):
    return datetime.fromtimestamp(epoch_ms / 1000, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="JMeter JTL to SPR evidence (10-second buckets)")
    p.add_argument("--jtl", required=True, help="CSV JTL path; requires timeStamp, elapsed, success")
    p.add_argument("--out", required=True, help="output JSON file")
    p.add_argument("--bucket-seconds", type=int, default=10)
    p.add_argument("--timestamp-mode", choices=["start", "end"], default="end",
                   help="JMeter sampleresult.timestamp.start=true => start; false => end (default)")
    p.add_argument("--label", action="append", default=[], help="exact JMeter sampler label, may repeat")
    p.add_argument("--url-contains", default="", help="optional JTL URL substring filter")
    return p.parse_args(argv)


def collect(jtl, bucket_seconds=10, timestamp_mode="end", labels=None, url_contains=""):
    if bucket_seconds <= 0:
        raise ValueError("bucket_seconds must be positive")
    labels = set(labels or [])
    counts = defaultdict(lambda: [0, 0])  # completed, successful completed
    rows_total = rows_included = rows_invalid = rows_filtered = 0
    earliest_started = latest_completed = None
    labels_seen = Counter()
    with open(jtl, "r", newline="", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError("Empty JTL or missing CSV header")
        required = {"timeStamp", "elapsed", "success"}
        if not required.issubset(reader.fieldnames):
            raise ValueError(f"JTL is missing columns: {', '.join(sorted(required-set(reader.fieldnames)))}")
        if labels and "label" not in reader.fieldnames:
            raise ValueError("--label requires the label column")
        if url_contains and "URL" not in reader.fieldnames:
            raise ValueError("--url-contains requires the URL column")
        for row in reader:
            rows_total += 1
            label = (row.get("label") or "").strip()
            if labels and label not in labels:
                rows_filtered += 1
                continue
            if url_contains and url_contains not in (row.get("URL") or ""):
                rows_filtered += 1
                continue
            try:
                stamp = int(row["timeStamp"])
                elapsed = int(row["elapsed"])
                if stamp < 0 or elapsed < 0:
                    raise ValueError("invalid timestamp/elapsed")
                success = (row["success"] or "").strip().lower()
                if success not in ("true", "false"):
                    raise ValueError("success not boolean")
            except (ValueError, TypeError, OverflowError):
                rows_invalid += 1
                continue
            start = stamp if timestamp_mode == "start" else stamp - elapsed
            completed = stamp + elapsed if timestamp_mode == "start" else stamp
            if start < 0 or completed < 0:
                rows_invalid += 1
                continue
            slot_ms = completed // (bucket_seconds * 1000) * (bucket_seconds * 1000)
            counts[slot_ms][0] += 1
            if success == "true":
                counts[slot_ms][1] += 1
            rows_included += 1
            labels_seen[label] += 1
            earliest_started = start if earliest_started is None else min(earliest_started, start)
            latest_completed = completed if latest_completed is None else max(latest_completed, completed)
    if rows_included == 0:
        raise ValueError("No valid matching rows; verify JTL columns, label and URL filters")
    buckets = []
    for ms, (total, ok) in sorted(counts.items()):
        buckets.append({
            "start_utc": utc_iso_ms(ms),
            "completed": total,
            "successful": ok,
            "failed": total - ok,
            "successful_rps": round(ok / bucket_seconds, 6),
            "total_rps": round(total / bucket_seconds, 6),
        })
    return {
        "schema": "spr.jmeter.v1", "bucket_seconds": bucket_seconds,
        "timestamp_mode": timestamp_mode,
        "metric_input": "completed_successful_http_requests_per_second",
        "source_file": str(Path(jtl).resolve()),
        "labels_selected": sorted(labels), "url_contains_filter": url_contains or None,
        "rows_total": rows_total, "rows_included": rows_included,
        "rows_filtered": rows_filtered, "rows_invalid": rows_invalid,
        "first_sample_started_utc": utc_iso_ms(earliest_started),
        "last_sample_completed_utc": utc_iso_ms(latest_completed),
        "labels_seen": dict(labels_seen.most_common(20)),
        "buckets": buckets,
    }


def main(argv=None):
    args = parse_args(argv)
    d = collect(args.jtl, args.bucket_seconds, args.timestamp_mode, args.label, args.url_contains)
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"JMeter: {d['rows_included']:,} samples, {len(d['buckets'])} nonempty buckets -> {target}")
    print(f"  first_sample_started_utc = {d['first_sample_started_utc']}")
    print(f"  last_sample_completed_utc = {d['last_sample_completed_utc']}")
    if d["rows_invalid"]:
        print(f"  WARNING: skipped {d['rows_invalid']} invalid JTL rows")


if __name__ == "__main__":
    main()
