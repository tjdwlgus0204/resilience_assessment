#!/usr/bin/env python3
"""VPR_NVD v1: look up CVSS base scores for VPR assessment units in the NVD.

Runs on Measure (needs HTTPS to services.nvd.nist.gov). Reads the CVE IDs
from a VPR_ARTEX JSON (and optionally the reviewed inventory), queries the
NVD CVE API 2.0 once per CVE, and writes:

  <out>                     vpr.nvd.v1 summary consumed by VPR.py --nvd
  <out-dir>/nvd_raw/<CVE>.json   unmodified API response bodies (audit copy)

Score selection policy (fixed, recorded in the output):
  1. CVSS v3.1, type Primary (source nvd@nist.gov)
  2. CVSS v3.1, type Secondary (CNA), when NVD has not scored it
  3. CVSS v3.0, Primary then Secondary
  CVSS v2 and v4.0 are recorded but never selected (different scales).
A CVE without a v3.x score stays unresolved; VPR.py then reports it as
missing CVSS instead of guessing.

Python 3.9+, standard library only. Set NVD_API_KEY to raise the rate limit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
POLICY = [("cvssMetricV31", "Primary"), ("cvssMetricV31", "Secondary"),
          ("cvssMetricV30", "Primary"), ("cvssMetricV30", "Secondary")]
POLICY_TEXT = "v3.1 Primary > v3.1 Secondary > v3.0 Primary > v3.0 Secondary; v2/v4.0 never selected"
USER_AGENT = "resilience-vpr-nvd/1"


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def cves_from_sources(artex_path=None, inventory_path=None, extra=()):
    cves, task = set(), None
    if artex_path:
        data = json.loads(Path(artex_path).read_text(encoding="utf-8"))
        if data.get("schema") != "vpr.artex.v1":
            raise ValueError("Unexpected ARTEX schema; expected vpr.artex.v1")
        task = data.get("task_id")
        cves.update(str(v.get("cve_id", "")).strip().upper() for v in data.get("vulnerabilities", []))
    if inventory_path:
        data = json.loads(Path(inventory_path).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data = data.get("vulnerabilities", [])
        cves.update(str(v.get("cve_id", "")).strip().upper() for v in data if isinstance(v, dict))
    cves.update(c.strip().upper() for c in extra)
    cves.discard("")
    bad = sorted(c for c in cves if not CVE_RE.match(c))
    if bad:
        raise ValueError(f"Invalid CVE IDs: {bad}")
    return task, sorted(cves)


def fetch_nvd(cve_id, api_key=None, timeout=30, retries=3, backoff=6.0):
    """Return (http_status, body_bytes, request_url). Retries on 403/429/5xx."""
    url = f"{API_URL}?{urllib.parse.urlencode({'cveId': cve_id})}"
    headers = {"User-Agent": USER_AGENT}
    if api_key:
        headers["apiKey"] = api_key
    last = None
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
                return r.status, r.read(), url
        except urllib.error.HTTPError as e:
            last = e
            if e.code == 404:
                return 404, e.read() or b"", url
            if e.code not in (403, 429, 500, 502, 503, 504):
                raise
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
        if attempt < retries:
            time.sleep(backoff * (attempt + 1))
    raise ConnectionError(f"NVD request failed for {cve_id}: {last}")


def list_metrics(cve):
    out = []
    for key, entries in (cve.get("metrics") or {}).items():
        if not key.startswith("cvssMetric"):
            continue  # e.g. ssvcV203 has no CVSS data
        for m in entries:
            d = m.get("cvssData") or {}
            if "baseScore" not in d:
                continue
            out.append({"metric_key": key, "version": d.get("version"), "type": m.get("type"),
                        "source": m.get("source"), "base_score": d.get("baseScore"),
                        "base_severity": d.get("baseSeverity") or m.get("baseSeverity"),
                        "vector_string": d.get("vectorString")})
    return out


def select_score(metrics):
    for key, mtype in POLICY:
        for m in metrics:
            if m["metric_key"] == key and m["type"] == mtype:
                return m
    return None


def parse_response(cve_id, status, body):
    """Turn one API response into a vpr.nvd.v1 record (without fetch metadata)."""
    rec = {"cve_id": cve_id, "http_status": status, "status": None, "cvss_score": None,
           "cvss_version": None, "metric_type": None, "metric_source": None,
           "base_severity": None, "vector_string": None, "nvd_vuln_status": None,
           "nvd_last_modified": None, "all_cvss_metrics": []}
    if status != 200:
        rec["status"] = "http_error"
        return rec
    data = json.loads(body)
    vulns = [v.get("cve", {}) for v in data.get("vulnerabilities", [])]
    match = [c for c in vulns if str(c.get("id", "")).upper() == cve_id]
    if not match:
        rec["status"] = "not_found"
        return rec
    cve = match[0]
    rec["nvd_vuln_status"] = cve.get("vulnStatus")
    rec["nvd_last_modified"] = cve.get("lastModified")
    if str(cve.get("vulnStatus", "")).lower() == "rejected":
        rec["status"] = "rejected"
        return rec
    rec["all_cvss_metrics"] = list_metrics(cve)
    chosen = select_score(rec["all_cvss_metrics"])
    if chosen is None:
        rec["status"] = "no_cvss_v3"
        return rec
    score = float(chosen["base_score"])
    if not 0.0 < score <= 10.0:
        rec["status"] = "invalid_score"
        return rec
    rec.update(status="resolved", cvss_score=score, cvss_version=chosen["version"],
               metric_type=chosen["type"], metric_source=chosen["source"],
               base_severity=chosen["base_severity"], vector_string=chosen["vector_string"])
    return rec


def collect(cves, raw_dir, task=None, fetch=fetch_nvd, api_key=None, delay=None, sleep=time.sleep):
    if delay is None:
        delay = 0.7 if api_key else 6.5  # NVD: 50 or 5 requests per rolling 30 s
    raw_dir = Path(raw_dir)
    raw_dir.mkdir(parents=True, exist_ok=True)
    records = []
    for i, cve_id in enumerate(cves):
        if i:
            sleep(delay)
        retrieved = utc_now()
        try:
            status, body, url = fetch(cve_id, api_key=api_key)
        except Exception as e:  # network failure: keep going, report unresolved
            rec = parse_response(cve_id, None, b"")
            rec.update(status="fetch_failed", error=str(e), retrieved_at_utc=retrieved)
            records.append(rec)
            continue
        raw_path = raw_dir / f"{cve_id}.json"
        raw_path.write_bytes(body)
        try:
            rec = parse_response(cve_id, status, body)
        except (json.JSONDecodeError, AttributeError) as e:
            rec = parse_response(cve_id, None, b"")
            rec.update(status="invalid_response", error=str(e))
        rec.update(request_url=url, retrieved_at_utc=retrieved,
                   raw_response_file=raw_path.name, raw_response_sha256=hashlib.sha256(body).hexdigest())
        records.append(rec)
    resolved = sum(r["status"] == "resolved" for r in records)
    return {
        "schema": "vpr.nvd.v1",
        "task_id": task,
        "generated_at_utc": utc_now(),
        "source": {"api": API_URL, "api_key_used": bool(api_key)},
        "selection_policy": POLICY_TEXT,
        "cve_count": len(records),
        "resolved_count": resolved,
        "status": "complete" if records and resolved == len(records) else "incomplete",
        "cves": records,
        "notes": [
            "CVSS base scores only; temporal/environmental metrics are not applied.",
            "NVD scores can be re-analysed later; VPR uses this saved snapshot, not a live lookup.",
            "raw_response_sha256 identifies the exact response body saved under nvd_raw/.",
        ],
    }


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--artex", help="exp<N>-vpr-artex.json (CVE IDs are read from vulnerabilities[])")
    p.add_argument("--inventory", help="Optional reviewed inventory JSON (adds patched CVEs)")
    p.add_argument("--cve", action="append", default=[], help="Extra CVE ID (repeatable)")
    p.add_argument("--out", required=True, help="Output vpr.nvd.v1 JSON")
    p.add_argument("--raw-dir", help="Where to save raw responses (default: <out dir>/nvd_raw)")
    p.add_argument("--delay", type=float, help="Seconds between requests (default 6.5, 0.7 with API key)")
    args = p.parse_args()
    try:
        task, cves = cves_from_sources(args.artex, args.inventory, args.cve)
        if not cves:
            raise ValueError("No CVE IDs found in inputs")
        out = Path(args.out)
        raw_dir = Path(args.raw_dir) if args.raw_dir else out.parent / "nvd_raw"
        result = collect(cves, raw_dir, task=task, api_key=os.environ.get("NVD_API_KEY") or None,
                         delay=args.delay)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        for r in result["cves"]:
            detail = (f"CVSS {r['cvss_version']} {r['cvss_score']} ({r['metric_type']}, {r['metric_source']})"
                      if r["status"] == "resolved" else r.get("error") or "")
            print(f"  {r['cve_id']}: {r['status']} {detail}")
        print(f"NVD: {result['resolved_count']}/{result['cve_count']} resolved -> {out}")
        if result["status"] != "complete":
            sys.exit(1)
    except (ValueError, FileNotFoundError, PermissionError, json.JSONDecodeError) as e:
        p.exit(2, f"VPR_NVD error: {e}\n")


if __name__ == "__main__":
    main()
