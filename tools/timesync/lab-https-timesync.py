#!/usr/bin/env python3
"""Resilience-lab time master helper (Measure 192.168.0.13).

Outbound NTP (UDP/123) is blocked on this network. This keeps the master clock
near UTC using HTTPS 'Date' headers: it finds the instant the header's second
rolls over (sub-second accuracy, typically +/-0.1 s), takes the median over
several servers, and steps the clock only when all servers agree.
chronyd (local stratum 8) then serves this clock to the lab hosts.
Every run logs its measurement to the journal (identifier lab-https-timesync).
"""
import email.utils
import statistics
import subprocess
import sys
import time
import urllib.request

SERVERS = ['https://www.google.com', 'https://kr.archive.ubuntu.com/ubuntu/',
           'https://www.naver.com', 'https://www.cloudflare.com/']
STEP_THRESHOLD = 0.15   # seconds
MAX_SPREAD = 0.30       # servers must agree within this
MAX_STEP = 300.0        # refuse absurd steps (sanity)


def probe(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'lab-https-timesync/1.0'})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=5) as r:
        t1 = time.time()
        return (t0 + t1) / 2, email.utils.parsedate_to_datetime(r.headers['Date']).timestamp(), t1 - t0


def rollover_offset(url, window=6.0):
    prev = None
    end = time.time() + window
    while time.time() < end:
        mid, srv, rtt = probe(url)
        if prev and srv > prev[1]:
            unc = (mid - prev[0]) / 2 + rtt / 2
            return srv - (prev[0] + mid) / 2, unc
        prev = (mid, srv)
        time.sleep(0.08)
    return None


def main():
    dry = '--dry-run' in sys.argv
    results = []
    for u in SERVERS:
        try:
            r = rollover_offset(u)
            if r and r[1] < 0.3:
                results.append((u, r[0], r[1]))
        except Exception as e:  # one bad server must not stop the run
            print(f'{u}: {type(e).__name__}')
    for u, off, unc in results:
        print(f'{u}: offset {off:+.3f}s +/-{unc:.3f}')
    if len(results) < 3:
        print(f'NO-ACTION: only {len(results)} usable servers')
        return 1
    offs = [o for _, o, _ in results]
    med, spread = statistics.median(offs), max(offs) - min(offs)
    if spread > MAX_SPREAD or abs(med) > MAX_STEP:
        print(f'NO-ACTION: median {med:+.3f}s spread {spread:.3f}s (disagreement or insane offset)')
        return 1
    if abs(med) < STEP_THRESHOLD:
        print(f'OK: median offset {med:+.3f}s (spread {spread:.3f}s) within threshold')
        return 0
    if dry:
        print(f'DRY-RUN: would step clock by {med:+.3f}s')
        return 0
    target = time.time() + med
    subprocess.run(['date', '-u', '-s', '@%.6f' % target], check=True, stdout=subprocess.DEVNULL)
    print(f'STEPPED: clock adjusted by {med:+.3f}s (spread {spread:.3f}s)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
