#!/usr/bin/env python3
"""Run on the Suricata router: export the fields ADR artifact matching needs from eve.json.

Keeps only what a sensor can be compared against (addresses, ports, HTTP host/path/method, rule
identity and severity, flow start). HTTP bodies and payloads are never exported.

  python3 ADR_SURICATA_EVE.py --window 2026-11-19T18:25:00Z 2026-11-19T19:23:53Z \
                         --src /var/log/suricata/eve.json.1.gz --src /var/log/suricata/eve.json \
                         --out /tmp/eve.json.gz
"""
import argparse, gzip, json, re
from pathlib import Path

SKIP = {'stats', 'fileinfo'}


def opener(p):
    return gzip.open(p, 'rt', errors='replace') if str(p).endswith('.gz') else open(p, 'rt', errors='replace')


def iso_prefix(s):
    """eve timestamps are ISO 8601; compare on the leading 19 characters (second resolution)."""
    return str(s)[:19]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--window', nargs=2, action='append', required=True, metavar=('START_UTC', 'END_UTC'),
                   help='ISO 8601 UTC pair, repeatable (one per task)')
    p.add_argument('--src', action='append', required=True, help='eve.json or eve.json.N.gz, repeatable')
    p.add_argument('--out', required=True)
    a = p.parse_args()
    wins = [(iso_prefix(s), iso_prefix(e)) for s, e in a.window]
    for s, e in wins:
        if not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}', s) or e < s:
            p.error(f'bad window: {s} .. {e}')
    kept = scanned = 0
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(out, 'wt') as fo:
        for src in a.src:
            if not Path(src).exists():
                print(f'skip (missing): {src}')
                continue
            with opener(src) as fi:
                for line in fi:
                    scanned += 1
                    ts = line[14:33]                       # fast reject before parsing
                    if not any(s <= ts[:19] <= e for s, e in wins):
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not any(s <= iso_prefix(ev.get('timestamp')) <= e for s, e in wins):
                        continue
                    et = ev.get('event_type')
                    if et in SKIP:
                        continue
                    al = ev.get('alert') or {}
                    ht = ev.get('http') or {}
                    sh = ev.get('ssh') or {}
                    md = al.get('metadata') or {}
                    fo.write(json.dumps({
                        'ts': ev.get('timestamp'), 'et': et,
                        'src': ev.get('src_ip'), 'sp': ev.get('src_port'),
                        'dst': ev.get('dest_ip'), 'dp': ev.get('dest_port'),
                        'proto': ev.get('proto'), 'flow_id': ev.get('flow_id'),
                        'url': ht.get('url'), 'host': ht.get('hostname'), 'method': ht.get('http_method'),
                        'sid': al.get('signature_id'), 'sig': al.get('signature'),
                        'sev': al.get('severity'), 'action': al.get('action'),
                        'sig_sev': (md.get('signature_severity') or [None])[0],
                        'mitre': md.get('mitre_technique_id'),
                        'ssh_client': (sh.get('client') or {}).get('software_version'),
                        'fstart': (ev.get('flow') or {}).get('start'),
                    }) + '\n')
                    kept += 1
    print(f'eve: {kept} records kept of {scanned} lines -> {out}')


if __name__ == '__main__':
    main()
