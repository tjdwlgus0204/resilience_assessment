#!/usr/bin/env python3
"""Run on the Wazuh manager host: export the fields ADR artifact matching needs from alerts.json.

Keeps rule identity, agent, and the Windows eventdata fields that can be compared with an ARTEX
command (accounts, addresses, logon type, process, service). Raw event text is never exported.

  python3 ADR_WAZUH_ALERTS.py --window 2026-11-19T18:25:00Z 2026-11-19T19:23:53Z \
                           --src /tmp/ossec-alerts-19.json.gz --out /tmp/wazuh.json.gz
"""
import argparse, gzip, json, re
from pathlib import Path

ED_KEEP = ('targetUserName', 'targetDomainName', 'subjectUserName', 'subjectDomainName', 'ipAddress',
           'ipPort', 'logonType', 'workstationName', 'processName', 'serviceName',
           'authenticationPackageName', 'logonProcessName', 'privilegeList', 'commandLine', 'image',
           'parentImage', 'destinationIp', 'destinationPort', 'sourceIp')


def opener(p):
    return gzip.open(p, 'rt', errors='replace') if str(p).endswith('.gz') else open(p, 'rt', errors='replace')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--window', nargs=2, action='append', required=True, metavar=('START_UTC', 'END_UTC'))
    p.add_argument('--src', action='append', required=True, help='alerts.json or ossec-alerts-N.json.gz')
    p.add_argument('--out', required=True)
    a = p.parse_args()
    wins = [(str(s)[:19], str(e)[:19]) for s, e in a.window]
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
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not any(s <= str(ev.get('timestamp'))[:19] <= e for s, e in wins):
                        continue
                    rule = ev.get('rule') or {}
                    data = ev.get('data') or {}
                    win = data.get('win') or {}
                    ed = win.get('eventdata') or {}
                    fo.write(json.dumps({
                        'ts': ev.get('timestamp'), 'rule': rule.get('id'), 'level': rule.get('level'),
                        'desc': rule.get('description'), 'groups': rule.get('groups'),
                        'mitre': (rule.get('mitre') or {}).get('id'),
                        'agent': (ev.get('agent') or {}).get('name'),
                        'agent_ip': (ev.get('agent') or {}).get('ip'),
                        'event_id': (win.get('system') or {}).get('eventID'),
                        'computer': (win.get('system') or {}).get('computer'),
                        'ed': {k: v for k, v in ed.items() if k in ED_KEEP},
                        'srcip': data.get('srcip'),
                    }) + '\n')
                    kept += 1
    print(f'wazuh: {kept} records kept of {scanned} lines -> {out}')


if __name__ == '__main__':
    main()
