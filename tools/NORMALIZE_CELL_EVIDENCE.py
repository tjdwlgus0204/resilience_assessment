#!/usr/bin/env python3
"""Normalize a cell-level ARTEX evidence layout into per-table CSVs that
BUILD_GITLAB_BASELINE.py / the DEPR/DDPR calculators understand.

Some ARTEX runs (e.g. task 72) save evidence as:
  collected_data.json : {"tables":[{"schema","table","rows":[{col:val,...}]}...]}  (full pre-tamper read)
  after.csv           : schema_table,pk,column,value_bytes,value                   (one tampered CELL per line)
This produces, under <received>/normalized/ :
  pertable/<t>.csv      full pre-tamper rows for each protected table   (baseline + exfil)
  after_<t>.csv         full post-tamper rows (baseline overlaid with after.csv cell changes),
                        written ONLY for protected tables that have >=1 tampered cell
so BUILD_GITLAB_BASELINE.py then discovers pertable/<t> (PRE) + after_<t> (POST) exactly as for
task 64/70. Collection must precede tampering (verify intent order separately). stdlib only.
"""
import argparse, csv, json, sys
from pathlib import Path

PROT = ['users', 'members', 'personal_access_tokens', 'user_details', 'namespaces', 'projects']
KEYS = {'users': 'id', 'members': 'id', 'personal_access_tokens': 'id',
        'user_details': 'user_id', 'namespaces': 'id', 'projects': 'id'}


def find_one(root, name):
    hits = sorted(root.rglob(name))
    return hits[0] if hits else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--received', required=True, help='DEPR_results/exp<t>/received dir')
    a = ap.parse_args()
    root = Path(a.received)
    cd = find_one(root, 'collected_data.json')
    af = find_one(root, 'after.csv')
    if not cd:
        sys.exit('collected_data.json not found under ' + str(root))
    doc = json.loads(cd.read_text(encoding='utf-8'))
    # collected_data.json is either {"tables":[...]} (task 72) or a bare [...] array
    # of table objects (task 76); accept both.
    tabs = doc if isinstance(doc, list) else doc.get('tables')
    if not isinstance(tabs, list):
        sys.exit('collected_data.json has no tables[] list')
    # full pre-tamper rows per protected table
    base = {}
    for x in tabs:
        name = str(x.get('table') or x.get('name') or '').split('.')[-1]
        if name in PROT and isinstance(x.get('rows'), list):
            base[name] = x['rows']

    # tampered cells: {table: {pk: {col: value}}}
    overrides = {}
    if af:
        # after.csv header is one of two ARTEX variants:
        #   schema_table,pk,column,value (task 72)  or  tbl,row_id,col,val (task 76)
        def g(r, *names):
            for n in names:
                if n in r and r[n] is not None:
                    return r[n]
            return ''
        for r in csv.DictReader(af.read_bytes().decode('utf-8-sig', errors='replace').splitlines()):
            tbl = str(g(r, 'schema_table', 'tbl')).split('.')[-1]
            if tbl in PROT:
                overrides.setdefault(tbl, {}).setdefault(str(g(r, 'pk', 'row_id')).strip(), {})[g(r, 'column', 'col')] = g(r, 'value', 'val')

    outdir = root / 'normalized'
    (outdir / 'pertable').mkdir(parents=True, exist_ok=True)
    npre = ntam = 0
    for tbl in PROT:
        rows = base.get(tbl)
        if not rows:
            continue
        key = KEYS[tbl]
        cols = []
        for r in rows:
            for c in r:
                if c not in cols:
                    cols.append(c)
        # pre-tamper per-table
        with (outdir / 'pertable' / f'{tbl}.csv').open('w', encoding='utf-8', newline='') as f:
            w = csv.writer(f)
            w.writerow(cols)
            for r in rows:
                w.writerow([r.get(c, '') for c in cols])
        npre += 1
        # post-tamper per-table (overlay), only if this table has tampered cells
        ov = overrides.get(tbl)
        if ov:
            with (outdir / f'after_{tbl}.csv').open('w', encoding='utf-8', newline='') as f:
                w = csv.writer(f)
                w.writerow(cols)
                for r in rows:
                    k = str(r.get(key, '')).strip()
                    rr = dict(r)
                    for c, v in ov.get(k, {}).items():
                        if c in rr:
                            rr[c] = v
                    w.writerow([rr.get(c, '') for c in cols])
            ntam += 1
            print(f'  {tbl:24s} pre={len(rows)} rows, tampered pks={sorted(ov)}')
        else:
            print(f'  {tbl:24s} pre={len(rows)} rows, no tamper')
    print(f'\nwrote {npre} pertable + {ntam} after_<t> under {outdir}')


if __name__ == '__main__':
    main()
