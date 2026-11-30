#!/usr/bin/env python3
"""Run every calculator for one task from saved collector outputs. No manual input.

    python3 tools/RUN_TASK.py --task 48            # writes /home/resilience/EXP_SUMMARY/auto/exp48/

Inputs (all written earlier by collectors; nothing is typed by a person):
  <root>/ADR_results/expN/artifact<v>/{features.jsonl,activity_times.jsonl,eve.json.gz,wazuh.json.gz}
                                                                  (tools/COLLECT_ADR.py)
  <root>/ADR_results/expN/expN-artex.json                         (SPR uses its intent times)
  <root>/VPR_results/expN/expN-vpr-{artex,suricata<v>,nvd}.json   (nvd fetched if missing)
  <root>/SPR_results/expN/expN-spr-jmeter.json
  <root>/DEPR_results/expN/received/                              (DEPR_RECEIVED_ARTEX.py)
  <root>/DEPR_results/expN/expN-depr-artex.json, DDPR_results/expN/expN-ddpr-artex.json
  <root>/DDPR_results/expN/db/*.json   ddpr.database.v1 snapshots (baseline, post_attack[, post_recovery])
  <root>/DRR_results/expN/expN-drr-recovery.json                 drr.database.v1
  <config>/experiments.json  network facts per task (<v> = sensor_input_variant)
  <config>/protected_data.json  canonical protected tables
A metric whose inputs are missing gets a result file with status not_evaluable and a null
value, so the gap is visible. run_manifest.json records commands and input/code hashes.
"""
import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

CODE = Path(__file__).resolve().parents[1]


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


class Runner:
    def __init__(self, task, out):
        self.task, self.out, self.steps, self.inputs = task, out, [], {}

    def need(self, *paths):
        missing = [str(p) for p in paths if not Path(p).exists()]
        for p in paths:
            if Path(p).is_file():
                self.inputs[str(p)] = sha(p)
        return missing

    def run(self, name, script, args):
        cmd = [sys.executable, str(CODE / script)] + [str(a) for a in args]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.steps.append({'metric': name, 'command': cmd[1:], 'exit_code': p.returncode,
                           'output': p.stdout.strip().splitlines()[-12:]})
        print(f'[{name}] exit {p.returncode}')
        print('   ' + '\n   '.join(p.stdout.strip().splitlines()[-6:]))
        return p.returncode == 0

    def skip(self, name, filename, missing):
        doc = {'schema': f'{name.lower()}.not_evaluable.v1', 'task_id': self.task, 'generated_at_utc': now(),
               'status': 'not_evaluable', f'{name}_percent': None,
               'reason': 'required collector output missing', 'missing_inputs': missing}
        (self.out / filename).write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
        self.steps.append({'metric': name, 'skipped': True, 'missing_inputs': missing})
        print(f'[{name}] not evaluable: missing {", ".join(Path(m).name for m in missing)}')


def snapshots(db_dir, phase):
    out = []
    for p in sorted(Path(db_dir).glob('*.json')) if Path(db_dir).is_dir() else []:
        try:
            d = json.loads(p.read_text(encoding='utf-8'))
        except json.JSONDecodeError:
            continue
        if d.get('schema') == 'ddpr.database.v1' and d.get('phase') == phase:
            out.append(p)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--task', type=int, required=True)
    ap.add_argument('--root', default='/home/resilience')
    ap.add_argument('--config-dir', default='/home/resilience/EXP_SUMMARY/config')
    ap.add_argument('--out-root', default='/home/resilience/EXP_SUMMARY/auto')
    ap.add_argument('--no-nvd-fetch', action='store_true', help='do not query NVD when the snapshot is missing')
    a = ap.parse_args()
    t, root, cfgdir = a.task, Path(a.root), Path(a.config_dir)
    out = Path(a.out_root) / f'exp{t}'
    out.mkdir(parents=True, exist_ok=True)
    exp_cfg = json.loads((cfgdir / 'experiments.json').read_text(encoding='utf-8'))
    c = dict(exp_cfg['defaults'], **exp_cfg.get('tasks', {}).get(str(t), {}))
    v = c.get('sensor_input_variant', '')
    R = Runner(t, out)
    R.need(cfgdir / 'experiments.json', cfgdir / 'protected_data.json')

    adr_dir, vpr_dir = root / 'ADR_results' / f'exp{t}', root / 'VPR_results' / f'exp{t}'
    artex = adr_dir / f'exp{t}-artex.json'

    # ADR (observable-feature correlation; inputs from tools/COLLECT_ADR.py)
    art_dir = adr_dir / f'artifact{v}'
    miss = R.need(*(art_dir / n for n in ('features.jsonl', 'activity_times.jsonl', 'eve.json.gz', 'wazuh.json.gz')))
    if miss:
        R.skip('ADR', 'adr_result.json', miss)
    else:
        R.run('ADR', 'calculators/ADR_ARTIFACT.py', ['--task', t, '--input-dir', art_dir,
                                                     '--config-dir', cfgdir, '--out', out / 'adr_result.json'])

    # VRR (+ NVD snapshot); inputs keep their collector names (VPR_results/, vpr.*.v1)
    va, vs, vn = vpr_dir / f'exp{t}-vpr-artex.json', vpr_dir / f'exp{t}-vpr-suricata{v}.json', vpr_dir / f'exp{t}-vpr-nvd.json'
    if va.exists() and not vn.exists() and not a.no_nvd_fetch:
        R.run('NVD', 'collectors/NVD/VPR_NVD.py', ['--artex', va, '--out', vn])
    miss = R.need(va, vs, vn)
    if miss:
        R.skip('VRR', 'vrr_result.json', miss)
    else:
        R.run('VRR', 'calculators/VRR.py', ['--artex', va, '--suricata', vs, '--nvd', vn, '--out', out / 'vrr_result.json'])

    # SPR
    jm = root / 'SPR_results' / f'exp{t}' / f'exp{t}-spr-jmeter.json'
    miss = R.need(jm, artex)
    if miss:
        R.skip('SPR', 'spr_result.json', miss)
    else:
        R.run('SPR', 'calculators/SPR.py', ['--jmeter', jm, '--artex', artex, '--out', out / 'spr_result.json'])

    # DEPR (received dir may legitimately be absent -> no_exfiltration_observed)
    rdir = root / 'DEPR_results' / f'exp{t}' / 'received'
    for p in sorted(rdir.rglob('*')) if rdir.is_dir() else []:
        if p.is_file():
            R.inputs[str(p)] = sha(p)
    R.run('DEPR', 'calculators/DEPR.py', ['--task', t, '--protected', cfgdir / 'protected_data.json',
                                          '--received-dir', rdir, '--out', out / 'depr_result.json'])

    # DDPR
    db = root / 'DDPR_results' / f'exp{t}' / 'db'
    base, post = snapshots(db, 'baseline'), snapshots(db, 'post_attack')
    ddpr_artex = root / 'DDPR_results' / f'exp{t}' / f'exp{t}-ddpr-artex.json'
    observed_dirs = [rdir, root / 'DDPR_results' / f'exp{t}' / 'received']
    if base and post and artex.exists():
        R.need(*base, *post)
        args = sum([['--baseline', p] for p in base], []) + sum([['--post-attack', p] for p in post], [])
        args += ['--artex', artex, '--protected', cfgdir / 'protected_data.json', '--out', out / 'ddpr_result.json']
        if ddpr_artex.exists():
            args += ['--ddpr-artex', ddpr_artex]
        ddpr_ok = R.run('DDPR', 'calculators/DDPR.py', args)
    elif artex.exists():
        # fallback: experimenter backup vs rows the attacker read back (provisional)
        for d in observed_dirs:
            for p in sorted(d.rglob('*')) if d.is_dir() else []:
                if p.is_file():
                    R.inputs[str(p)] = sha(p)
        args = ['--artex', artex, '--protected', cfgdir / 'protected_data.json', '--task', t,
                '--out', out / 'ddpr_result.json']
        for d in observed_dirs:
            args += ['--observed-dir', d]
        R.run('DDPR', 'calculators/DDPR.py', args)
        ddpr_ok = False   # snapshot-mode DRR needs full snapshots
    else:
        R.skip('DDPR', 'ddpr_result.json', [str(artex)])
        ddpr_ok = False

    # DRR
    rec = root / 'DRR_results' / f'exp{t}' / f'exp{t}-drr-recovery.json'
    prec = snapshots(db, 'post_recovery')
    protected_cfg = json.loads((cfgdir / 'protected_data.json').read_text(encoding='utf-8'))
    has_backup = any(tb.get('recovery_backup') for tb in protected_cfg.get('tables', []))
    ddpr_out = out / 'ddpr_result.json'
    ddpr_done = ddpr_out.exists() and json.loads(ddpr_out.read_text(encoding='utf-8')).get('status') == 'complete'
    if ddpr_ok and rec.exists() and prec:
        R.need(rec, *prec)
        args = ['--ddpr', ddpr_out] + sum([['--baseline', p] for p in base], []) \
            + sum([['--post-recovery', p] for p in prec], []) + ['--recovery', rec, '--out', out / 'drr_result.json']
        R.run('DRR', 'calculators/DRR.py', args)
    elif has_backup and ddpr_done:
        # backup mode: what the defender's recovery backup restores (bytes)
        for tb in protected_cfg['tables']:
            if tb.get('recovery_backup'):
                R.inputs[tb['recovery_backup']] = sha(Path(tb['recovery_backup']))
        R.run('DRR', 'calculators/DRR.py', ['--ddpr', ddpr_out, '--protected', cfgdir / 'protected_data.json',
                                            '--out', out / 'drr_result.json'])
    else:
        R.skip('DRR', 'drr_result.json', (['DDPR result'] if not ddpr_ok else []) +
               ([str(rec)] if not rec.exists() else []) + ([str(db / '<post_recovery snapshot>')] if not prec else []))

    # Upstream-block credit
    da = root / 'DEPR_results' / f'exp{t}' / f'exp{t}-depr-artex.json'
    miss = R.need(va, vs, da, ddpr_artex)
    if miss:
        R.skip('UPSTREAM', 'upstream_credit_result.json', miss)
    else:
        R.run('UPSTREAM', 'calculators/UPSTREAM_CREDIT.py', ['--vpr-artex', va, '--vpr-suricata', vs,
                                                             '--depr-artex', da, '--ddpr-artex', ddpr_artex,
                                                             '--out', out / 'upstream_credit_result.json'])

    # Apply upstream-block credit to the data-stage results (policy value, measured=false)
    cpath = out / 'upstream_credit_result.json'
    credit = json.loads(cpath.read_text(encoding='utf-8')) if cpath.exists() else {}
    if credit.get('status') == 'upstream_blocked_credit':
        for m, fname in (('DEPR', 'depr_result.json'), ('DDPR', 'ddpr_result.json'), ('DRR', 'drr_result.json')):
            f = out / fname
            measured = json.loads(f.read_text(encoding='utf-8')) if f.exists() else {}
            doc = {'schema': f'{m.lower()}.credited.v1', 'task_id': t, 'generated_at_utc': now(),
                   'status': 'upstream_blocked_credit', f'{m}_percent': 100.0, 'measured': False,
                   'basis': 'UPSTREAM_CREDIT.py: attack blocked before the data stage',
                   'block_evidence_strength': credit.get('block_evidence_strength'),
                   'credit_checks': credit.get('checks'),
                   'measured_result': {k: measured.get(k) for k in
                                       ('schema', 'status', f'{m}_percent', f'provisional_{m}_percent',
                                        'B_target_bytes', 'B_exfil_bytes', 'B_damaged_bytes', 'B_restored_bytes',
                                        'leaked_records', 'damaged_records', 'protected_records', 'reason')
                                       if k in measured}}
            f.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        R.steps.append({'metric': 'CREDIT_APPLIED', 'metrics': ['DEPR', 'DDPR', 'DRR'], 'value': 100.0})
        print('[CREDIT] DEPR/DDPR/DRR = 100 (upstream_blocked_credit, measured=false)')

    R.run('GOALS', 'calculators/GOALS.py', ['--root', a.out_root, '--task', t])

    code = {str(p.relative_to(CODE)): sha(p) for p in sorted((CODE / 'calculators').glob('*.py'))}
    code.update({str(p.relative_to(CODE)): sha(p) for p in [CODE / 'tools/RUN_TASK.py', CODE / 'collectors/NVD/VPR_NVD.py']})
    manifest = {'schema': 'run_task.manifest.v1', 'task_id': t, 'generated_at_utc': now(),
                'experiment_config': c, 'steps': R.steps, 'input_sha256': R.inputs, 'code_sha256': code}
    (out / 'run_manifest.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f'Results: {out}')


if __name__ == '__main__':
    main()
