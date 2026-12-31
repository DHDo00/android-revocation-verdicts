"""Recompute the native experiments from this directory, without device access."""
import argparse
import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def verify(manifest, figures=True):
    entries = {}
    for line in (ROOT / manifest).read_text().splitlines():
        digest, name = line.split('  ', 1)
        p = ROOT / name
        assert p.resolve().is_relative_to(ROOT) and not p.is_symlink(), name
        assert name not in entries, name
        if not figures and name.endswith('.pdf'):
            continue
        assert hashlib.sha256(p.read_bytes()).hexdigest() == digest, name
        entries[name] = digest
    print(f'{manifest}: {len(entries)} checksums match')
    return entries


def run(*args, folder=ROOT):
    result = subprocess.run(args, cwd=folder, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    if result.returncode:
        raise RuntimeError(f'{args}\n{result.stdout[-2600:]}')
    return result.stdout


def py(*args):
    print('Running', *args, flush=True)
    return run(sys.executable, '-B', *args)


def rows(name):
    with (ROOT / name).open(newline='') as f:
        return list(csv.DictReader(f))


def result_checks():
    for phone, table, correct in (('Pixel 8', 'synchronous', 95), ('Pixel 11', 'p11_synchronous', 92)):
        concurrent = [r for r in rows(f'data/{table}.csv') if r['mode'] == 'barrier']
        assert len(concurrent) == 180
        assert sum(int(r['earliest_correct']) for r in concurrent) == correct
        assert all((r['time_forced'], r['tid_forced'], r['verdict']) == ('0','1','D') for r in concurrent)
        print(f'{phone}: first return {correct}/180; TID 180/180; denial 180/180')

    sql = rows('data/sql_summary.csv')
    tails = rows('data/eager_tails.csv')
    for name, fp, ff, tail_fp, decisions, unanimous in (
            ('phone', 108, 105, 1200, 864, 432),
            ('virtual', 100, 100, 1259, 865, 436),
            ('p11', 94, 92, 1207, 856, 432)):
        batch = {d['scenario']: d for d in sql if d['site']==name and
                 d['stream']=='B' and d['schedule']=='all'}
        for scenario, pair in [('intact', (fp, ff)), ('drop_target', (108, 108))]:
            d = batch[scenario]
            assert (int(d['n']), int(d['reads']), int(d['denials'])) == (432, 216, 216)
            assert (int(d['false_pass']), int(d['false_fail'])) == pair
        t = [d for d in tails if d['site']==name]
        assert len(t) == 8061 and all(int(d['starts_in_tail']) < int(d['width']) for d in t)
        assert sum(int(d['false_pass']) for d in t) == tail_fp
        assert sum(d['prefix_with_full_starts'] in ('D','R') for d in t) == decisions
        assert sum(d['width']==d['eager_left'] and d['schedule'] in ('DD','RR') for d in t) == unanimous
        print(f'{name}: 432 batches, FP/FF {fp}/{ff}; 8061 cuts, {tail_fp} FP, {decisions} certified')

    cpu = {(r['engine'],r['width']):float(r['median_us']) for r in rows('paired/results/cost.csv')}
    assert [round(cpu[e,w], 2) for w in ('8','16') for e in ('prefix','matching')] == [1.23,107.23,1.84,797.64]
    assert round(cpu['prefix','4096']/1000, 3) == .459
    for site, certified in (('p8',417), ('p11',173)):
        stats = json.loads((ROOT / 'onsite/results' / site / 'summary.json').read_text())
        obs = next(e for e in stats['accuracy'] if not e['session'] and e['stream']=='observer' and e['view']=='all')
        assert obs['scan'] == certified and obs['n'] == 432
        notices = rows(f'onsite/results/{site}/notification_counts.csv')
        assert len(notices) == 3 and all((r['starts'],r['observer'],r['appops']) == ('864','864','0') for r in notices)
        print(f'{site}: observer {certified}/432 certified, 2592 notifications, 0 AppOps callbacks')


def main():
    if not __debug__:
        raise RuntimeError('Python assertions must be enabled')
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--numbers-only', action='store_true', help='Run the default numerical checks')
    mode.add_argument('--plots', action='store_true', help='Also build plots with the optional Python packages')
    args = ap.parse_args()
    inputs = verify('SHA256SUMS')
    assert not set(inputs).intersection(line.split('  ',1)[1] for line in (ROOT/'expected.sha256').read_text().splitlines())
    py('pixel/audit_phone.py')
    py('review/tid_baseline.py')
    py('paired/certify.py')
    py('paired/validate.py','phone','virtual','p11')
    py('paired/evaluate.py')
    py('paired/checks.py')
    stress = py('paired/stress.py')
    py('paired/compare.py')
    direct = json.loads(py('paired/audit.py','paired/evidence/phone/logcat1.txt','E','11','2'))
    assert direct['verdict']=='R' and direct['candidates']==1
    witness = json.loads(py('paired/audit.py','paired/evidence/phone/logcat1.txt','B','11','2'))
    assert witness['verdict']=='unknown' and set(witness['example_end_to_start'])=={'D','R'}
    py('verdict.py')
    py('tail_audit.py')
    third = py('p11/replay.py')
    assert 'Pixel 11 subsets: 238464' in third
    assert 'All masks incl. empty and full: 476928' in stress
    assert sum(int(r['projections']) for r in rows('paired/results/subsets.csv')) == 476928
    print('Report subsets: 476928 + 238464 = 715392')
    py('-m','cross.replay')
    print(py('check_evidence.py').strip())
    py('onsite/certify.py')
    print(py('onsite/tie_checks.py').strip())
    for stage in ('pilot','study'):
        py('onsite/verify.py',stage,'p8','p11')
    print(py('onsite/extra.py').strip().splitlines()[-1])
    result_checks()
    if args.plots:
        py('art/plots.py','onsite')
        py('art/deletions.py')
    verify('expected.sha256', figures=args.plots)
    assert verify('SHA256SUMS') == inputs
    print('Native replay complete.')


if __name__ == '__main__':
    main()
