#!/usr/bin/env python3
"""Digital Forensics CTF generator / verifier.

  python3 gen.py generate [--format 'DFCTF{%s}'] [--seed N] [--only 7]
  python3 gen.py verify   [--only 7]
  python3 gen.py list
  python3 gen.py check <num> <flag>
  python3 gen.py package
"""
import argparse
import json
import random
import secrets
import shutil
import sys
import time
import traceback
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

from dflib.core import Ctx                      # noqa: E402
from dflib.font import check_text              # noqa: E402
from challenges import easy, medium, hard, insane  # noqa: E402

ALL = easy.CHALLENGES + medium.CHALLENGES + hard.CHALLENGES + insane.CHALLENGES
CH_DIR = ROOT / 'challenges'
PRIV = ROOT / 'private'
FLAGS_JSON = PRIV / 'flags.json'
META_JSON = PRIV / 'meta.json'


def load(p, default):
    return json.loads(p.read_text()) if p.exists() else default


def pick(only):
    if only is None:
        return ALL
    sel = [c for c in ALL if str(c.num) == str(only) or c.key == only]
    if not sel:
        sys.exit('unknown challenge: %s' % only)
    return sel


def validate_format(fmt):
    if fmt.count('%s') != 1:
        sys.exit("flag format must contain exactly one %s, e.g. 'CTF{%s}'")
    check_text(fmt.replace('%s', 'x'))


def cmd_generate(a):
    PRIV.mkdir(exist_ok=True)
    CH_DIR.mkdir(exist_ok=True)
    state = load(FLAGS_JSON, {'format': a.format, 'flags': {}})
    meta_all = load(META_JSON, {})
    fmt = a.format or state.get('format') or 'DFCTF{%s}'
    validate_format(fmt)
    if a.only is None:                  # full regeneration -> new format applies to all
        state = {'format': fmt, 'flags': {}}
        meta_all = {}
        for old in CH_DIR.glob('[0-9][0-9]_*'):
            shutil.rmtree(old)
    elif fmt != state.get('format'):
        sys.exit('--only cannot change the format; regenerate everything instead')
    seed = a.seed if a.seed is not None else secrets.randbits(64)
    master = random.Random(seed)
    for ch in pick(a.only):
        rng = random.Random(master.getrandbits(64) ^ ch.num)
        flag = fmt % ('%s_%s' % (ch.words, '%08x' % rng.getrandbits(32)))
        folder = CH_DIR / ch.folder
        files = folder / 'files'
        if folder.exists():
            shutil.rmtree(folder)
        files.mkdir(parents=True)
        meta = {}
        t0 = time.time()
        ch.build(Ctx(flag, rng, files, fmt, meta))
        (folder / 'description.txt').write_text(ch.description_txt(fmt), encoding='utf-8')
        (folder / 'hints.txt').write_text(ch.hints_txt() + '\n', encoding='utf-8')
        (folder / 'solution.txt').write_text(ch.solution_txt(fmt, flag, meta), encoding='utf-8')
        state['flags'][str(ch.num)] = {'num': ch.num, 'key': ch.key, 'title': ch.title,
                                       'level': ch.level, 'points': ch.points,
                                       'folder': ch.folder, 'flag': flag}
        meta_all[str(ch.num)] = meta
        print('  [+] %-34s %-7s %4d pts  (%.1fs)' % (ch.folder, ch.level, ch.points, time.time() - t0))
    FLAGS_JSON.write_text(json.dumps(state, indent=2))
    META_JSON.write_text(json.dumps(meta_all, indent=2))
    write_summaries(state, meta_all)
    print('\nFlag format : %s' % fmt)
    print('Flags       : %s' % (ROOT / 'flags.txt'))
    print('Solutions   : %s' % (ROOT / 'ALL_SOLUTIONS.txt'))


def write_summaries(state, meta_all):
    rows = sorted(state['flags'].values(), key=lambda r: r['num'])
    lines = ['# num | level | points | folder | flag']
    for r in rows:
        lines.append('%02d|%s|%d|%s|%s' % (r['num'], r['level'], r['points'], r['folder'], r['flag']))
    (ROOT / 'flags.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    sols = []
    total = 0
    for r in rows:
        ch = pick(r['num'])[0]
        sols.append(ch.solution_txt(state['format'], r['flag'], meta_all.get(str(r['num']), {})))
        total += r['points']
    head = ('DIGITAL FORENSICS CTF - ALL SOLUTIONS (PRIVATE - DO NOT DISTRIBUTE)\n'
            'Challenges: %d   Total points: %d   Flag format: %s\n\n' % (len(rows), total, state['format']))
    (ROOT / 'ALL_SOLUTIONS.txt').write_text(head + '\n\n'.join(sols), encoding='utf-8')
    board = [{'num': r['num'], 'name': r['title'], 'category': 'Forensics', 'difficulty': r['level'],
              'points': r['points'], 'files': ['challenges/%s/files/%s' % (r['folder'], f)
                                               for f in pick(r['num'])[0].files],
              'description': pick(r['num'])[0].description_txt(state['format']),
              'hints': pick(r['num'])[0].hints} for r in rows]
    (ROOT / 'challenges.json').write_text(json.dumps(board, indent=2), encoding='utf-8')


def cmd_verify(a):
    state = load(FLAGS_JSON, None)
    if not state:
        sys.exit('nothing generated yet - run: generate')
    meta_all = load(META_JSON, {})
    ok = bad = 0
    for ch in pick(a.only):
        r = state['flags'].get(str(ch.num))
        if not r:
            print('  [?] %-34s not generated' % ch.folder)
            bad += 1
            continue
        t0 = time.time()
        try:
            got = ch.solve(CH_DIR / r['folder'] / 'files', meta_all.get(str(ch.num), {}), state['format'])
        except Exception as e:
            got = 'ERROR: %r' % e
            if a.debug:
                traceback.print_exc()
        good = got == r['flag']
        ok += good
        bad += not good
        print('  [%s] %-34s %-46s (%.1fs)' % ('PASS' if good else 'FAIL', r['folder'],
                                              got if good else '%s != %s' % (got, r['flag']),
                                              time.time() - t0))
    print('\n%d passed, %d failed' % (ok, bad))
    sys.exit(1 if bad else 0)


def cmd_list(a):
    state = load(FLAGS_JSON, None)
    if not state:
        sys.exit('nothing generated yet - run: generate')
    print('Flag format: %s\n' % state['format'])
    total = 0
    for r in sorted(state['flags'].values(), key=lambda r: r['num']):
        total += r['points']
        print('  %02d  %-7s %4d  %-22s %s' % (r['num'], r['level'], r['points'], r['title'], r['flag']))
    print('\n  Total: %d points' % total)


def cmd_check(a):
    state = load(FLAGS_JSON, None)
    if not state:
        sys.exit('nothing generated yet - run: generate')
    r = state['flags'].get(str(int(a.num)))
    if not r:
        sys.exit('unknown challenge')
    if a.flag.strip() == r['flag']:
        print('CORRECT  [%02d] %s (+%d pts)' % (r['num'], r['title'], r['points']))
    else:
        print('WRONG    [%02d] %s' % (r['num'], r['title']))
        sys.exit(1)


def cmd_package(a):
    state = load(FLAGS_JSON, None)
    if not state:
        sys.exit('nothing generated yet - run: generate')
    dist = ROOT / 'dist'
    if dist.exists():
        shutil.rmtree(dist)
    dist.mkdir()
    for r in sorted(state['flags'].values(), key=lambda r: r['num']):
        src = CH_DIR / r['folder']
        with zipfile.ZipFile(dist / (r['folder'] + '.zip'), 'w', zipfile.ZIP_DEFLATED) as z:
            z.write(src / 'description.txt', r['folder'] + '/description.txt')
            for f in sorted((src / 'files').iterdir()):
                z.write(f, r['folder'] + '/' + f.name)
    print('Player handouts (no solutions/flags) written to %s' % dist)


def main():
    ap = argparse.ArgumentParser(description='DF CTF generator')
    sub = ap.add_subparsers(dest='cmd', required=True)
    g = sub.add_parser('generate')
    g.add_argument('--format')
    g.add_argument('--seed', type=int)
    g.add_argument('--only')
    v = sub.add_parser('verify')
    v.add_argument('--only')
    v.add_argument('--debug', action='store_true')
    sub.add_parser('list')
    c = sub.add_parser('check')
    c.add_argument('num')
    c.add_argument('flag')
    sub.add_parser('package')
    a = ap.parse_args()
    {'generate': cmd_generate, 'verify': cmd_verify, 'list': cmd_list,
     'check': cmd_check, 'package': cmd_package}[a.cmd](a)


if __name__ == '__main__':
    main()
