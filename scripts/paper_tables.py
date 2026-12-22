#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Stef Halmans, Niklas Höher
# SPDX-License-Identifier: LicenseRef-RUB-SecEng
"""Print the result tables of the paper from the simulation and synthesis runs.

Combines the logs of scripts/run_kat.sh and the reports of synth/run_synth.sh
into Table 4 (rows of this work), Table 5a and Table 5b, in the layout of the
paper. Results that are not available yet are shown as "-". Below each table,
the values that differ from the paper are listed.

Latencies are those of KAT entry 0. The paper measured a different input, so
the PIOP prover and open random evaluation phases, the total latency and the
delay differ (see README.md, "Reproducing the paper").

Usage:
  python3 scripts/paper_tables.py [--kat LOG_DIR] [--synth RESULTS_DIR]
"""

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'synth'))

import summarize_area as area   # noqa: E402
import summarize_kat as kat     # noqa: E402

# Values printed in the paper.
# Table 4: LUT, FF, BRAM, DSP, slices, MHz, Mcycles, ms
PAPER_T4 = {
    'sec1_fast_hp0':  (24851,  9373, 2,   1,  6772, 145.3,  3.58,  24.6),
    'sec1_fast_hp1':  (24073,  9225, 3,   1,  6790, 129.9,  2.75,  21.2),
    'sec1_short_hp0': (24324,  9524, 2.5, 1,  6746, 119.6, 15.19, 127.0),
    'sec1_short_hp1': (24442,  9456, 3,   1,  6882, 130.0,  9.89,  76.1),
    'sec3_fast_hp0':  (32201, 12001, 3,   1,  8822, 135.9,  7.46,  54.9),
    'sec3_fast_hp1':  (32184, 11579, 4,   1,  9029, 121.8,  6.26,  51.4),
    'sec3_short_hp0': (32844, 11615, 3,   1,  8982, 143.3, 58.05, 405.2),
    'sec3_short_hp1': (33749, 11935, 4,   1,  9421, 120.2, 39.94, 332.2),
    'sec5_fast_hp0':  (39331, 15026, 4,   1, 10816, 126.7, 11.03,  87.0),
    'sec5_fast_hp1':  (37719, 15032, 6,   1, 10837, 114.7,  9.46,  82.5),
    'sec5_short_hp0': (39793, 14853, 5,   3, 11414, 124.7, 81.93, 657.1),
    'sec5_short_hp1': (37858, 15721, 6,   3, 11142, 117.6, 58.07, 493.6),
}
T4_COLS = ('LUT', 'FF', 'BRAM', 'DSP', 'Slices', 'MHz', 'Mcycles', 'ms')
T4_FMT = ('{:.0f}', '{:.0f}', '{:g}', '{:.0f}', '{:.0f}', '{:.1f}', '{:.2f}', '{:.1f}')

T5_CONFIGS = ('sec1_fast_hp0', 'sec3_fast_hp0', 'sec5_fast_hp0')

# Table 5a: LUTs, FFs for L1, L3, L5; row order of summarize_area.breakdown()
PAPER_T5A = (
    (3284, 558, 5076, 1070, 7023, 2502),
    (4553, 2964, 4446, 2914, 4451, 2708),
    (172, 0, 300, 0, 797, 8),
    (16855, 5851, 22391, 8017, 27076, 9808),
    (1510, 399, 2094, 533, 2956, 662),
    (4972, 1332, 6061, 1875, 6318, 1865),
    (8925, 3069, 11895, 4135, 14926, 5169),
    (2141, 841, 2720, 983, 2483, 1101),
    (6784, 2228, 9175, 3152, 12443, 4068),
    (3279, 517, 5145, 792, 7278, 1048),
    (1448, 1051, 2341, 1474, 2876, 2112),
    (24864, 9373, 32213, 12001, 39347, 15026),
)

# Table 5b: cycles for L1, L3, L5; row order of summarize_kat.PHASES, then total
PAPER_T5B = (
    (131617, 264618, 377382),
    (370563, 710981, 1114670),
    (799421, 1421165, 2694839),
    (2218668, 4924649, 6528402),
    (61322, 140427, 312605),
    (3581595, 7461845, 11027904),
)


def variant(cfg):
    """sec1_fast_hp0 -> L1-f (HP0), the naming of the paper."""
    sec, par, hp = cfg.split('_')
    return f'L{sec[3]}-{par[0]} ({hp.upper()})'


def load_synth(results_dir):
    """Returns {config: (root node of the area report, run_info dict)}."""
    out = {}
    for cfg in kat.CONFIGS:
        report = os.path.join(results_dir, cfg, area.REPORT)
        if not os.path.isfile(report):
            continue
        info = {}
        info_path = os.path.join(results_dir, cfg, 'run_info.txt')
        if os.path.isfile(info_path):
            with open(info_path) as f:
                info = dict(line.rstrip('\n').split('=', 1) for line in f if '=' in line)
        out[cfg] = (area.parse_hier_report(report), info)
    return out


def clock_period(info):
    """Returns (achieved clock period in ns or None, timing met)."""
    if info.get('mode') != 'impl' or not info.get('wns_ns'):
        return None, True
    period, wns = float(info['period_ns']), float(info['wns_ns'])
    return (period, True) if wns >= 0 else (period - wns, False)


def compare(diffs):
    """Print the comparison with the paper; diffs: (label, measured, paper)
    strings, measured None if there is no result."""
    have = [d for d in diffs if d[1] is not None]
    if not have:
        return
    differ = [d for d in have if d[1] != d[2]]
    print(f'\n{len(have) - len(differ)} of {len(have)} available values are equal to the paper.')
    for label, got, paper in differ:
        rel = f' ({100 * (float(got) / float(paper) - 1):+.1f} %)' if float(paper) else ''
        print(f'  {label}: {got}, paper {paper}{rel}')


def table4(synth, cycles):
    print('Table 4: resource utilization and performance (rows of this work)\n')
    hdr = (f'{"Variant":<11} {"LUT":>6} {"FF":>6} {"BRAM":>5} {"DSP":>4} {"Slices":>7} '
           f'{"MHz":>7} {"Mcycles":>8} {"ms":>7}')
    print(hdr)
    print('-' * len(hdr))
    diffs, not_met = [], []
    for cfg, paper in PAPER_T4.items():
        vals = [None] * 8
        period = None
        if cfg in synth:
            root, info = synth[cfg]
            v = root.vals
            vals[:5] = v['lut'], v['ff'], area.bram(v), v['dsp'], area.slices(v)
            period, met = clock_period(info)
            if period:
                vals[5] = 1000 / period
            if not met:
                not_met.append(variant(cfg))
        if cfg in cycles:
            vals[6] = cycles[cfg] / 1e6
            if period:
                vals[7] = cycles[cfg] * period / 1e6
        cells = [None if x is None else f.format(x) for f, x in zip(T4_FMT, vals)]
        for col, got, f, p in zip(T4_COLS, cells, T4_FMT, paper):
            diffs.append((f'{variant(cfg)} {col}', got, f.format(p)))
        c = [x or '-' for x in cells]
        print(f'{variant(cfg):<11} {c[0]:>6} {c[1]:>6} {c[2]:>5} {c[3]:>4} {c[4]:>7} '
              f'{c[5]:>7} {c[6]:>8} {c[7]:>7}')
    if not_met:
        print(f'\nClock constraint not met for {", ".join(not_met)}: MHz and ms are'
              '\ncomputed from the constraint plus the negative slack.')
    compare(diffs)


def table5a(synth):
    print('\n\nTable 5a: resource usage of each submodule (fast, HP0)\n')
    print(f'{"":<30} {"L1":>13} {"L3":>13} {"L5":>13}')
    hdr = f'{"Submodule":<30}' + f' {"LUTs":>6} {"FFs":>6}' * 3
    print(hdr)
    print('-' * len(hdr))
    columns = [area.breakdown(synth[c][0]) if c in synth else None for c in T5_CONFIGS]
    labels = [label for label, _ in next((c for c in columns if c), [])]
    if not labels:
        print('no synthesis results of the fast HP0 configurations')
    diffs = []
    for i, label in enumerate(labels):
        cells = []
        for col in columns:
            cells += [str(int(col[i][1][k])) if col else None for k in ('lut', 'ff')]
        print(f'{label:<30}' + ''.join(f' {c or "-":>6}' for c in cells))
        for j, (got, p) in enumerate(zip(cells, PAPER_T5A[i])):
            diffs.append((f'{label.strip()} L{(1, 3, 5)[j // 2]} {("LUTs", "FFs")[j % 2]}',
                          got, str(p)))
    compare(diffs)


def table5b(phases, cycles):
    print('\n\nTable 5b: latency of each signing phase (fast, HP0)\n')
    print(f'{"":<24} {"L1":>16} {"L3":>16} {"L5":>16}')
    hdr = f'{"Phase":<24}' + f' {"Cycles":>10} {"%":>5}' * 3
    print(hdr)
    print('-' * len(hdr))
    diffs = []
    rows = list(kat.PHASES) + [(None, 'Total')]
    for i, (key, label) in enumerate(rows):
        line = f'{label:<24}'
        for j, cfg in enumerate(T5_CONFIGS):
            got = None
            if cfg in cycles:
                got = cycles[cfg] if key is None else phases[cfg].get(key)
            if got is None:
                line += f' {"-":>10} {"-":>5}'
            else:
                line += f' {got:>10} {100 * got / cycles[cfg]:>5.1f}'
            diffs.append((f'{label} L{(1, 3, 5)[j]}', None if got is None else str(got),
                          str(PAPER_T5B[i][j])))
        print(line)
    compare(diffs)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--kat', default=os.path.join(ROOT, 'results', 'kat'),
                    help='logs of scripts/run_kat.sh (default: results/kat)')
    ap.add_argument('--synth', default=os.path.join(ROOT, 'synth', 'results'),
                    help='reports of synth/run_synth.sh (default: synth/results)')
    args = ap.parse_args()

    synth = load_synth(args.synth)
    stats = kat.parse_logs(args.kat)
    # A latency only counts if the signature was correct.
    ok = [c for c, s in stats.items() if 0 in s['pass'] - s['fail'] and 0 in s['cycles']]
    cycles = {c: stats[c]['cycles'][0] for c in ok}
    phases = {c: stats[c]['phases'].get(0, {}) for c in ok}
    if not synth and not cycles:
        sys.exit(f'no results in {args.kat} or {args.synth}; run scripts/run_kat.sh '
                 'and synth/run_synth.sh first')

    print(f'Simulation: {len(cycles)} of 12 configurations, synthesis: '
          f'{len(synth)} of 12 configurations\n')
    table4(synth, cycles)
    table5a(synth)
    table5b(phases, cycles)


if __name__ == '__main__':
    main()
