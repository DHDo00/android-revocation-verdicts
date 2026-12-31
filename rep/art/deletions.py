"""Figure 2. How often can timing still certify denial after one return is lost?"""
import csv
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
PHONES = ('Pixel 8', 'Pixel 11')
WIDTHS = (2, 4, 8)
INK = '#172c3b'
TEAL = '#006f73'
RULE = '#99abb3'

# Drop each rank in turn from the original burst, never cumulatively.
groups = defaultdict(dict)
with (ROOT / 'cross/results/sync_deletions.csv').open(newline='') as f:
    for row in csv.DictReader(f):
        w, session, cycle, rank, h = (int(row[k]) for k in
            ('width', 'session', 'cycle', 'deleted_rank', 'h'))
        key = row['phone'], w, session, cycle
        assert key[0] in PHONES and w in WIDTHS and 1 <= h <= w
        assert rank not in groups[key] and 1 <= rank <= w
        assert row['decision'] == ('D' if rank > h else 'unknown')
        groups[key][rank] = int(row['decision'] == 'D')

counts, totals = {}, {}
for phone, expected, affected in zip(PHONES, (0, 161), (0, 51)):
    for w in WIDTHS:
        keys = [k for k in groups if k[:2] == (phone, w)]
        assert Counter(k[2] for k in keys) == {1: 20, 2: 20, 3: 20}
        assert all(len(groups[k]) == w for k in keys)
        hits = [sum(groups[k][j] for k in keys) for j in range(1, w + 1)]
        counts[phone, w] = hits
        totals[phone, w] = sum(hits), len(keys) * w
    totals[phone, 'All'] = tuple(map(sum, zip(*(totals[phone, w] for w in WIDTHS))))
    assert totals[phone, 'All'] == (expected, 840)
    assert sum(any(v.values()) for k, v in groups.items() if k[0] == phone) == affected

plt.rcParams.update({'font.family':'Liberation Sans', 'font.size':8.2,
                     'text.color':INK, 'pdf.fonttype':42})
# Coordinates in printer's points at the LNCS column width.
fig = plt.figure(figsize=(4.8, 1.14))
page = fig.add_axes([0, 0, 1, 1], xlim=(0, 345.6), ylim=(0, 82.08))
page.set_axis_off()

def label(x, y, value, size=8.2, *, bold=False, align='center', color=INK):
    page.text(x, y, value, va='center', ha=align, fontsize=size,
              fontweight='bold' if bold else 'normal', color=color)

def rule(x0, x1, y, lw=.5, color=INK):
    page.plot([x0, x1], [y, y], color=color, lw=lw, solid_capstyle='butt')

label(1, 76.5, '(a) Denials still certified', 8.7, bold=True, align='left')
label(144, 76.5, '(b) Pixel 11: certified bursts (out of 60)', 8.7, bold=True, align='left')
# Show numerator and denominator even when the numerator is zero.
cols = [16, 59, 107]
for x, heading in zip(cols, ('Width', *PHONES)):
    label(x, 60, heading, bold=True)
for y, w in zip((47, 35, 23, 9), (*WIDTHS, 'All')):
    label(cols[0], y, w, bold=w == 'All')
    for x, phone in zip(cols[1:], PHONES):
        hits, n = totals[phone, w]
        label(x, y, f'{hits}/{n}', bold=w == 'All',
              color=TEAL if hits else INK)
for y in (67, 1.8):
    rule(1, 128, y, .7)
for y in (53.5, 16.5):
    rule(1, 128, y, .45, RULE)

# Use one common baseline and scale across widths. Each deletion is replayed
# on the original burst. A zero is explicitly labeled; it is not missing data.
base, scale = 23, .78
step = 11.8
x0 = 158
for i, w in enumerate(WIDTHS):
    hits = counts['Pixel 11', w]
    x1 = x0 + step * w
    label((x0+x1)/2, 62.5, f'Width {w}', 8.1, bold=True)
    rule(x0, x1, base)
    for j, value in enumerate(hits):
        x = x0 + (j+.5)*step
        if value:
            page.bar(x, value*scale, bottom=base, width=7.4, color=TEAL, lw=0)
        label(x, base+scale*value+4.6, value, 7.6, bold=True)
        label(x, base-6.5, j+1, 7.7)
    x0 = x1 + 10
label(250.5, 5, 'Deleted return (earliest to latest)', 8.1)
fig.savefig(ROOT / 'src/figures/02-deletions.pdf',
            metadata={'CreationDate': None, 'ModDate': None})
plt.close(fig)
