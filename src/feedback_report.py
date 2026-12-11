#!/usr/bin/env python3
import html
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
NAMES = ('b1', 'b2', 'b3')
COLOR = {'b1': 'var(--series-1)', 'b2': 'var(--series-2)', 'b3': 'var(--series-3)'}
STYLE = '''<style>
.viz-root{color-scheme:light;--surface-1:#fff;--text-primary:#191919;--text-secondary:#666;
 --grid:#e6e6e6;--series-1:#257de0;--series-2:#f47230;--series-3:#00b894;--seen:#666;
 --band:rgba(244,114,48,.08);font:13px/1.4 system-ui,sans-serif;color:var(--text-primary)}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) .viz-root{color-scheme:dark;
 --surface-1:#191919;--text-primary:#efefef;--text-secondary:#9c9c9c;--grid:#333;--series-1:#338ced;
 --series-2:#e76624;--series-3:#00a888;--seen:#9c9c9c;--band:rgba(231,102,36,.12)}}
:root[data-theme="dark"] .viz-root{color-scheme:dark;--surface-1:#191919;--text-primary:#efefef;
 --text-secondary:#9c9c9c;--grid:#333;--series-1:#338ced;--series-2:#e76624;--series-3:#00a888;
 --seen:#9c9c9c;--band:rgba(231,102,36,.12)}
.viz-root svg{display:block;max-width:100%;height:auto}
.viz-root .lg{display:flex;gap:14px;flex-wrap:wrap;margin:4px 0 2px;color:var(--text-secondary)}
.viz-root .lg i{display:inline-block;width:14px;height:3px;border-radius:2px;vertical-align:middle;margin-right:5px}
.viz-root .multi{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:18px}
.viz-root h4{margin:8px 0 0;font-size:14px}.viz-root .note{color:var(--text-secondary);margin:2px 0}
.viz-root table{border-collapse:collapse;font-variant-numeric:tabular-nums}
.viz-root td,.viz-root th{padding:3px 8px;border-bottom:1px solid var(--grid);text-align:right}
.viz-root td:first-child,.viz-root th:first-child{text-align:left}
</style>'''


def legend(items):
    return '<div class="lg">' + ''.join(f'<span><i style="background:{c}"></i>{html.escape(n)}</span>'
                                        for n, c in items) + '</div>'


def line_chart(series, x_max, y_max, y_label, band=None, w=360, h=170):
    L, R, T, B = 38, 8, 8, 26
    pw, ph = w - L - R, h - T - B
    sx = lambda x: L + pw * x / x_max
    sy = lambda y: T + ph * (1 - min(y, y_max) / y_max)
    out = [f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="{html.escape(y_label)}">']
    if band:
        out.append(f'<rect x="{sx(band[0]):.1f}" y="{T}" width="{sx(band[1]) - sx(band[0]):.1f}" '
                   f'height="{ph}" fill="var(--band)"><title>b2 slowed to 100 ms/job</title></rect>')
    for k in range(5):
        y = y_max * k / 4
        out.append(f'<line x1="{L}" x2="{w - R}" y1="{sy(y):.1f}" y2="{sy(y):.1f}" stroke="var(--grid)" stroke-width="1"/>'
                   f'<text x="{L - 5}" y="{sy(y) + 4:.1f}" text-anchor="end" font-size="10" fill="var(--text-secondary)">{y:g}</text>')
    step = 5 if x_max > 12 else 2
    for x in range(0, int(x_max) + 1, step):
        out.append(f'<text x="{sx(x):.1f}" y="{h - 10}" text-anchor="middle" font-size="10" fill="var(--text-secondary)">{x}s</text>')
    for name, color, pts, width in series:
        if not pts:
            continue
        d = ' '.join(f'{"M" if i == 0 else "L"}{sx(x):.1f},{sy(y):.1f}' for i, (x, y) in enumerate(pts))
        out.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}" '
                   f'stroke-linejoin="round"><title>{html.escape(name)}</title></path>')
    out.append(f'<text x="{L}" y="{T + 10}" font-size="10" fill="var(--text-secondary)" dx="4">{html.escape(y_label)}</text>')
    out.append('</svg>')
    return ''.join(out)


def per_second(rows, duration, bucket=0.5):
    n = int(duration / bucket)
    counts = {b: [0] * n for b in NAMES}
    for r in rows:
        k = int(r['t'] / bucket)
        if r.get('backend') in counts and k < n:
            counts[r['backend']][k] += 1
    return {b: [((k + 0.5) * bucket, c / bucket) for k, c in enumerate(v)] for b, v in counts.items()}


def trial_figure(result, title):
    trial, rows, tl = result['trial'], result['requests'], result['timeline']
    dur = trial['duration']
    band = tuple(trial['slow_window']) if trial['scenario'] != 'equal' else None
    rates = per_second(rows, dur)
    work = {b: [(r['t'], r['actual'][b]['work']) for r in tl if b in r.get('actual', {}) and r['t'] <= dur] for b in NAMES}
    seen_b2 = [(r['t'], r['seen']['b2']['work']) for r in tl if 'b2' in r.get('seen', {}) and r['t'] <= dur]
    ymax_work = max([10] + [y for v in work.values() for _, y in v])
    ymax_work = ((ymax_work + 9) // 10) * 10
    s = result['summary']
    w = s['slow_window']
    note = (f'{w["done"]}/{w["offered"]} done, {w["busy"]} rejected, {w["timeout"]} timed out; '
            f'p99 {w["p99_ms"]} ms; overrides {s["override_fraction"]:.0%}; '
            f'stale fallbacks {s["kernel_stats"]["stale"]}')
    return (f'<div><h4>{html.escape(title)}</h4><p class="note">{html.escape(note)}</p>'
            + line_chart([(f'{b} new connections/s', COLOR[b], rates[b], 2) for b in NAMES],
                         dur, 140, 'new connections per second (0.5 s bins)', band)
            + line_chart([(f'{b} actual work', COLOR[b], work[b], 2) for b in NAMES]
                         + [('b2 work as the LB saw it', 'var(--seen)', seen_b2, 1.5)],
                         dur, ymax_work, 'jobs waiting+executing', band)
            + '</div>')


TRIAL_TITLES = [
    ('slowdown-maglev', 'Maglev only (no feedback)'),
    ('slowdown-least', 'Least reported work, fresh (50 ms)'),
    ('slowdown-two', 'Two random choices, fresh'),
    ('slowdown-overflow', 'Maglev + overflow, fresh'),
    ('stale-1000ms-least', 'Least work, 1 s old reports'),
    ('stale-1000ms-two', 'Two choices, 1 s old reports'),
    ('stale-1000ms-overflow', 'Overflow, 1 s old reports'),
    ('interrupted-least', 'Least work, telemetry stops 8-14 s'),
]


def table(summary, window):
    head = ('| Trial | done/offered | rejected | timeouts | p50 ms | p99 ms | b1/b2/b3 new conns '
            '| overrides | busiest-backend share (mean/max) | stale fallbacks | report age mean ms |\n'
            '|---|---:|---:|---:|---:|---:|---|---:|---|---:|---:|\n')
    lines = []
    for name, s in summary.items():
        w = s[window]
        a = w['assigned']
        lines.append(f'| {name} | {w["done"]}/{w["offered"]} | {w["busy"]} | {w["timeout"]} | {w["p50_ms"]} | '
                     f'{w["p99_ms"]} | {a["b1"]}/{a["b2"]}/{a["b3"]} | {s["override_fraction"]:.0%} | '
                     f'{s["concentration_mean"]}/{s["concentration_max"]} | {s["kernel_stats"]["stale"]} | '
                     f'{s["seen_age_ms_mean"]} |')
    return head + '\n'.join(lines) + '\n'


def html_table(md):
    rows = [r.strip('|').split('|') for r in md.strip().splitlines() if not r.startswith('|---')]
    out = ['<table>']
    for i, r in enumerate(rows):
        tag = 'th' if i == 0 else 'td'
        out.append('<tr>' + ''.join(f'<{tag}>{html.escape(c.strip())}</{tag}>' for c in r) + '</tr>')
    return ''.join(out) + '</table>'


def main():
    run = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent / 'run' / 'feedback' / 'latest'
    run = run.resolve()
    data = json.loads((run / 'summary.json').read_text())
    summary = data['trials']
    slow = {k: v for k, v in summary.items() if not k.startswith('equal')}
    equal = {k: v for k, v in summary.items() if k.startswith('equal')}
    md = [f'# Load-feedback experiment, {data["meta"]["time_utc"]}\n',
          f'Kernel {data["meta"]["kernel"]}, seed {data["meta"]["seed"]}, quick={data["meta"]["quick"]}. '
          'One run per trial; Poisson arrivals at 120/s, same seed for every policy.\n',
          '## Equal backends (whole trial)\n', table(equal, 'all') if equal else '(not run)\n',
          '## Slowdown window only (b2 at 100 ms/job)\n', table(slow, 'slow_window') if slow else '(not run)\n',
          '## Whole trial, including recovery\n', table(slow, 'all') if slow else '']
    (run / 'summary.md').write_text('\n'.join(md))
    figures = []
    for name, title in TRIAL_TITLES:
        f = run / f'{name}.json'
        if f.exists():
            figures.append(trial_figure(json.loads(f.read_text()), title))
    fragment = ('<div class="viz-root">'
                + legend([('b1', COLOR['b1']), ('b2 (slowed in shaded band)', COLOR['b2']), ('b3', COLOR['b3']),
                          ('b2 work as the LB saw it', 'var(--seen)')])
                + '<div class="multi">' + ''.join(figures) + '</div>'
                + '<h4>Slowdown window</h4>' + (html_table(table(slow, 'slow_window')) if slow else '')
                + '<h4>Equal backends</h4>' + (html_table(table(equal, 'all')) if equal else '')
                + '</div>')
    page = ('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Load-feedback results</title>'
            + STYLE + '</head><body style="margin:20px">\n<!-- FIGURES START -->\n' + STYLE + fragment
            + '\n<!-- FIGURES END -->\n</body></html>\n')
    (run / 'report.html').write_text(page)
    print(f'Wrote {run / "summary.md"} and {run / "report.html"}')


if __name__ == '__main__':
    main()
