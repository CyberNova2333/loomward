#!/usr/bin/env python3
"""Regenerate project-authored SVG/text while preserving the bundled viewer.

Run from the repository: python3 docs-site/scripts/render-architecture.py [--check]
The JSON is the source of project facts; the existing HTML supplies its viewer.
No browser, network request, third-party package, or application code is needed.
"""
from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET


def esc(value):
    return html.escape(str(value), quote=True)


def svg_span(document):
    start = re.search(r'<svg\b[^>]*aria-labelledby="archify-diagram-title archify-diagram-description"[^>]*>', document)
    if not start:
        raise ValueError('Expected one Archify project SVG')
    depth = 0
    for match in re.finditer(r'<(/?)svg\b[^>]*>', document[start.start():]):
        depth += -1 if match.group(1) else 1
        if depth == 0:
            return start.start(), start.start() + match.end()
    raise ValueError('Unclosed project SVG')


def render_svg(data):
    nodes = data['nodes']
    ids = {n['id'] for n in nodes}
    if len(ids) != len(nodes):
        raise ValueError('Duplicate node ID')
    width, height = data.get('size', [1120, 720])
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" lang="zh-CN" aria-labelledby="archify-diagram-title archify-diagram-description" data-animation="trace" data-preset="classic" data-quality-profile="showcase" data-node-ui="" data-reader-fit="intrinsic-height" data-reader-min-text="10" data-reader-primary-text="17">',
           f'<title id="archify-diagram-title">{esc(data["title"])}</title>',
           f'<desc id="archify-diagram-description">{esc(data["description"])}</desc>',
           '<defs><marker id="arrowhead" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M 0 0 L 10 4 L 0 8 z" class="m-default"/></marker><pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M 40 0 L 0 0 0 40" class="c-grid" stroke-width="0.5"/></pattern></defs>',
           '<rect width="100%" height="100%" fill="url(#grid)"/>',
           '<!-- Project-authored relationships: generated from docs-site/diagrams/architecture.json. -->']
    for index, edge in enumerate(data['edges']):
        if edge['from'] not in ids or edge['to'] not in ids:
            raise ValueError('Dangling edge')
        points = edge['points']
        if len(points) < 2:
            raise ValueError('An edge needs at least two points')
        path = 'M ' + ' L '.join(f'{x} {y}' for x, y in points)
        coords = ';'.join(f'{x},{y}' for x, y in points)
        common = f'data-edge-from="{esc(edge["from"])}" data-edge-to="{esc(edge["to"])}" data-edge-label="{esc(edge["label"])}" data-edge-key="{index}"'
        style = 'a-dashed' if edge.get('dashed') else 'a-default'
        out.append(f'<path {common} data-edge-id="e{index + 1}" data-composition-points="{coords}" data-composition-independent="true" d="{path}" class="{style}" stroke-width="1.7" fill="none" marker-end="url(#arrowhead)"/>')
        x, y = edge['labelAt']
        label_width = max(56, sum(12 if ord(c) > 127 else 7 for c in edge['label']) + 16)
        out.append(f'<g {common}><rect x="{x - label_width / 2:g}" y="{y - 16}" width="{label_width}" height="23" rx="5" class="c-mask"/><text x="{x}" y="{y}" text-anchor="middle" class="t-muted" font-size="12">{esc(edge["label"])}</text></g>')
    out.append('<!-- Project-authored nodes and semantic-passport metadata. -->')
    for node in nodes:
        x, y = node['at']
        w, h = node.get('size', [250, 100])
        sub = node.get('sublabel', [])
        if isinstance(sub, str):
            sub = [sub]
        context = node['context']
        label = node['label']
        kind = node['kind']
        if kind not in {'frontend', 'backend', 'database', 'cloud', 'security', 'external', 'messagebus'}:
            raise ValueError('Unknown node kind')
        semantic = f'{label} · {" / ".join(sub)} · {context}'
        out.append(f'<g id="node-{esc(node["id"])}" data-node-id="{esc(node["id"])}" data-node-label="{esc(label)}" data-node-kind="{kind}" data-node-sublabel="{esc(" / ".join(sub))}" data-node-context="{esc(context)}" tabindex="0" role="button" aria-pressed="false" aria-label="{esc(semantic)}">')
        out.append(f'<title>{esc(semantic)}</title><rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" class="c-{kind}" stroke-width="1.4"/>')
        out.append(f'<text x="{x + w / 2:g}" y="{y + 31}" text-anchor="middle" class="t-primary" font-size="17" font-weight="650">{esc(label)}</text>')
        for i, text in enumerate(sub):
            out.append(f'<text x="{x + w / 2:g}" y="{y + 57 + i * 20}" text-anchor="middle" class="t-muted" font-size="12">{esc(text)}</text>')
        out.append('</g>')
    legend = {'frontend': '应用入口', 'backend': '处理模块', 'database': '持久化', 'cloud': '云服务', 'security': '策略与校验', 'external': '外部系统', 'messagebus': '消息通道'}
    out.append('<g data-legend="" data-legend-bridge="">')
    kinds = list(dict.fromkeys(n['kind'] for n in nodes))
    for i, kind in enumerate(kinds):
        x, y = 60 + i * 140, height - 32
        out.append(f'<g data-legend-semantic-kind="{kind}" data-legend-kind="{kind}" data-legend-label="{legend[kind]}" data-legend-x="{x}" data-legend-baseline="{y}" data-legend-width="130"><rect x="{x}" y="{y - 10}" width="16" height="10" rx="2" class="c-{kind}"/><text x="{x + 23}" y="{y}" class="t-muted" font-size="12">{legend[kind]}</text></g>')
    out.append('</g></svg>')
    result = '\n'.join(out)
    ET.fromstring(result)
    return result


def render(document, data):
    start, end = svg_span(document)
    styles = re.findall(r'<style\b[^>]*>[\s\S]*?</style>', document[start:end])
    svg = render_svg(data)
    if styles:
        svg = svg.replace('</svg>', '\n' + '\n'.join(styles) + '\n</svg>')
    document = document[:start] + svg + document[end:]
    document, count = re.subn(r'<title>[^<]*</title>', lambda _: '<title>' + esc(data['title']) + ' Diagram</title>', document, count=1)
    if count != 1:
        raise ValueError('Missing document title')
    document = re.sub(r'<h1>[^<]*</h1>', lambda _: '<h1>' + esc(data['title']) + '</h1>', document, count=1)
    document = re.sub(r'<p class="subtitle">[\s\S]*?</p>', lambda _: '<p class="subtitle">' + esc(data['description']) + '</p>', document, count=1)
    cards = ['<!-- Info Cards -->', '<div class="cards">']
    for card in data['cards']:
        cards.append('<div class="card"><div class="card-header"><div class="card-dot emerald"></div><h3>' + esc(card['title']) + '</h3></div><ul>')
        cards.extend('<li>' + esc(line) + '</li>' for line in card['items'])
        cards.append('</ul></div>')
    cards.append('</div>\n    ')
    document, count = re.subn(r'<!-- Info Cards -->[\s\S]*?(?=<nav\b[^>]*\bid="node-outline")', lambda _: '\n'.join(cards), document, count=1)
    if count != 1:
        raise ValueError('Missing project information-card region')
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    site = Path(__file__).resolve().parents[1]
    source = site / 'diagrams/architecture.json'
    data = json.loads(source.read_text(encoding='utf-8'))
    name = data['html']
    if Path(name).name != name or not name.endswith('.html'):
        raise ValueError('HTML must be an adjacent diagram filename')
    target = site / 'public/diagrams' / name
    current = target.read_bytes().decode('utf-8')
    result = render(current, data)
    if args.check:
        if result != current:
            raise SystemExit('Diagram differs from its project source; run without --check.')
        print(f'OK: {len(data["nodes"])} nodes, {len(data["edges"])} relationships; SVG and source agree.')
    else:
        target.write_bytes(result.encode('utf-8'))
        print(f'Rendered {name}; bundled viewer preserved.')


if __name__ == '__main__':
    main()
