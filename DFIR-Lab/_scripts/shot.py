"""Render terminal-style screenshots of real tool output.

Usage: python shot.py spec.json
spec.json: [{"out": "D:/.../x.png", "title": "...", "cmd": "...", "text": "...", "hl": ["regex", ...], "note": "..."}]
"""
import json, sys, re, html
from playwright.sync_api import sync_playwright

CSS = """
body{margin:0;background:#1e1e1e;font-family:Consolas,'Cascadia Mono',monospace;}
.win{margin:0;border:1px solid #444;background:#0c0c0c;display:inline-block;min-width:900px;max-width:1500px}
.bar{background:#2d2d30;color:#ddd;padding:6px 12px;font:13px 'Segoe UI',sans-serif;display:flex;gap:8px;align-items:center}
.dot{width:11px;height:11px;border-radius:50%;display:inline-block}
pre{margin:0;padding:10px 14px;color:#cccccc;font-size:13px;line-height:1.38;white-space:pre-wrap;word-break:break-all}
.cmd{color:#4ec9b0}.ps{color:#dcdcaa}
.hl{background:#5a4a00;color:#fff;font-weight:bold;outline:1px solid #e5c07b}
.note{background:#003a5a;color:#9cdcfe;padding:6px 14px;font:13px 'Segoe UI',sans-serif;border-top:1px solid #444}
"""

def render(spec, page):
    lines = spec['text'].rstrip('\n').split('\n')
    pats = [re.compile(h, re.I) for h in spec.get('hl', [])]
    body = []
    for c in spec['cmd'].split('\n'):
        body.append('<span class="ps">PS&gt; </span><span class="cmd">%s</span>' % html.escape(c))
    for ln in lines:
        e = html.escape(ln)
        if any(p.search(ln) for p in pats):
            e = '<span class="hl">%s</span>' % e
        body.append(e)
    note = '<div class="note">%s</div>' % html.escape(spec['note']) if spec.get('note') else ''
    doc = ('<html><head><meta charset="utf-8"><style>%s</style></head><body><div class="win" id="w">'
           '<div class="bar"><span class="dot" style="background:#ff5f56"></span><span class="dot" style="background:#ffbd2e"></span>'
           '<span class="dot" style="background:#27c93f"></span>&nbsp;%s</div><pre>%s</pre>%s</div></body></html>') % (
        CSS, html.escape(spec['title']), '\n'.join(body), note)
    page.set_content(doc)
    page.locator('#w').screenshot(path=spec['out'])

if __name__ == '__main__':
    specs = json.load(open(sys.argv[1], encoding='utf-8'))
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_page(viewport={'width': 1600, 'height': 900}, device_scale_factor=1)
        for s in specs:
            render(s, pg)
            print('ok', s['out'])
        b.close()
