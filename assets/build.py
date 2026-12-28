#!/usr/bin/env python3
"""Writes the SVG pictures in this folder: hero-*.svg and flow-*.svg, each in a light and a dark version.

    python3 assets/build.py

The hero shows a recorded run of evals/fixture (case internal-retry), shortened. Standard library only.
"""

from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
THEMES = {
    "dark": {"bg": "#0d1117", "panel": "#161b22", "line": "#30363d", "text": "#e6edf3", "dim": "#8b949e", "ok": "#34d399",
             "no": "#f0883e"},
    "light": {"bg": "#ffffff", "panel": "#f6f8fa", "line": "#d0d7de", "text": "#1f2328", "dim": "#59636e", "ok": "#047857",
              "no": "#b45309"},
}
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
SANS = "system-ui, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"

# (seconds until it appears, colour, text); an empty text is a gap
HERO = [
    (0.3, "text", "› Retry order emails with exponential backoff when the mail server is down."),
    (0, "", ""),
    (1.6, "dim", "  Earlier decisions    decisions retry backoff smtp"),
    (2.6, "dim", "  This project         searched for retry, backoff, smtp, sleep, tenacity"),
    (3.6, "dim", "  Read                 shopdesk/util/retry.py, shopdesk/notify.py"),
    (0, "", ""),
    (5.0, "ok", "✓ Use what you have: shopdesk/util/retry.py"),
    (5.8, "text", "  It already does exponential backoff with jitter, and gives up after 3 attempts."),
    (0, "", ""),
    (7.0, "no", "✗ tenacity, backoff      a new dependency for something you already have"),
    (7.6, "no", "✗ a new loop             a second copy of the same code"),
    (0, "", ""),
    (8.8, "dim", "  Also noted: permanent mail errors would be retried too, so filter those out."),
]


def hero(c: dict[str, str]) -> str:
    rows = []
    for i, (delay, colour, text) in enumerate(HERO):
        if text:
            weight = ' font-weight="600"' if colour == "ok" else ""
            style = f'class="r" style="animation-delay:{delay}s" y="{84 + i * 27}" fill="{c[colour]}"{weight}'
            if text[0] != " ":  # the mark gets its own place: its width differs between fonts
                rows.append(f'<text {style} x="30">{text[0]}</text>')
            rows.append(f'<text {style} x="52" xml:space="preserve">{escape(text[2:])}</text>')
    height = 84 + len(HERO) * 27
    dots = "".join(f'<circle cx="{30 + n * 20}" cy="25" r="6" fill="{c["line"]}"/>' for n in range(3))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 860 {height}" role="img" aria-labelledby="t">'
            '<title id="t">An agent is asked to add retries. It finds a retry helper already in the project and uses it '
            'instead of adding a package.</title>'
            '<style>.r{opacity:0;animation:show .35s ease-out forwards}@keyframes show{to{opacity:1}}'
            '@media (prefers-reduced-motion:reduce){.r{animation:none;opacity:1}}</style>'
            f'<rect x="1" y="1" width="858" height="{height - 2}" rx="12" fill="{c["bg"]}" stroke="{c["line"]}"/>'
            f'<path d="M1 50h858" stroke="{c["line"]}"/>{dots}'
            f'<g font-family="{MONO}" font-size="15">{"".join(rows)}</g></svg>\n')


def flow(c: dict[str, str]) -> str:
    def box(x: int, y: int, w: int, title: str, sub: str, colour: str = "text") -> str:
        edge = c["ok"] if colour == "ok" else c["line"]
        return (f'<rect x="{x}" y="{y}" width="{w}" height="64" rx="10" fill="{c["panel"]}" stroke="{edge}"/>'
                f'<text x="{x + w / 2}" y="{y + 28}" fill="{c[colour]}" font-weight="600">{escape(title)}</text>'
                f'<text x="{x + w / 2}" y="{y + 48}" fill="{c["dim"]}" font-size="12.5">{escape(sub)}</text>')

    def arrow(d: str) -> str:
        return f'<path d="{d}" fill="none" stroke="{c["dim"]}" stroke-width="1.5" marker-end="url(#a)"/>'

    parts = [
        box(10, 90, 170, "New need", "“add retries”"),
        box(230, 90, 180, "Your project", "code, dependencies"),
        box(460, 90, 180, "Packages, GitHub", "find, then check"),
        box(690, 90, 180, "Decision", "saved as a file", "ok"),
        box(230, 206, 180, "Use it", "nothing to add"),
        box(690, 206, 180, "Use, adapt or build", "or stop and ask you"),
        arrow("M180 122h44"), arrow("M410 122h44"), arrow("M640 122h44"),
        arrow("M320 154v46"), arrow("M780 154v46"),
        arrow("M780 90V44H320v40"),
        f'<text x="550" y="34" fill="{c["dim"]}" font-size="12.5">next time, earlier decisions are read first</text>',
        f'<text x="334" y="184" fill="{c["dim"]}" font-size="12.5" text-anchor="start">already there</text>',
    ]
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 880 284" role="img" aria-labelledby="t">'
            '<title id="t">A new need is looked up in your project, then in packages and on GitHub. The decision is saved '
            'and read again next time.</title>'
            f'<defs><marker id="a" viewBox="0 0 8 8" refX="6" refY="4" markerWidth="7" markerHeight="7" orient="auto">'
            f'<path d="M0 0l8 4-8 4z" fill="{c["dim"]}"/></marker></defs>'
            f'<g font-family="{SANS}" font-size="15" text-anchor="middle">{"".join(parts)}</g></svg>\n')


if __name__ == "__main__":
    for name, colours in THEMES.items():
        (HERE / f"hero-{name}.svg").write_text(hero(colours), encoding="utf-8")
        (HERE / f"flow-{name}.svg").write_text(flow(colours), encoding="utf-8")
