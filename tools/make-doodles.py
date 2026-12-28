#!/usr/bin/env python3
"""Draws the doodle pattern behind the vault and writes it into app.css.

Our own drawings: locks, keys, nests and friends. Each one sits in a box of about
48 x 48 around 0,0. Run from anywhere: python3 tools/make-doodles.py
"""
import math, os, random, re, sys, urllib.parse

D = {
 "padlock": '<rect x="-16" y="-4" width="32" height="25" rx="5"/><path d="M-10-4v-7a10 10 0 0 1 20 0v7"/><circle cy="6" r="3"/><path d="M0 9v5"/>',
 "open lock": '<rect x="-15" y="-2" width="30" height="23" rx="5"/><path d="M-9-2v-9a9 9 0 0 1 17.500-3"/><path d="M-5 9h10"/>',
 "key": '<circle cx="-12" r="9"/><circle cx="-14" r="2.500"/><path d="M-3 0h25M14 0v8M20 0v6"/>',
 "old key": '<path d="M-14-7a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM-7-2h28v4H-7M12 2v7h6V2"/>',
 "stars": '<rect x="-23" y="-10" width="46" height="20" rx="7"/><path d="M-13-4v8M-16.500-2l7 4M-9.500-2l-7 4M0-4v8M-3.500-2l7 4M3.500-2l-7 4M13-4v8M9.500-2l7 4M16.500-2l-7 4"/>',
 "shield": '<path d="M0-22c6 4 12 6 18 6 0 18-5 30-18 37-13-7-18-19-18-37 6 0 12-2 18-6z"/><path d="M-8 0l6 6 10-12"/>',
 "nest": '<path d="M-22 2c3 22 41 22 44 0M-24 2h48M-17 8l12 4M-6 6l14 6M6 7l11 1M-10 14l10 3"/><path d="M-13 2c-1-15 11-15 11 0M-2 2c0-18 14-18 13 0"/>',
 "egg": '<path d="M0-19c9 0 15 13 15 22A15 15 0 0 1-15 3c0-9 6-22 15-22z"/><path d="M-14 1l6-4 5 5 6-6 5 5 6-4"/>',
 "bird": '<path d="M-18 4c0-12 8-18 17-18 8 0 11 6 11 11l8 3-8 3c-1 9-8 14-15 14-8 0-13-5-13-13z"/><path d="M-18 4l-6-7M-8 2c2 7 9 8 13 2"/><circle cx="3" cy="-6" r="1.200"/>',
 "feather": '<path d="M-17 19C-14-4 2-18 19-19 19-2 7 13-11 13M-17 19L8-8M-4 4l9 1M1-2l9 0"/>',
 "finger": '<path d="M-14 6C-16-12-6-19 1-19c9 0 15 7 14 18M-9 12c-3-14-1-23 9-23 8 0 10 7 9 16M-3 17c-3-10-4-19 3-20 7 0 4 12 3 18M9 14l1-4"/>',
 "eye": '<path d="M-22 0C-12-16 12-16 22 0 12 16-12 16-22 0z"/><circle r="7"/><circle cx="2" cy="-2" r="1.500"/>',
 "card": '<rect x="-22" y="-15" width="44" height="30" rx="5"/><path d="M-22-6h44M-15 6h12M9 6h6"/>',
 "id": '<rect x="-22" y="-16" width="44" height="32" rx="5"/><circle cx="-10" cy="-4" r="5"/><path d="M-18 10c1-9 15-9 16 0M5-6h11M5 1h11M5 8h6"/>',
 "wifi": '<path d="M-20-5c12-12 28-12 40 0M-13 3c8-8 18-8 26 0M-6 10c4-4 8-4 12 0"/><circle cy="17" r="1.800"/>',
 "phone": '<rect x="-12" y="-22" width="24" height="44" rx="5"/><path d="M-3 17h6M-5-3v-3a5 5 0 0 1 10 0v3"/><rect x="-7" y="-3" width="14" height="10" rx="2"/>',
 "laptop": '<rect x="-17" y="-15" width="34" height="23" rx="3"/><path d="M-23 14h46l-4-6h-38zM-6-3l4 4 8-8"/>',
 "chain": '<rect x="-23" y="-7" width="24" height="14" rx="7"/><rect x="-1" y="-7" width="24" height="14" rx="7"/><path d="M-7 0H7"/>',
 "mail": '<rect x="-20" y="-14" width="40" height="28" rx="4"/><path d="M-19-11L0 4l19-15"/>',
 "vault": '<rect x="-20" y="-20" width="40" height="37" rx="5"/><circle cy="-2" r="10"/><circle cy="-2" r="3"/><path d="M0-12v7M0 1v7M-10-2h7M3-2h7M-13 17v5M13 17v5"/>',
 "dice": '<rect x="-15" y="-15" width="30" height="30" rx="7"/><circle cx="-7" cy="-7" r="1.800"/><circle cx="7" cy="7" r="1.800"/><circle r="1.800"/><circle cx="7" cy="-7" r="1.800"/><circle cx="-7" cy="7" r="1.800"/>',
 "at": '<circle r="6.500"/><path d="M6.500-6.500V3c0 6 10 5 10-3a16.500 16.500 0 1 0-7 13.500"/>',
 "hash": '<path d="M-6-15l-5 30M9-15L4 15M-15-6h30M-17 6h30"/>',
 "clock": '<circle r="17"/><path d="M0-10V1l8 5M0-17v2M17 0h-2M0 17v-2M-17 0h2"/>',
 "qr": '<rect x="-18" y="-18" width="14" height="14" rx="2"/><rect x="4" y="-18" width="14" height="14" rx="2"/><rect x="-18" y="4" width="14" height="14" rx="2"/><path d="M4 5h5v5M15 4v5M5 17v-2M12 17h6v-4M-11.500-11.500h1M11-11.500h1M-11.500 11h1"/>',
 "cloud": '<path d="M-14 12a9 9 0 0 1-1-18 12 12 0 0 1 23-3 10 10 0 0 1 6 21z"/><path d="M0 7v-10M-4 1l4-4 4 4"/>',
 "bug": '<ellipse cy="4" rx="10" ry="13"/><path d="M-7-6a7 7 0 0 1 14 0M0-6v23M-10 0l-8-5M10 0l8-5M-10 7h-9M10 7h9M-8 13l-7 6M8 13l7 6M-4-12l-4-6M4-12l4-6"/>',
 "rocket": '<path d="M0-23c9 7 11 18 8 29H-8c-3-11-1-22 8-29z"/><circle cy="-6" r="4"/><path d="M-9-2l-8 9v6l9-7M9-2l8 9v6l-9-7M-4 10l4 11 4-11"/>',
 "note": '<path d="M-14-19h20l9 9v29h-29zM6-19v9h9M-7-4H8M-7 3H8M-7 10h8"/>',
 "bulb": '<path d="M-6 9c0-5-7-7-7-15a13 13 0 0 1 26 0c0 8-7 10-7 15zM-5 14H5M-3 19h6M-4-5l4 4 4-4"/>',
 "globe": '<circle r="18"/><ellipse rx="8" ry="18"/><path d="M-18 0h36M-15-9h30M-15 9h30"/>',
 "heart": '<path d="M0 17C-30-2-15-22 0-9c15-13 30 7 0 26z"/>',
 "bell": '<path d="M-15 10c5-5 2-24 15-24s10 19 15 24zM-4 14c1 5 7 5 8 0M0-14v-4"/>',
 "mask": '<path d="M-20-8c12-5 28-5 40 0 1 11-5 17-12 17-5 0-5-4-8-4s-3 4-8 4c-7 0-13-6-12-17z"/><path d="M-13-1c3-3 6-3 8 0M5-1c2-3 5-3 8 0"/>',
 "folder": '<path d="M-20 14v-27h13l4 5h23v22z"/><path d="M-20-2h40"/>',
}
SMALL = ['<circle r="2.500"/>', '<path d="M0-6c1 4 2 5 6 6-4 1-5 2-6 6-1-4-2-5-6-6 4-1 5-2 6-6z"/>', '<path d="M-4 0h8M0-4v8"/>', '<circle r="4"/>', '<path d="M-4-3l8 0-4 7z"/>', '<path d="M-7 0h5M2 0h5"/>', '<path d="M-5-3l5 6 5-6"/>', '<rect x="-4" y="-4" width="8" height="8" rx="2"/>']
N, CELL = 6, 78          # 6 x 6 big doodles; every second row is shifted by half a cell
S = N * CELL

def tile(colour="#800404", opacity=.09):
    r = random.Random(11)
    names = list(D); r.shuffle(names)
    out = []
    def put(shape, x, y, a, k):
        reach = 34 * k
        for dx in (-S, 0, S):            # a doodle over the edge comes back on the other side
            for dy in (-S, 0, S):
                if -reach < x + dx < S + reach and -reach < y + dy < S + reach:
                    out.append(f'<g transform="translate({x+dx:.0f} {y+dy:.0f})rotate({a:.0f})scale({k:.2f})">{shape}</g>')
    for i in range(N * N):
        row, col = divmod(i, N)
        x = (col + .5 + (row % 2) * .5) * CELL + r.uniform(-4, 4)
        y = ((row + .5) * CELL + (9 if col % 2 else -9) + r.uniform(-4, 4)) % S
        put(D[names[i % len(names)]], x % S, y, r.uniform(-24, 24), r.uniform(.98, 1.14))
    for i in range(N * N):               # small bits in the gaps between them
        row, col = divmod(i, N)
        x = (col + 1 + (row % 2) * .5) * CELL + r.uniform(-3, 3)
        put(r.choice(SMALL), x % S, ((row + .5) * CELL + (-22 if col % 2 else 16) + r.uniform(-4, 4)) % S, r.uniform(0, 90), 1)
        put(r.choice(SMALL), (x + r.uniform(-4, 4)) % S, ((row + .5) * CELL + (18 if col % 2 else 40) + r.uniform(-4, 4)) % S, r.uniform(0, 90), 1)
    body = "".join(out).replace(".500", ".5").replace(".200", ".2").replace(".800", ".8")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{S}" height="{S}"><g fill="none" stroke="{colour}" opacity="{opacity}" '
            f'stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">{body}</g></svg>')

def css_url(svg):
    return 'url("data:image/svg+xml,' + urllib.parse.quote(svg.replace('"', "'"), safe=" ='/:;,().-<>") .replace("<", "%3C").replace(">", "%3E") + '")'

if __name__ == "__main__":
    if len(sys.argv) > 1:
        open(sys.argv[1], "w").write(tile(opacity=float(sys.argv[2]) if len(sys.argv) > 2 else .09)); sys.exit()
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app.css")
    s = open(p).read()
    for theme, colour, opacity in (("light", "#800404", .09), ("dark", "#d4af37", .13)):
        s, n = re.subn(rf'--doodles-{theme}: url\("[^"]*"\);', lambda m: f"--doodles-{theme}: " + css_url(tile(colour, opacity)) + ";", s)
        assert n == 1, f"app.css needs one --doodles-{theme} line"
    open(p, "w").write(s)
