#!/usr/bin/env python3
"""Draws the NandNest logo (a burgundy padlock resting in a twig nest, with the N in its keyhole)
and writes icon.svg. Run tools/make-icons.sh to turn it into every PNG size the apps use."""
import random, math, os
B="#800404"; C="#fbf3ea"; G="#d8a64a"; D="#4d0202"
TW=["#d8a64a","#e8c47c","#b8822f","#9c6a22","#f0d49a"]
def nest(seed, cx=256, rim=352, hw=168, depth=92, n=46):
    r=random.Random(seed); out=[]
    def W(v): return hw*math.sqrt(max(0,1-v*v*0.92))
    def Y(v): return rim+depth*v
    # bowl base
    pts=[(cx+W(v)*s, Y(v)) for s in (-1,) for v in [i/30 for i in range(31)]]
    pts+=[(cx+W(v), Y(v)) for v in [1-i/30 for i in range(31)]]
    out.append('<path d="M'+" L".join(f"{x:.1f},{y:.1f}" for x,y in pts)+f' Q{cx},{rim+14} {pts[0][0]:.1f},{pts[0][1]:.1f}Z" fill="#6b3d0e"/>')
    tw=[]
    for i in range(n):
        v1=r.uniform(0.02,0.95); v2=min(0.98,max(0.02,v1+r.uniform(-.35,.35)))
        x1=cx-W(v1)-r.uniform(-6,14); x2=cx+W(v2)+r.uniform(-6,14)
        if r.random()<.5: x1,x2=x2,x1
        y1,y2=Y(v1),Y(v2); mv=(v1+v2)/2
        sag=34*(1-mv)+r.uniform(-8,8)
        mx=(x1+x2)/2+r.uniform(-30,30); my=(y1+y2)/2+sag
        tw.append((r.uniform(4.5,9),r.choice(TW),f"M{x1:.1f},{y1:.1f} Q{mx:.1f},{my:.1f} {x2:.1f},{y2:.1f}"))
    # rim twigs (thick, light)
    for i in range(9):
        a=r.uniform(-.2,.2)
        x1=cx-hw-r.uniform(0,16); x2=cx+hw+r.uniform(0,16)
        y1=rim+r.uniform(-6,8); y2=rim+r.uniform(-6,8)
        tw.append((r.uniform(7,11),r.choice(TW[:2]+TW[4:]),f"M{x1:.1f},{y1:.1f} Q{cx+r.uniform(-20,20):.1f},{rim+r.uniform(24,40):.1f} {x2:.1f},{y2:.1f}"))
    # stray twigs poking out
    for s in (-1,1):
        for k in range(3):
            bx=cx+s*(hw-r.uniform(0,30)); by=rim+r.uniform(-2,30)
            ang=r.uniform(-50,10) if s>0 else r.uniform(170,230)
            L=r.uniform(26,48); ex=bx+L*math.cos(math.radians(ang)); ey=by+L*math.sin(math.radians(ang))
            tw.append((r.uniform(4,6),r.choice(TW),f"M{bx:.1f},{by:.1f} L{ex:.1f},{ey:.1f}"))
    for w,c,d in tw:
        out.append(f'<path d="{d}" fill="none" stroke="#3a1f06" stroke-width="{w+3:.1f}" stroke-linecap="round" opacity=".35"/>')
        out.append(f'<path d="{d}" fill="none" stroke="{c}" stroke-width="{w:.1f}" stroke-linecap="round"/>')
    return "\n".join(out)
def back_rim(cx=256,rim=352,hw=168):
    return f'<ellipse cx="{cx}" cy="{rim+4}" rx="{hw+6}" ry="26" fill="#3d1a04"/>'

def back_rim(cx, rim, hw):
    return f'<ellipse cx="{cx}" cy="{rim+4}" rx="{hw+6}" ry="26" fill="#5a3410"/>'

NPATH = "M-40 52V-52h26l42 58V-52h26v104h-26l-42-58v58z"

def logo(bg=C, radius=112):
    top, h = 176, 190
    shackle = (f'<path d="M190 {top+10}V{top-36}a66 66 0 0 1 132 0v46" fill="none" stroke="{D}" stroke-width="28" stroke-linecap="round"/>'
               f'<path d="M204 {top-74}l-22-18M312 {top-80}l18-22" stroke="{D}" stroke-width="10" stroke-linecap="round"/>')
    body = (f'<rect x="138" y="{top}" width="236" height="{h}" rx="40" fill="{B}"/>'
            f'<rect x="138" y="{top}" width="236" height="22" rx="11" fill="#fff" opacity=".07"/>')
    # a small, classic keyhole: round top holding the N, short tapered slot
    keyhole = (f'<circle cx="256" cy="240" r="38" fill="{C}"/>'
               f'<path d="M245 266 L239 300 H273 L267 266 Z" fill="{C}"/>'
               f'<g transform="translate(256 240) scale(.46)"><path d="{NPATH}" fill="{B}"/></g>')
    bgrect = f'<rect width="512" height="512" rx="{radius}" fill="{bg}"/>' if bg else ""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">{bgrect}'
            + back_rim(256, 330, 172) + shackle + body + keyhole
            + nest(11, cx=256, rim=330, hw=172, depth=118, n=75) + "</svg>")

if __name__ == "__main__":
    root = os.path.join(os.path.dirname(__file__), "..")
    open(os.path.join(root, "icon.svg"), "w").write(logo())
    open(os.path.join(root, "tools", "icon-square.svg"), "w").write(logo(radius=0))
    print("wrote icon.svg")
