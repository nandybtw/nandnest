# Redraws the ChatGPT logo image as clean vector SVG (needs opencv). Writes logo-full.svg (square) and logo-rounded.svg.
# Usage: python3 tools/trace-logo.py <chatgpt-logo.png> <outdir>; then copy rounded -> icon.svg, full -> tools/icon-square.svg and run node tools/make-icons.js
import sys, numpy as np, cv2
from PIL import Image
src,out=sys.argv[1],sys.argv[2]
im=np.array(Image.open(src).convert('RGB')).astype(int)
H,W,_=im.shape
gold=((im[:,:,0]>150)&(im[:,:,1]>100)&(im[:,:,2]<140)).astype(np.float32)
gold[:505,:]=0
S=4
m=cv2.resize(gold,(W*S,H*S),interpolation=cv2.INTER_CUBIC)
m=cv2.GaussianBlur(m,(0,0),S*3.0)
b=(m>0.5).astype(np.uint8)
cs,_=cv2.findContours(b,cv2.RETR_EXTERNAL,cv2.CHAIN_APPROX_NONE)
c=max(cs,key=cv2.contourArea)
c=cv2.approxPolyDP(c,S*1.2,True)[:,0,:]/S
n=len(c); P=lambda i:c[i%n]
d=f'M{P(0)[0]:.1f} {P(0)[1]:.1f}'
for i in range(n):
    p0,p1,p2,p3=P(i-1),P(i),P(i+1),P(i+2)
    c1=p1+(p2-p0)/6; c2=p2-(p3-p1)/6
    d+=f'C{c1[0]:.1f} {c1[1]:.1f} {c2[0]:.1f} {c2[1]:.1f} {p2[0]:.1f} {p2[1]:.1f}'
d+='Z'
TILE='#800404'; GOLD='#DDA93A'; CREAM='#FBEFDF'
def keyhole(k):
    cx,cy=631.5,764; r=24*k
    top_w=12*k; bot_w=21*k; h=61*k
    return (f'<circle cx="{cx}" cy="{cy}" r="{r:.1f}"/>'
            f'<path d="M{cx-top_w:.1f} {cy:.1f} L{cx-bot_w:.1f} {cy+h-4*k:.1f} Q{cx-bot_w:.1f} {cy+h:.1f} {cx-bot_w+4*k:.1f} {cy+h:.1f} H{cx+bot_w-4*k:.1f} Q{cx+bot_w:.1f} {cy+h:.1f} {cx+bot_w:.1f} {cy+h-4*k:.1f} L{cx+top_w:.1f} {cy:.1f} Z"/>')
def svg(vb, k=1.0, gap=30, tile_shape=None):
    bg = tile_shape or f'<rect x="-200" y="-200" width="1654" height="1654" fill="{TILE}"/>'
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{vb}">{bg}'
      f'<path d="M461.5 506 V410 A162.5 162.5 0 0 1 786.5 410 V506" fill="none" stroke="{GOLD}" stroke-width="67"/>'
      f'<rect x="325" y="503" width="627" height="500" rx="100" fill="{CREAM}"/>'
      f'<g fill="{TILE}"><rect x="410" y="620" width="93" height="296" rx="20"/><rect x="742" y="571" width="93" height="300" rx="20"/></g>'
      f'<path d="{d}" fill="{GOLD}" stroke="{TILE}" stroke-width="{gap}" paint-order="stroke" stroke-linejoin="round"/>'
      f'<g fill="{TILE}">{keyhole(k)}</g></svg>')
VB="72 76 1110 1110"
open(f'{out}/logo-full.svg','w').write(svg(VB,k=1.25))
open(f'{out}/logo-rounded.svg','w').write(svg(VB,k=1.25,tile_shape=f'<rect x="72" y="76" width="1110" height="1110" rx="250" fill="{TILE}"/>'))
open(f'{out}/logo-orig-keyhole.svg','w').write(svg(VB,k=1.0))
