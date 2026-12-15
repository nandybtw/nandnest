# Builds every icon (web, extension, Android) from tools/logo-master.png. Run: python3 tools/make-icons-png.py
import sys,base64,io
from PIL import Image
import os; here=os.path.dirname(os.path.abspath(__file__)); R=Image.open(f'{here}/logo-master.png'); S=Image.open(f'{here}/logo-master-square.png')
def q(im):
    if im.mode=='RGBA':
        return im.quantize(colors=128,method=Image.FASTOCTREE)
    return im.quantize(colors=128)
def save(im,s,path):
    q(im.resize((s,s),Image.LANCZOS)).save(path,optimize=True)
root=os.path.dirname(here)
for f,s,src in [('icon-192.png',192,R),('icon-512.png',512,S),('extension/icon-192.png',192,R),
 ('extension/icons/icon16.png',16,R),('extension/icons/icon32.png',32,R),('extension/icons/icon48.png',48,R),('extension/icons/icon128.png',128,R),
 ('android/app/src/main/res/mipmap-mdpi/ic_launcher.png',48,R),('android/app/src/main/res/mipmap-hdpi/ic_launcher.png',72,R),
 ('android/app/src/main/res/mipmap-xhdpi/ic_launcher.png',96,R),('android/app/src/main/res/mipmap-xxhdpi/ic_launcher.png',144,R),
 ('android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png',192,R)]:
    save(src,s,f'{root}/{f}')
b=io.BytesIO(); q(R.resize((320,320),Image.LANCZOS)).save(b,'PNG',optimize=True)
svg=f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 512 512"><image width="512" height="512" href="data:image/png;base64,{base64.b64encode(b.getvalue()).decode()}"/></svg>'
for f in ('icon.svg','extension/icon.svg'): open(f'{root}/{f}','w').write(svg)
