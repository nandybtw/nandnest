// Renders icon.svg to every PNG the web app, extension and Android app use. Needs Playwright.
const {chromium}=require('playwright'); const fs=require('fs'); const path=require('path');
const root=path.join(__dirname,'..');
const svg=fs.readFileSync(path.join(root,'icon.svg'),'utf8'), sq=fs.readFileSync(path.join(root,'tools/icon-square.svg'),'utf8');
const out=[['icon-192.png',192,svg],['icon-512.png',512,sq],['extension/icon-192.png',192,svg],
 ['extension/icons/icon16.png',16,svg],['extension/icons/icon32.png',32,svg],['extension/icons/icon48.png',48,svg],['extension/icons/icon128.png',128,svg],
 ['android/app/src/main/res/mipmap-mdpi/ic_launcher.png',48,svg],['android/app/src/main/res/mipmap-hdpi/ic_launcher.png',72,svg],
 ['android/app/src/main/res/mipmap-xhdpi/ic_launcher.png',96,svg],['android/app/src/main/res/mipmap-xxhdpi/ic_launcher.png',144,svg],
 ['android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png',192,svg]];
(async()=>{const b=await chromium.launch();const p=await b.newPage();
for(const [f,s,src] of out){await p.setViewportSize({width:s,height:s});
 await p.setContent(`<html><body style="margin:0;background:transparent">${src.replace('<svg ',`<svg width="${s}" height="${s}" `)}</body></html>`);
 await p.screenshot({path:path.join(root,f),omitBackground:true});}
await b.close();console.log('icons done');})();
