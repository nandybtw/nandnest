// Builds lib/sitedata.js: the Public Suffix List (which web addresses belong to different people, e.g. every
// site on github.io) and the web addresses of well-known apps. Used by the web app, the extension and Android.
//   curl -o /tmp/psl.dat https://publicsuffix.org/list/public_suffix_list.dat
//   node tools/build-sitedata.js /tmp/psl.dat
const fs = require("fs"), path = require("path"), { domainToASCII } = require("url");
const rules = [];
for (const line of fs.readFileSync(process.argv[2], "utf8").split("\n")) {
  const r = line.trim().split(/\s/)[0];
  if (!r || r.startsWith("//")) continue;
  const pre = r.startsWith("!") ? "!" : r.startsWith("*.") ? "*." : "";
  const a = domainToASCII(r.slice(pre.length));
  if (!a) throw new Error("bad rule " + r);
  if (pre || a.includes(".")) rules.push(pre + a); // one-word endings (.com) are the default, so they're left out
}
const known = {
  instagram: "instagram.com", facebook: "facebook.com", fb: "facebook.com", whatsapp: "whatsapp.com", messenger: "messenger.com", threads: "threads.net threads.com",
  twitter: "x.com twitter.com", x: "x.com twitter.com", snapchat: "snapchat.com", tiktok: "tiktok.com", telegram: "telegram.org", discord: "discord.com", reddit: "reddit.com",
  linkedin: "linkedin.com", pinterest: "pinterest.com", quora: "quora.com", tumblr: "tumblr.com", youtube: "youtube.com google.com", google: "google.com", gmail: "google.com",
  googlepay: "google.com", microsoft: "live.com microsoft.com microsoftonline.com", outlook: "live.com outlook.com", hotmail: "live.com", yahoo: "yahoo.com", apple: "apple.com", icloud: "icloud.com apple.com",
  amazon: "amazon.in amazon.com amazon.co.uk amazon.ae amazon.ca amazon.de", primevideo: "primevideo.com amazon.in amazon.com", flipkart: "flipkart.com", myntra: "myntra.com", ajio: "ajio.com", meesho: "meesho.com",
  nykaa: "nykaa.com", ebay: "ebay.com ebay.in", swiggy: "swiggy.com", zomato: "zomato.com", blinkit: "blinkit.com", zepto: "zeptonow.com", bigbasket: "bigbasket.com", uber: "uber.com", ola: "olacabs.com", rapido: "rapido.bike",
  irctc: "irctc.co.in", makemytrip: "makemytrip.com", goibibo: "goibibo.com", redbus: "redbus.in", bookmyshow: "bookmyshow.com", paytm: "paytm.com", phonepe: "phonepe.com", cred: "cred.club",
  netflix: "netflix.com", hotstar: "hotstar.com", jiohotstar: "hotstar.com", spotify: "spotify.com", twitch: "twitch.tv", steam: "steampowered.com steamcommunity.com", epicgames: "epicgames.com", roblox: "roblox.com",
  playstation: "playstation.com sony.com", github: "github.com", gitlab: "gitlab.com", figma: "figma.com", canva: "canva.com", adobe: "adobe.com", notion: "notion.so notion.com", slack: "slack.com", zoom: "zoom.us", dropbox: "dropbox.com",
  chatgpt: "openai.com chatgpt.com", openai: "openai.com chatgpt.com", claude: "claude.ai", naukri: "naukri.com", behance: "behance.net", dribbble: "dribbble.com", airtel: "airtel.in", jio: "jio.com", paypal: "paypal.com", digilocker: "digilocker.gov.in",
};
for (const k in known) known[k] = known[k].split(" ");
const out = "// Made by tools/build-sitedata.js. Public Suffix List (publicsuffix.org), Mozilla Public License 2.0.\nself.NN_SITES=" + JSON.stringify({ psl: rules.join(" "), known }) + ";\n";
fs.writeFileSync(path.join(__dirname, "../lib/sitedata.js"), out);
console.log(rules.length, "rules,", out.length, "bytes");
