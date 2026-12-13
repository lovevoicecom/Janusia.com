/**
 * JANUSIA SHIELD BACKEND v4  (Cloudflare Worker + KV)
 * ---------------------------------------------------
 * - Asli IP dekhta hai (browser/incognito badalne se limit reset nahi hoti)
 * - Har user ka address (city/region/country), ISP, kitni der site par raha, kaun-kaun se tab use kiye
 * - VPN/Proxy detect: warning + free voice band (apni API key wale ko nahi rokta)
 * - KV ke free limit (1000 writes/din) ka dhyan rakhkar bana hai: ping 1 write, list() nahi
 *
 * - v4: Gmail-only signup + email code, login, credits/plans, Razorpay, permanent account block
 *
 * Bindings:  KV namespace -> JANUSIA
 * Optional:  ADMIN_PASSWORD (secret), ALLOWED_ORIGIN, FREE_CHARS, TTS_MODEL
 * Owner password: website wale password ka SHA-256 hash match hota hai (OWNER_HASH niche).
 */
const DAY = 86400000;
const enc = new TextEncoder();
const OWNER_HASH = "121fa2aef94dbce52432fe74be6d7fa4f97b09fb03e29f88c4a73e84d66ea4ee";
const ONLINE_MS = 150000;

const cors = env => ({
  "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "https://janusia.in",
  "Access-Control-Allow-Headers": "content-type,x-admin-pass",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Max-Age": "86400",
  "Vary": "Origin",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
});
const json = (env, data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...cors(env) } });

const rid = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
const clip = (s, n) => String(s == null ? "" : s).slice(0, n);
const safeId = s => clip(s, 64).replace(/[^A-Za-z0-9_.:\-]/g, "");
const safeTab = s => clip(s, 16).replace(/[^a-z0-9_\-]/gi, "") || "other";

const kget = async (env, k, def) => { const v = await env.JANUSIA.get(k, "json"); return v == null ? def : v; };
const kput = (env, k, v, ttl) => env.JANUSIA.put(k, JSON.stringify(v), ttl ? { expirationTtl: Math.max(60, ttl) } : undefined);

/* ---- best-effort flood guard (isolate memory, KV write nahi lagta) ---- */
const flood = new Map();
function tooMany(ip, limit = 90) {
  const now = Date.now(); let e = flood.get(ip);
  if (!e || now - e.t > 60000) e = { t: now, n: 0 };
  e.n++; flood.set(ip, e);
  if (flood.size > 5000) flood.clear();
  return e.n > limit;
}

let CFG_C = null, CFG_T = 0;   // 10 second ka isolate cache: lakhon request par KV read bachta hai
async function getCfg(env) {
  const c = (CFG_C && Date.now() - CFG_T < 10000) ? CFG_C : (CFG_C = await kget(env, "cfg", {}), CFG_T = Date.now(), CFG_C);
  return {
    freeChars: c.freeChars || +env.FREE_CHARS || 250,
    budget: c.budget || 50000,
    pause: c.pause && c.pause.until > Date.now() ? c.pause : { until: 0, msg: "" },
    blocked: c.blocked || [],
    yt: c.yt || "",
    vpnBlock: c.vpnBlock !== false,
    vpnAllow: c.vpnAllow || [],
    minGapSec: c.minGapSec == null ? 8 : c.minGapSec,
    maxPerMin: c.maxPerMin || 3,
    maxPerDay: c.maxPerDay || 18,
    unb24: c.unb24 || {},
  };
}
const putCfg = (env, c) => { CFG_C = null; return kput(env, "cfg", c); };

/* events: ek hi key mein (list() ki zaroorat nahi) */
async function addEvent(env, e) {
  const log = await kget(env, "evlog", []);
  log.unshift({ t: Date.now(), ...e });
  if (log.length > 120) log.length = 120;
  await kput(env, "evlog", log);
}
const addAlert = (env, type, msg, ip) => addEvent(env, { kind: "alert", type, msg, ip });

/* IPv6 -> /64 */
function normIp(ip) {
  if (!ip.includes(":")) return ip;
  const [h, t] = ip.split("::");
  const a = h ? h.split(":") : [], b = ip.includes("::") && t ? t.split(":") : [];
  const fill = ip.includes("::") ? Math.max(0, 8 - a.length - b.length) : 0;
  return [...a, ...Array(fill).fill("0"), ...b].slice(0, 4).map(x => x.replace(/^0+(?=.)/, "")).join(":") + "::/64";
}

function tzOffset(tz) {
  try {
    const p = new Intl.DateTimeFormat("en-US", { timeZone: tz, timeZoneName: "longOffset" }).formatToParts(new Date());
    return (p.find(x => x.type === "timeZoneName") || {}).value || "";
  } catch (_) { return ""; }
}
const VPN_ORG = /hosting|cloud|datacenter|data center|server|colo|vps|vpn|proxy|tor\b|digitalocean|amazon|aws|google|microsoft|azure|ovh|linode|akamai|vultr|hetzner|m247|choopa|leaseweb|contabo|oracle|alibaba|tencent|zenlayer|packet|quadranet|frantech|ipvanish|nord|express|surfshark|proton|mullvad|windscribe|cyberghost|private internet|tefincom|datacamp|cdn77|cloudflare|fastly|psychz|colocrossing|sharktech|dedicated/i;

function whoAmI(req, body) {
  const cf = req.cf || {};
  const ip = normIp(req.headers.get("CF-Connecting-IP") || "0.0.0.0");
  const org = cf.asOrganization || "";
  const reasons = [];
  if (VPN_ORG.test(org)) reasons.push("Datacenter/VPN network");
  const tz = clip(body && body.tz, 60);
  if (tz && cf.timezone) {
    const a = tzOffset(tz), b = tzOffset(cf.timezone);
    if (a && b && a !== b) reasons.push("Timezone mismatch");
  }
  if (body && body.webdriver) reasons.push("Automated browser");
  const vpn = reasons.includes("Datacenter/VPN network") || reasons.includes("Timezone mismatch");
  return {
    ip, country: cf.country || "", city: cf.city || "", region: cf.region || "", postal: cf.postalCode || "", isp: org, tz: cf.timezone || "",
    vpn, vpnRisk: vpn ? "High" : reasons.length ? "Medium" : "Low", reasons,
  };
}

const newUser = (w, now) => ({
  ip: w.ip, firstSeen: now, lastSeen: now, devs: [], cids: [], browsers: [], visits: 0, sessions: 0,
  chars: 0, credits: 0, gens: 0, freeChars: 0, strikes: 0, tempUntil: 0, hits: [], custom: false,
  timeSec: 0, tabSec: {}, lastPing: 0, sessionStart: now, lastTab: "",
});
const addUniq = (arr, v, max = 12) => { if (v && !arr.includes(v)) { arr.push(v); if (arr.length > max) arr.shift(); } };
function browserName(ua) {
  ua = ua || "";
  if (/Edg\//.test(ua)) return "Edge";
  if (/OPR\/|Opera/.test(ua)) return "Opera";
  if (/Firefox\//.test(ua)) return "Firefox";
  if (/SamsungBrowser/.test(ua)) return "Samsung";
  if (/Chrome\//.test(ua)) return /Mobile/.test(ua) ? "Chrome Mobile" : "Chrome";
  if (/Safari\//.test(ua)) return "Safari";
  return "Other";
}

/* user ko load karo, location/ISP/VPN update karo (write caller karta hai) */
async function loadUser(env, req, body, now) {
  const w = whoAmI(req, body);
  let u = await kget(env, "u:" + w.ip, null), isNew = false;
  if (!u) { u = newUser(w, now); isNew = true; }
  Object.assign(u, { country: w.country, city: w.city, region: w.region, postal: w.postal, isp: w.isp, vpn: w.vpn, vpnReasons: w.reasons, vpnRisk: w.vpnRisk });
  addUniq(u.cids, safeId(body.cid));
  addUniq(u.browsers, browserName(req.headers.get("User-Agent")) + (body.brave ? " (Brave)" : ""), 8);
  u.device = clip(body.device, 60) || u.device;
  return { u, w, isNew };
}
async function indexUser(env, ip) {
  const idx = await kget(env, "uidx", []);
  if (!idx.includes(ip)) { idx.push(ip); if (idx.length > 2000) idx.shift(); await kput(env, "uidx", idx); }
}

// 24 ghante ka ek-baar unblock: jab tak until baaki hai, wo id block nahi maani jaati
const idBlocked = (cfg, id) => !!id && cfg.blocked.includes(id) && !((cfg.unb24[id] || {}).until > Date.now());
const isBlocked = (cfg, w, body, sess) => idBlocked(cfg, w.ip) || !!(body.cid && idBlocked(cfg, safeId(body.cid))) || !!(sess && idBlocked(cfg, "em:" + sess.key));
const vpnBlocked = (cfg, w, custom) => cfg.vpnBlock && w.vpn && !custom && !cfg.vpnAllow.includes(w.ip);

async function usageOf(env, w, body) {
  const keys = ["ip:" + w.ip];
  if (body.cid) keys.push("cid:" + safeId(body.cid));
  const vals = await Promise.all(keys.map(k => kget(env, "use:" + k, { chars: 0 })));
  return { keys, used: Math.max(...vals.map(v => v.chars || 0)) };
}
async function addUsage(env, keys, delta) {
  await Promise.all(keys.map(async k => {
    const v = await kget(env, "use:" + k, { chars: 0 });
    v.chars = Math.max(0, (v.chars || 0) + delta); await kput(env, "use:" + k, v);
  }));
}
const getGlobal = env => kget(env, "g", { chars: 0, credits: 0, gens: 0 });

async function statusFor(env, cfg, w, body, u, sess) {
  if (sess === undefined) sess = body.token ? await getSession(env, body.token) : null;
  const { used } = await usageOf(env, w, body);
  const vb = vpnBlocked(cfg, w, !!body.custom);
  return {
    ip: w.ip, country: w.country, city: w.city, vpnRisk: w.vpnRisk, vpn: w.vpn && !cfg.vpnAllow.includes(w.ip), vpnBlocked: vb,
    blocked: isBlocked(cfg, w, body, sess), acct: sess ? accView(sess.acc, Date.now()) : null, authBad: !!body.token && !sess, tempUntil: u && u.tempUntil > Date.now() ? u.tempUntil : 0,
    free: { limit: cfg.freeChars, used, left: Math.max(0, cfg.freeChars - used) },
    pause: cfg.pause.until > Date.now() ? cfg.pause : null,
    yt: cfg.yt || "",
  };
}

/* =====================================================================
 *  ACCOUNTS, EMAIL CODE, CREDITS, RAZORPAY  (v4)
 * ===================================================================== */
const CONF = {
  // ---- EMAIL CODE bhejne ke liye (koi EK tarika bharo; README-SETUP.txt mein steps hain) ----
  MAIL_WEBHOOK: "https://script.google.com/macros/s/AKfycbwYRVZTkz3_d2Kwp3w3QpyCM_kGjOH1ic16FWOP9S4bD-vEEFr3i5855H1a11_Wc46o/exec",     // Tarika 1 (free, recommended): Google Apps Script web-app ka URL
  TTS_MODEL: "sonic-3.5",   // voice engine ka active model — website me kahin nahi dikhta; badalna ho to sirf yahin (ya Worker env var TTS_MODEL)
  MAIL_SECRET: "SITARAM1018jashishJAH",      //   wahi secret jo Apps Script mein likha hai (dono jagah EK jaisa)
  BREVO_KEY: "",        // Tarika 2: Brevo (sendinblue) API key
  MAIL_FROM: "",        //   Brevo mein verify kiya hua sender email
  // ---- RAZORPAY (auto payment). Khaali chhodoge to sirf UPI-QR (manual) chalega ----
  RZP_KEY_ID: "",       // rzp_live_xxxxx  (ya rzp_test_xxxxx testing ke liye)
  RZP_KEY_SECRET: "",   // Razorpay secret (sirf yahin, website mein kabhi nahi)
  // ---- OWNER API KEY: isse koi bhi tool/curl se characters bhej sakte ho (neeche README mein example). Isse badal sakte ho, kisi ko batana mat ----
  API_KEY: "jn_7454fa1d6d37ab1e33abed588a2ee59e",
  OWNER_EMAIL: "ashishkr88as@gmail.com",   // block/unblock request yahin email hogi (Gmail hona chahiye)
};
const cv = (env, k) => String(env[k] || CONF[k] || "").trim();

/* ---- PRICING (yahin se badlo; website ko bhi yahi chalna chahiye) ---- */
const DAYS_OK = [7, 21, 28, 30];
const RATE_CREDITS = 1500, RATE_RUPEES = 1, RATE_FIRST = 1800;      // custom rate: Rs.1 = 1,120 characters (Rs.1500 = 16,80,000)
const CUSTOM_FEE = 20, CUSTOM_FEE_ABOVE = 100, CUSTOM_MIN = 30, CUSTOM_MIN_FIRST = 0, CUSTOM_MAX = 40000;   // platform fee sirf Rs.100 se upar
const STARTER_CHARS = 1800, STARTER_DAYS = 7;    // Rs.0 par ek baar ka free starter (sirf pehli baar)
// Custom plan bonus (bonus sirf custom plan mein): amount >= key  =>  itne extra characters
const TIERS = [];   // v6.2: custom plan ka exact rate (Rs.1500 = 16,80,000), extra bonus nahi. Bonus chahiye to yahan [[amount, extra], ...] daalo
const tierBonus = price => { let b = 0; for (const [a, x] of TIERS) if (price >= a) b = x; return b; };
// Purane (classic) plans: 1 ghanta voice = 60,000 credits
const CLASSIC = [
  { id: "c1", price: 199, credits: 80000, days: 1, name: "1 Day Starter" },
  { id: "c14", price: 899, credits: 840000, days: 14, name: "14 Days Creator" },
  { id: "c28", price: 1499, credits: 1680000, days: 28, name: "28 Days Pro" },
  { id: "c90", price: 2999, credits: 5400000, days: 90, name: "90 Days Studio" },
  { id: "c365", price: 9999, credits: 21900000, days: 365, name: "1 Year VIP" },
];
const BOOSTS = [
  { add: 0, days: 0, perDay: 0, note: "" },
  { add: 349, days: 7, perDay: 30000, note: " + 7 Days Boost" },
  { add: 649, days: 15, perDay: 60000, note: " + 15 Days Boost" },
  { add: 1099, days: 30, perDay: 60000, note: " + 30 Days VIP Boost" },
];
const baseCredits = (price, first) => Math.floor(price * (first ? RATE_FIRST : RATE_CREDITS) / RATE_RUPEES);
const isBF = now => { const d = new Date(now + 330 * 60000); return d.getUTCMonth() === 10 && d.getUTCDate() === 27; };
function quote(body, now, first) {
  let days = Math.max(1, Math.min(365, Math.floor(+body.days) || 30));   // custom days: 1 se 365
  let price, credits, bonus = 0, fee = 0, name, kind;
  if (body.custom) {
    price = Math.floor(+body.amount); if (!(price >= (first ? CUSTOM_MIN_FIRST : CUSTOM_MIN) && price <= CUSTOM_MAX)) return null;
    bonus = tierBonus(price); credits = baseCredits(price, first) + bonus; fee = price > CUSTOM_FEE_ABOVE ? CUSTOM_FEE : 0; kind = "custom"; name = "Custom Rs." + price;
  } else if (body.classic) {
    const c = CLASSIC.find(x => x.id === body.classic); if (!c) return null;
    const b = BOOSTS[Math.floor(+body.boost) || 0] || BOOSTS[0];
    price = c.price + b.add; days = c.days + b.days; bonus = b.perDay * days; credits = c.credits + bonus; kind = "classic"; name = c.name + b.note;
  } else return null;
  const off = isBF(now) ? Math.round(price * 0.1) : 0;
  return { kind, name, days, price, off, fee, payable: price - off + fee, credits, bonus, base: credits - bonus };
}

/* ---- helpers ---- */
const hex = u8 => [...u8].map(b => b.toString(16).padStart(2, "0")).join("");
const rand = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const safeEq = (a, b) => { a = String(a); b = String(b); if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };
async function hmacHex(secret, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(msg))));
}
/* sirf @gmail.com: 6-30 chars, a-z 0-9 aur '.'  (+alias / temp mail / doosre domain reject) */
const GMAIL = /^[a-z0-9][a-z0-9.]{4,28}[a-z0-9]@gmail\.com$/;
function normEmail(e) {
  e = String(e || "").trim().toLowerCase();
  if (!GMAIL.test(e) || e.includes("..")) return null;
  return { email: e, key: e.split("@")[0].replace(/\./g, "") + "@gmail.com" };   // dots hata kar unique key
}
const accActive = (a, now) => a && a.credits > 0 && a.expiresAt > now;
const logCr = (a, d, why, now) => { a.log = [{ t: now, d, why, bal: a.credits }, ...(a.log || [])].slice(0, 40); };
function accView(a, now) {
  return { email: a.email, credits: accActive(a, now) ? a.credits : 0, expiresAt: a.expiresAt || 0, active: !!accActive(a, now), created: a.created, gens: a.gens || 0, charsUsed: a.charsUsed || 0, spent: a.spent || 0, orders: (a.orders || []).slice(0, 5), profile: a.profile || null, first: !((a.orders || []).length || a.spent) };
}
async function getSession(env, token) {
  token = clip(token, 80); if (!/^[0-9a-f]{64}$/.test(token)) return null;
  const h = await sha256hex(token), s = await kget(env, "ses:" + h, null); if (!s) return null;
  const acc = await kget(env, "acc:" + s.key, null); if (!acc) return null;
  return { acc, key: s.key, h };
}
async function newSession(env, key) { const token = rand(32); await kput(env, "ses:" + (await sha256hex(token)), { key, t: Date.now() }, 30 * 86400); return token; }

class MailErr extends Error { constructor(code, detail) { super(code); this.code = code; this.detail = detail || ""; } }
async function markRecent(env, key) {   // naya account: alag chhota key (aidx array par 1 write/sec ki limit nahi tootti)
  try { await env.JANUSIA.put("recent:" + String(9999999999999 - Date.now()).padStart(13, "0") + ":" + key, "1", { expirationTtl: 90 * 86400 }); } catch (_) {}
}
async function recentKeys(env, n) {
  const out = []; try { const l = await env.JANUSIA.list({ prefix: "recent:", limit: n }); for (const k of l.keys) out.push(k.name.slice(k.name.indexOf(":", 7) + 1)); } catch (_) {}
  const old = await kget(env, "aidx", []); for (const k of old.slice(-n).reverse()) if (!out.includes(k)) out.push(k);
  return out.slice(0, n);
}
async function sendMail(env, to, subject, html) {
  const hook = cv(env, "MAIL_WEBHOOK");
  if (hook) {
    let r, t;
    try {
      r = await fetch(hook, { method: "POST", headers: { "content-type": "text/plain;charset=utf-8" }, body: JSON.stringify({ secret: cv(env, "MAIL_SECRET"), to, subject, html }), redirect: "follow", signal: AbortSignal.timeout(20000) });
      t = (await r.text()).trim();
    } catch (e) { throw new MailErr("MAIL_FAIL", "Apps Script tak pahunch nahi paaye (" + (e && e.name) + ")"); }
    const lt = t.toLowerCase();
    if (lt === "ok") return;
    if (lt === "denied") throw new MailErr("MAIL_FAIL", "Secret match nahi: worker.js ka MAIL_SECRET aur Apps Script ka SECRET same karo");
    if (lt === "bad") throw new MailErr("MAIL_FAIL", "Apps Script ne email reject kiya (sirf @gmail.com)");
    if (lt === "err") throw new MailErr("MAIL_FAIL", "Apps Script ke andar error (MailApp permission/limit) — script ek baar Run karke Allow karo");
    if (/<html|<!doctype|sign in|accounts\.google/i.test(t)) throw new MailErr("MAIL_FAIL", "Apps Script deployment 'Anyone' access par nahi hai ya purani deployment hai — New deployment (Execute as: Me, Access: Anyone) banao");
    throw new MailErr("MAIL_FAIL", "Apps Script ka jawab alag aaya: " + t.slice(0, 60) + " (script mein 'ok' return hona chahiye)");
  }
  const bk = cv(env, "BREVO_KEY");
  if (bk) {
    const r = await fetch("https://api.brevo.com/v3/smtp/email", { method: "POST", headers: { "api-key": bk, "content-type": "application/json" },
      body: JSON.stringify({ sender: { name: "Janusia", email: cv(env, "MAIL_FROM") }, to: [{ email: to }], subject, htmlContent: html }) });
    if (!r.ok) throw new MailErr("MAIL_FAIL", "Brevo ne mana kiya (" + r.status + ")");
    return;
  }
  throw new MailErr("NO_MAIL");
}
const VERSION_TAG = "v6.7";
const istStamp = () => new Date(Date.now() + 330 * 60000).toISOString().replace("T", " · ").slice(0, 19) + " IST";
const mailHtml = (code, what, name) => {
  const nm = clip(name, 40).replace(/[<>&"]/g, ""), who = nm || "Dost";
  return `<div style="background:#0b0614;padding:22px 10px;font-family:Segoe UI,Arial,sans-serif">
<div style="max-width:480px;margin:auto;background:linear-gradient(160deg,#1c0b33,#2a1346 55%,#3a1636);border:1px solid #4b2a78;border-radius:22px;overflow:hidden;color:#f8f4ff">
<div style="padding:22px 24px 8px;text-align:center"><div style="display:inline-block;width:54px;height:54px;line-height:54px;border-radius:16px;background:linear-gradient(135deg,#ff7a1a,#ec4899 55%,#8b5cf6);font-size:28px;font-weight:900;color:#fff">J</div>
<div style="font-size:28px;font-weight:900;letter-spacing:.04em;color:#ffb347;margin-top:8px">JANUSIA</div><div style="font-size:11px;letter-spacing:.3em;color:#22d3ee">3D AI VOICE STUDIO</div></div>
<div style="padding:10px 26px 4px;text-align:center"><div style="font-size:20px;font-weight:800;color:#fff">Namaste, ${who}! 🙏</div>
<p style="color:#cdbbe0;font-size:14px;line-height:1.6;margin:8px 0 14px">${what} ke liye aapka verification code ye hai:</p>
<div style="font-size:40px;letter-spacing:12px;font-weight:900;background:#12071f;border:1px dashed #fbbf24;border-radius:16px;padding:16px 8px 16px 20px;color:#fbbf24">${code}</div>
<p style="color:#cdbbe0;font-size:13px;line-height:1.6;margin:14px 0 4px">⏱ Ye code <b>10 minute</b> tak chalega. Kisi ko mat batana.<br>Agar aapne request nahi ki to ise ignore karo.</p></div>
<table style="width:100%;border-top:1px solid #3b2260;margin-top:16px;font-size:12px;color:#b9a4d3"><tr><td style="padding:12px 20px">👤 <b style="color:#fff">${who}</b><br>🕒 ${istStamp()}</td><td style="padding:12px 20px;text-align:right">🌐 <a href="https://janusia.in" style="color:#22d3ee;text-decoration:none">janusia.in</a><br>⚙️ Version ${VERSION_TAG}</td></tr></table>
</div><p style="text-align:center;color:#7a6a94;font-size:11px;margin:12px 0 0">© Janusia · Ye automatic email hai, jawab dene ki zaroorat nahi.</p></div>`;
};

async function rateLimit(env, key, max, windowSec) {
  const now = Date.now(), r = await kget(env, "rl:" + key, { n: 0, t: now });
  if (now - r.t > windowSec * 1000) { r.n = 0; r.t = now; }
  r.n++; await kput(env, "rl:" + key, r, windowSec);
  return r.n > max;
}
async function startCode(env, req, body, now, kind) {
  const em = normEmail(body.email);
  if (!em) return { ok: false, code: "EMAIL", message: "Sirf @gmail.com email chalega (temp ya doosre mail allowed nahi)." };
  if (!/^[0-9a-f]{64}$/.test(String(body.pk || ""))) return { ok: false, code: "PW", message: "Password sahi format mein nahi hai (kam se kam 8 characters)." };
  const exists = await kget(env, "acc:" + em.key, null);
  if (kind === "signup" && exists && !exists.nopass) return { ok: false, code: "EXISTS", message: "Ye email pehle se registered hai — Login karo." };
  if (kind === "reset" && !exists) return { ok: false, code: "NOACC", message: "Is email se koi account nahi mila." };
  const ip = req.headers.get("CF-Connecting-IP") || "x";
  if (await rateLimit(env, "code:" + normIp(ip), 8, 3600)) return { ok: false, code: "RATE", message: "Bahut zyada code request. 1 ghante baad try karo." };
  const old = await kget(env, "pend:" + em.key, null);
  if (old && now - old.sentAt < 45000) return { ok: false, code: "WAIT", message: "Code abhi bheja hai — " + Math.ceil((45000 - (now - old.sentAt)) / 1000) + " sec baad dobara bhejo.", wait: Math.ceil((45000 - (now - old.sentAt)) / 1000) };
  const code = String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000)), salt = rand(8);
  await kput(env, "pend:" + em.key, { email: em.email, kind, salt, ph: await sha256hex(salt + body.pk), ch: await sha256hex(code + salt + em.key), tries: 0, sentAt: now }, 600);
  try { await sendMail(env, em.email, "Janusia code: " + code, mailHtml(code, kind === "reset" ? "Password reset" : "Account signup", body.name || (exists && exists.profile && exists.profile.name) || "")); }
  catch (e) {
    await env.JANUSIA.delete("pend:" + em.key);
    return e.code === "NO_MAIL"
      ? { ok: false, code: "NO_MAIL", message: "Email service abhi setup nahi hai (owner ko worker.js mein MAIL_WEBHOOK bharna hai). Owner se Contact karo." }
      : { ok: false, code: "MAIL_FAIL", message: "Email nahi ja paaya" + (e.detail ? ": " + e.detail : ". Thodi der baad try karo.") };
  }
  return { ok: true, sent: true, cooldown: 45, email: em.email };
}
async function verifyCode(env, body, now) {
  const em = normEmail(body.email); if (!em) return { ok: false, code: "EMAIL", message: "Email galat hai." };
  const p = await kget(env, "pend:" + em.key, null);
  if (!p) return { ok: false, code: "EXPIRED", message: "Code expire ho gaya ya bheja nahi gaya. Naya code mangao." };
  const left = Math.max(60, 600 - Math.round((now - p.sentAt) / 1000));
  if (p.tries >= 5) { await env.JANUSIA.delete("pend:" + em.key); return { ok: false, code: "TRIES", message: "Bahut galat try. Naya code mangao." }; }
  const ch = await sha256hex(String(body.code || "").replace(/\D/g, "") + p.salt + em.key);
  if (!safeEq(ch, p.ch)) { p.tries++; await kput(env, "pend:" + em.key, p, left); return { ok: false, code: "BADCODE", message: "Code galat hai (" + (5 - p.tries) + " try bache)." }; }
  await env.JANUSIA.delete("pend:" + em.key);
  let acc = await kget(env, "acc:" + em.key, null);
  if (p.kind === "signup") {
    if (acc && !acc.nopass) return { ok: false, code: "EXISTS", message: "Ye email pehle se registered hai." };
    if (acc) { acc.salt = p.salt; acc.ph = p.ph; delete acc.nopass; await kput(env, "acc:" + em.key, acc); return { ok: true, token: await newSession(env, em.key), account: accView(acc, now) }; }   // owner ne pehle se credits bheje the
    acc = { email: p.email, key: em.key, salt: p.salt, ph: p.ph, created: now, credits: 0, expiresAt: 0, orders: [], gens: 0, charsUsed: 0, spent: 0 };
    await kput(env, "acc:" + em.key, acc);
    await markRecent(env, em.key);
    await addEvent(env, { kind: "signup", email: p.email });
  } else {
    if (!acc) return { ok: false, code: "NOACC", message: "Account nahi mila." };
    acc.salt = p.salt; acc.ph = p.ph; await kput(env, "acc:" + em.key, acc);
  }
  return { ok: true, token: await newSession(env, em.key), account: accView(acc, now) };
}
async function authLogin(env, req, body, now) {
  const em = normEmail(body.email);
  if (!em || !/^[0-9a-f]{64}$/.test(String(body.pk || ""))) return { ok: false, code: "BAD", message: "Email ya password galat hai." };
  const fk = "lf:" + em.key, f = await kget(env, fk, { n: 0, until: 0 });
  if (f.until > now) return { ok: false, code: "LOCKED", message: "Bahut galat try. " + Math.ceil((f.until - now) / 60000) + " min baad try karo ya 'Password bhul gaye' use karo." };
  const acc = await kget(env, "acc:" + em.key, null);
  if (!acc || acc.nopass || !safeEq(await sha256hex(acc.salt + body.pk), acc.ph)) {
    f.n++; if (f.n >= 6) { f.until = now + 10 * 60000; f.n = 0; } await kput(env, fk, f, 900);
    return { ok: false, code: "BAD", message: "Email ya password galat hai." };
  }
  if (f.n) await kput(env, fk, { n: 0, until: 0 }, 60);
  const cfg = await getCfg(env);
  if (idBlocked(cfg, "em:" + em.key)) return { ok: false, code: "BLOCKED", blocked: true, message: "Ye account block hai. Contact karo." };
  return { ok: true, token: await newSession(env, em.key), account: accView(acc, now) };
}

/* ---- plan lagao (payment / owner grant) ---- */
async function applyPlan(env, key, q, ref, now) {
  const acc = await kget(env, "acc:" + key, null); if (!acc) return null;
  const live = accActive(acc, now);
  if (!live && acc.credits > 0) { const lost = acc.credits; acc.credits = 0; logCr(acc, -lost, "Purana plan expire hua — bache characters khatam", now); }
  acc.credits = (live ? acc.credits : 0) + q.credits;
  logCr(acc, q.credits, (q.name || "Plan") + (ref === "owner" ? " (owner ne diya)" : ref === "api" ? " (API se mila)" : ""), now);
  acc.expiresAt = Math.max(live ? acc.expiresAt : 0, now + q.days * DAY);
  acc.spent = (acc.spent || 0) + (q.payable || 0);
  acc.orders = [{ t: now, name: q.name, paid: q.payable || 0, credits: q.credits, days: q.days, ref }, ...(acc.orders || [])].slice(0, 12);
  await kput(env, "acc:" + key, acc);
  await addEvent(env, { kind: "sale", email: acc.email, name: q.name, paid: q.payable || 0, credits: q.credits, days: q.days, ref });
  return acc;
}
async function grantChars(env, body, ref, amount) {
  const em = normEmail(body.email), credits = Math.max(0, Math.min(50000000, Math.floor(amount != null ? amount : +(body.characters || body.credits) || 0))), days = Math.max(1, Math.min(365, Math.floor(+body.days || 30)));
  if (!em || !credits) return { ok: false, error: "Sahi @gmail.com aur credits daalo" };
  let created = false;
  if (!(await kget(env, "acc:" + em.key, null))) {   // account nahi bana to khud bana do, user baad mein Signup se password laga lega
    const now = Date.now();
    await kput(env, "acc:" + em.key, { email: em.email, key: em.key, nopass: true, created: now, credits: 0, expiresAt: 0, orders: [], gens: 0, charsUsed: 0, spent: 0 });
    await markRecent(env, em.key);
    created = true;
  }
  const acc = await applyPlan(env, em.key, { name: "Credits grant", credits, days, payable: 0 }, ref, Date.now());
  return acc ? { ok: true, account: accView(acc, Date.now()), added: credits, created } : { ok: false, error: "Account update nahi ho paaya, dobara try karo" };
}
// ---- TTS ENGINE POOL: owner ki working sk_car_ keys (KV: tts_engine_keys). Account-credits se voice isi pool se banti hai ----
const ENGINE_KV = "tts_engine_keys";
const engineList = env => kget(env, ENGINE_KV, []);
async function engineAdd(env, key) {
  const list = await engineList(env), h = (await sha256hex("eng:" + key)).slice(0, 16), now = Date.now();
  const e = list.find(x => x.h === h);
  if (e) { e.dead = 0; e.fails = 0; e.t = now; } else list.push({ h, k: key, added: now, t: now, dead: 0, fails: 0, used: 0 });
  await kput(env, ENGINE_KV, list.slice(-30)); return list.length;
}
const maskKey = k => k.slice(0, 8) + "…" + k.slice(-4);
async function ttsProxy(env, body) {
  const bad = (status, code, message) => json(env, { ok: false, code, message }, status);
  const rk = "res:" + clip(body.rtoken, 40), res = await kget(env, rk, null);
  if (!res || !res.acct) return bad(403, "RES", "Voice session expire ho gaya ya credits mode nahi hai. Dobara Generate dabao.");
  const p = body.payload || {}, text = String(p.transcript || ""), len = text.length;
  if (!len || len > 4000) return bad(400, "TEXT", "Hissa 1 se 4000 characters ka hona chahiye.");
  if ((res.used || 0) + len > res.chars) return bad(400, "OVER", "Reserved characters se zyada text bheja gaya.");
  const model = cv(env, "TTS_MODEL");   // model hamesha server se — client se nahi
  const vid = String((p.voice && p.voice.id) || ""); if (!/^[A-Za-z0-9_-]{8,64}$/.test(vid)) return bad(400, "VOICE", "Voice ID galat hai.");
  const of = p.output_format || {}, fmt = { container: of.container === "mp3" ? "mp3" : "raw" };
  if (fmt.container === "mp3") { fmt.sample_rate = +of.sample_rate || 44100; fmt.bit_rate = +of.bit_rate || 128000; } else { fmt.encoding = "pcm_s16le"; fmt.sample_rate = +of.sample_rate || 24000; }
  const payload = { model_id: model, transcript: text, voice: { mode: "id", id: vid }, output_format: fmt };
  if (/^[a-z]{2,3}(-[A-Za-z]{2,4})?$/.test(p.language || "")) payload.language = p.language;
  const g = p.generation_config; if (g && typeof g === "object") { payload.generation_config = {}; if (+g.speed > 0) payload.generation_config.speed = Math.min(2, Math.max(.5, +g.speed)); if (+g.volume > 0) payload.generation_config.volume = Math.min(2, Math.max(.5, +g.volume)); if (typeof g.emotion === "string" && /^[a-z_]{2,24}$/.test(g.emotion)) payload.generation_config.emotion = g.emotion; }
  res.used = (res.used || 0) + len; await kput(env, rk, res, 10800);
  let list = await engineList(env); const now = Date.now();
  if (!list.length) { res.used -= len; await kput(env, rk, res, 10800); return bad(503, "NOENGINE", "Voice engine abhi set nahi hai. Owner ko batao (Owner tab > sk_car key se 'Check Key Balance' dabana hai)."); }
  const live = list.filter(x => !x.dead || now - x.dead > 600000), order = (live.length ? live : list).slice().sort((a, b) => (a.last || 0) - (b.last || 0));
  let lastStatus = 0, dirty = false;
  for (const e of order.slice(0, 6)) {
    for (const ver of ["2025-04-16", "2024-11-13"]) {
      let r; try { r = await fetch("https://api.cartesia.ai/tts/bytes", { method: "POST", headers: { authorization: "Bearer " + e.k, "cartesia-version": ver, "content-type": "application/json" }, body: JSON.stringify(payload) }); } catch (_) { lastStatus = 0; break; }
      lastStatus = r.status;
      if (r.ok) { e.last = now; e.fails = 0; e.dead = 0; e.used = (e.used || 0) + len; await kput(env, ENGINE_KV, list); return new Response(r.body, { status: 200, headers: { "content-type": r.headers.get("content-type") || (fmt.container === "mp3" ? "audio/mpeg" : "application/octet-stream"), "cache-control": "no-store", ...cors(env) } }); }
      if (r.status === 400 && ver !== "2024-11-13") { const t = await r.text().catch(() => ""); if (/version/i.test(t)) continue; break; }
      if (r.status === 401 || r.status === 402 || r.status === 403) { e.dead = now; dirty = true; }
      else if (r.status === 429 || r.status >= 500) { e.fails = (e.fails || 0) + 1; e.last = now; dirty = true; }
      break;
    }
  }
  if (dirty) await kput(env, ENGINE_KV, list);
  res.used = Math.max(0, res.used - len); await kput(env, rk, res, 10800);
  return bad(503, "ENGINE", lastStatus === 429 ? "Voice engine abhi busy hai, thodi der baad dobara koshish karo." : "Voice engine ki saari keys ke engine credits khatam ya band hain (status " + lastStatus + "). Owner ko batao ki nayi sk_car key se 'Check Key Balance' kare.");
}
// ---- Engine (sk_car_) key ka balance: verify + KV mein pool track ----
const KEY_POOL_DEFAULT = 20000;
async function cartesiaStatus(key) {
  try { const r = await fetch("https://api.cartesia.ai/voices?limit=1", { headers: { authorization: "Bearer " + key, "cartesia-version": "2025-04-16" } }); return r.status; } catch (_) { return 0; }
}
async function keyBal(env, key, setPool) {
  const kk = "keybal:" + await sha256hex(key); let st = await kget(env, kk, null);
  if (!st) st = { pool: KEY_POOL_DEFAULT, sent: 0, t: Date.now() };
  if (setPool != null) st.pool = Math.max(0, Math.min(50000000, Math.floor(+setPool) || 0));
  return { kk, st, available: Math.max(0, st.pool - st.sent) };
}
async function keyInfo(env, req, body, send) {
  const key = String(body.key || "").trim();
  if (/^sk_car_/.test(key)) {
    const a = await authAdmin(env, req); if (a) return { ok: false, error: "Is key se credit sirf Owner bhej sakta hai — Owner password se kholo (" + a.error + ")" };
    const code = await cartesiaStatus(key);
    if (code === 401 || code === 403) return { ok: false, error: "Ye API key valid nahi hai (reject ho gayi)" };
    if (code !== 200) return { ok: false, error: "Key verify nahi ho paayi (status " + code + "). Thodi der baad try karo." };
    await engineAdd(env, key);   // working key ko voice-engine pool me auto-save
    const b = await keyBal(env, key, body.pool);
    if (body.pool != null) await kput(env, b.kk, b.st);
    return { ok: true, type: "cartesia", valid: true, pool: b.st.pool, sent: b.st.sent, available: b.available, _b: b };
  }
  return { ok: false, error: "API key galat hai (sk_car_... engine key ya jn_... internal key daalo)" };
}
function plansConf(env) {
  return { ok: true, tts: cv(env, "TTS_MODEL"), rc: RATE_CREDITS, rcf: RATE_FIRST, rr: RATE_RUPEES, fee: CUSTOM_FEE, feeAbove: CUSTOM_FEE_ABOVE, min: CUSTOM_MIN, minFirst: CUSTOM_MIN_FIRST, max: CUSTOM_MAX, starter: STARTER_CHARS, usd: 85, days: DAYS_OK, tiers: TIERS, classic: CLASSIC, boosts: BOOSTS };
}
async function payOrder(env, body, now) {
  const s = await getSession(env, body.token); if (!s) return { ok: false, code: "LOGIN", message: "Pehle login karo." };
  const q = quote(body, now, !((s.acc.orders || []).length || s.acc.spent)); if (!q) return { ok: false, code: "BAD", message: "Plan ya amount galat hai." };
  if (q.payable <= 0) return { ok: false, code: "FREE", message: "Rs.0 par free starter lo (Plans mein \"Free Starter\" button)." };
  const id = cv(env, "RZP_KEY_ID"), sec = cv(env, "RZP_KEY_SECRET");
  if (!id || !sec) return { ok: false, code: "NO_PAY", message: "Auto-payment abhi setup mein hai. UPI QR se pay karke screenshot bhejo.", quote: q };
  const r = await fetch("https://api.razorpay.com/v1/orders", { method: "POST", headers: { "content-type": "application/json", authorization: "Basic " + btoa(id + ":" + sec) },
    body: JSON.stringify({ amount: q.payable * 100, currency: "INR", receipt: "jn_" + rid(), notes: { email: s.acc.email, plan: q.name, days: q.days, credits: q.credits } }) });
  const o = await r.json().catch(() => ({}));
  if (!r.ok || !o.id) return { ok: false, code: "RZP", message: "Razorpay order nahi bana: " + clip(o.error && o.error.description, 120) };
  await kput(env, "ord:" + o.id, { key: s.key, q, paid: false, t: now }, 7 * 86400);
  return { ok: true, orderId: o.id, keyId: id, amount: q.payable * 100, quote: q, email: s.acc.email };
}
async function payVerify(env, body, now) {
  const s = await getSession(env, body.token); if (!s) return { ok: false, code: "LOGIN", message: "Pehle login karo." };
  const oid = clip(body.order_id, 40), pid = clip(body.payment_id, 40), sig = clip(body.signature, 100);
  const ord = await kget(env, "ord:" + oid, null);
  if (!ord || ord.key !== s.key) return { ok: false, code: "ORDER", message: "Order nahi mila." };
  if (ord.paid) return { ok: true, already: true, account: accView(s.acc, now) };
  const secret = cv(env, "RZP_KEY_SECRET");
  if (!secret || !safeEq(await hmacHex(secret, oid + "|" + pid), sig)) return { ok: false, code: "SIG", message: "Payment verify nahi ho paayi. Paisa kata ho to Contact karo." };
  ord.paid = true; ord.pid = pid; await kput(env, "ord:" + oid, ord, 7 * 86400);
  const acc = await applyPlan(env, s.key, ord.q, "rzp:" + pid, now);
  return { ok: true, account: accView(acc, now) };
}


/* =====================================================================
 *  ELEVENLABS ORDERS (v6.8): user script bhejta hai -> owner ko milti hai -> owner audio (file/link) wapas deta hai
 * ===================================================================== */
const EL_MAX = 100000, EL_DEF = { rate: 20, min: 20 }, EL_DEADLINES = [6, 12, 24, 48, 72, 168];
async function elCfg(env) { const c = await kget(env, "elcfg", {}); return { rate: +c.rate > 0 ? +c.rate : EL_DEF.rate, min: +c.min >= 0 ? +c.min : EL_DEF.min }; }
const elPrice = (chars, cfg) => Math.max(cfg.min, Math.ceil(chars / 1000 * cfg.rate));
const elLite = o => { const { text, ...r } = o; return r; };
async function elOrder(env, body, now) {
  const s = await getSession(env, body.token); if (!s) return { ok: false, code: "LOGIN", message: "Pehle login karo." };
  const text = String(body.text || "").replace(/\r/g, "").trim();
  if (!text) return { ok: false, code: "TEXT", message: "Script khaali hai." };
  if (text.length > EL_MAX) return { ok: false, code: "TEXT", message: "Script 100,000 characters se zyada nahi ho sakti." };
  const voiceName = clip(body.voiceName, 60).trim(), voiceId = clip(body.voiceId, 60).trim().replace(/[^A-Za-z0-9_-]/g, ""), model = clip(body.model, 40).trim();
  if (!voiceName && !voiceId) return { ok: false, code: "VOICE", message: "Voice name ya Voice ID likho." };
  if (!/^[A-Za-z0-9._-]{3,40}$/.test(model)) return { ok: false, code: "MODEL", message: "Model chuno." };
  const dl = EL_DEADLINES.includes(+body.deadlineH) ? +body.deadlineH : 24;
  if (await rateLimit(env, "elo:" + s.key, 12, 86400)) return { ok: false, code: "RATE", message: "Aaj ke liye bahut orders ho gaye. Kal try karo." };
  const cfg = await elCfg(env), id = rid() + rid().slice(0, 4);
  const o = { id, key: s.key, email: s.acc.email, name: clip((s.acc.profile && s.acc.profile.name) || "", 40), voiceName, voiceId, model, chars: text.length, text, deadlineH: dl, dueAt: now + dl * 3600000, note: clip(body.note, 300), price: elPrice(text.length, cfg), status: "new", paid: false, t: now, upd: now, result: null };
  await kput(env, "el:" + id, o);
  const idx = await kget(env, "elidx", []); idx.unshift(id); await kput(env, "elidx", idx.slice(0, 400));
  const mine = await kget(env, "elu:" + s.key, []); mine.unshift(id); await kput(env, "elu:" + s.key, mine.slice(0, 80));
  await addEvent(env, { kind: "elorder", email: s.acc.email, chars: o.chars, price: o.price, id });
  try { await sendMail(env, cv(env, "OWNER_EMAIL"), "Janusia ElevenLabs order: " + s.acc.email, `<div style="font-family:Arial"><h3>Naya ElevenLabs order</h3><p><b>${esc2(s.acc.email)}</b> · ${o.chars.toLocaleString("en-IN")} chars · Rs.${o.price}</p><p>Voice: ${esc2(voiceName)} ${esc2(voiceId)} · Model: ${esc2(model)} · Deadline: ${dl}h</p><p>Owner tab me dekho.</p></div>`); } catch (_) {}
  return { ok: true, order: elLite(o) };
}
const esc2 = t => String(t || "").replace(/[<>&"]/g, "");
async function elMine(env, body) {
  const s = await getSession(env, body.token); if (!s) return { ok: false, code: "LOGIN", message: "Pehle login karo." };
  const ids = await kget(env, "elu:" + s.key, []);
  const rows = (await Promise.all(ids.slice(0, 40).map(i => kget(env, "el:" + i, null)))).filter(Boolean).map(elLite);
  return { ok: true, orders: rows, cfg: await elCfg(env) };
}
async function elFile(env, o, name) {
  if (!o || !o.result || !o.result.file) return json(env, { ok: false, error: "File nahi mili" }, 404);
  const f = o.result.file, bufs = [];
  for (let i = 0; i < f.parts; i++) { const b = await env.JANUSIA.get("elf:" + o.id + ":" + i, "arrayBuffer"); if (!b) return json(env, { ok: false, error: "File ka hissa gum hai" }, 404); bufs.push(b); }
  return new Response(new Blob(bufs, { type: f.type || "audio/mpeg" }), { status: 200, headers: { "content-type": f.type || "audio/mpeg", "cache-control": "no-store", ...cors(env) } });
}
async function elAdmin(env, path, body, now) {
  if (path === "/api/admin/el-config") {
    const c = await elCfg(env); if (body.rate != null) c.rate = Math.max(0, Math.min(100000, +body.rate || 0)) || c.rate; if (body.min != null) c.min = Math.max(0, Math.min(100000, +body.min || 0));
    await kput(env, "elcfg", c); return { ok: true, cfg: c };
  }
  if (path === "/api/admin/el-list") {
    const ids = await kget(env, "elidx", []), rows = (await Promise.all(ids.slice(0, 120).map(i => kget(env, "el:" + i, null)))).filter(Boolean).map(elLite);
    return { ok: true, orders: rows, cfg: await elCfg(env), now };
  }
  const id = safeId(body.id), o = id ? await kget(env, "el:" + id, null) : null;
  if (!o) return { ok: false, error: "Order nahi mila" };
  if (path === "/api/admin/el-get") return { ok: true, order: o };
  if (path === "/api/admin/el-update") {
    if (body.paid != null) { o.paid = !!body.paid; if (o.paid && o.status === "new") o.status = "paid"; }
    if (["new", "paid", "processing", "done", "cancelled"].includes(body.status)) o.status = body.status;
    if (body.link != null) { const l = clip(body.link, 400).trim(); if (l && !/^https:\/\//i.test(l)) return { ok: false, error: "Link https:// se shuru hona chahiye" }; o.result = { ...(o.result || {}), link: l }; if (l && body.status == null) o.status = "done"; }
    if (body.price != null && +body.price >= 0) o.price = Math.min(10000000, Math.round(+body.price));
    if (body.ownerNote != null) o.ownerNote = clip(body.ownerNote, 300);
    o.upd = now; await kput(env, "el:" + id, o); return { ok: true, order: elLite(o) };
  }
  return null;
}

/* ------------------------------ PUBLIC ------------------------------ */
function trackTime(u, body, now) {
  const tab = safeTab(body.tab);
  const gap = now - (u.lastPing || 0);
  if (u.lastPing && gap <= ONLINE_MS) {
    const d = Math.min(gap, 90000) / 1000;
    u.timeSec = (u.timeSec || 0) + d; u.tabSec = u.tabSec || {}; u.tabSec[tab] = (u.tabSec[tab] || 0) + d;
  } else { u.sessions = (u.sessions || 0) + 1; u.sessionStart = now; }
  u.lastPing = now; u.lastSeen = now; u.lastTab = tab;
}

async function hello(env, req, body) {
  const now = Date.now(), cfg = await getCfg(env);
  const { u, w, isNew } = await loadUser(env, req, body, now);
  const fresh = now - (u.lastPing || 0) > 10 * 60000;
  trackTime(u, body, now); u.visits = (u.visits || 0) + (fresh ? 1 : 0);
  await kput(env, "u:" + w.ip, u);
  if (isNew) await indexUser(env, w.ip);
  if (fresh) {
    await addEvent(env, { kind: "visit", ip: w.ip, country: w.country, city: w.city, browser: u.browsers[u.browsers.length - 1], vpn: w.vpn });
    if (w.vpn && cfg.vpnBlock && !cfg.vpnAllow.includes(w.ip)) await addAlert(env, "VPN", `VPN/Proxy detect hua (${w.reasons.join(", ")}) · ISP: ${w.isp || "?"}`, w.ip);
  }
  if (u.cids.length > 3) await addAlert(env, "Multi-Account", `${w.ip} se ${u.cids.length} alag browser/ID (quota bypass ki koshish ho sakti hai)`, w.ip);
  return statusFor(env, cfg, w, body, u);
}

async function ping(env, req, body) {
  const now = Date.now(), cfg = await getCfg(env);
  const { u, w, isNew } = await loadUser(env, req, body, now);
  trackTime(u, body, now); u.custom = u.custom || !!body.custom;
  await kput(env, "u:" + w.ip, u);          // sirf 1 write
  if (isNew) await indexUser(env, w.ip);
  return statusFor(env, cfg, w, body, u);
}

async function gate(env, req, body) {
  const now = Date.now(), cfg = await getCfg(env);
  const chars = Math.max(0, Math.min(500000, Math.floor(+body.chars || 0)));
  const custom = !!body.custom;
  const { u, w } = await loadUser(env, req, body, now);
  const fail = async (code, message) => { await kput(env, "u:" + w.ip, u); return { ok: false, code, message, ...(await statusFor(env, cfg, w, body, u)) }; };

  const sess = body.token ? await getSession(env, body.token) : null;
  const useCr = !!body.useCredits && !custom;
  if (!chars) return fail("EMPTY", "Text khaali hai.");
  if (isBlocked(cfg, w, body, sess)) { await addEvent(env, { kind: "denied", why: "blocked", ip: w.ip }); return fail("BLOCKED", "Owner ne aapka IP/Device block kar diya hai."); }
  if (cfg.pause.until > now) return fail("PAUSED", cfg.pause.msg || "API abhi temporary band hai.");
  if (body.webdriver) { await addAlert(env, "Bot", "Automated browser ne generate try kiya", w.ip); return fail("BOT", "Automated bot activity detect hui."); }
  if (useCr && body.gid) {   // same request dobara aaye (slow network/retry) to dobara paise mat kaato
    const prev = await kget(env, "gid:" + clip(body.gid, 40), null);
    if (prev && prev.token && await kget(env, "res:" + prev.token, null)) return { ok: true, token: prev.token, dup: true, ...(await statusFor(env, cfg, w, body, u, sess)) };
  }
  if (useCr) {
    if (!sess) return fail("LOGIN", "Characters use karne ke liye pehle login karo.");
    if (!accActive(sess.acc, now)) return fail("NOPLAN", "Aapka plan khatam ya expire ho gaya hai. Plans tab se naya plan lo.");
    if (sess.acc.credits < chars) return fail("CREDITS", `Aapke paas sirf ${sess.acc.credits.toLocaleString("en-IN")} characters bache hain, aapne ${chars.toLocaleString("en-IN")} maange. Chhota text likho ya naya plan lo.`);
  }
  if (vpnBlocked(cfg, w, custom || useCr)) {
    await addEvent(env, { kind: "denied", why: "vpn", ip: w.ip, country: w.country });
    return fail("VPN", "⚠️ VPN/Proxy detect hua. Free voice ke liye VPN band karke page refresh karein. Ya apni API key connect karein — uspe koi rok nahi.");
  }

  let reservedKeys = [];
  if (!custom && !useCr) {
    if (u.tempUntil > now) return fail("TEMP", `Bar-bar rule todne par temporary block laga hai (${Math.ceil((u.tempUntil - now) / 1000)} sec).`);
    u.hits = (u.hits || []).filter(t => now - t < DAY);
    const last = u.hits[u.hits.length - 1] || 0, gap = cfg.minGapSec * 1000;
    const { keys, used } = await usageOf(env, w, body);
    if (used >= cfg.freeChars || used + chars > cfg.freeChars) {
      await addAlert(env, "Free Limit", `${w.ip} ne free ${cfg.freeChars} chars limit ke baad try kiya (used ${used}, maang ${chars})`, w.ip);
      return fail("QUOTA", used >= cfg.freeChars
        ? `Aapki free ${cfg.freeChars} characters ki limit poori ho chuki hai. Aage use karne ke liye Connect tab mein apni API key file upload ya connect karein.`
        : `Free limit mein sirf ${cfg.freeChars - used} characters bache hain, aapne ${chars} maange. Chhota text likhein ya API key connect karein.`);
    }
    if (now - last < gap) {
      u.strikes = (u.strikes || 0) + 1;
      if (u.strikes >= 3) { u.tempUntil = now + 15 * 60000; u.strikes = 0; await addAlert(env, "Auto Temp Block", "Repeated rapid requests -> 15 min block", w.ip); }
      return fail("RATE", `Thoda ruko, ${Math.ceil((gap - (now - last)) / 1000)} sec baad dobara try karein.`);
    }
    if (u.hits.filter(t => now - t < 60000).length >= cfg.maxPerMin || u.hits.length >= cfg.maxPerDay) {
      u.tempUntil = now + 15 * 60000; await addAlert(env, "Rate Limit", "Per-minute/day limit cross -> 15 min block", w.ip);
      return fail("RATE", "Rate limit poori ho gayi. 15 minute baad try karein ya apni API key connect karein.");
    }
    u.hits.push(now); await addUsage(env, keys, chars); u.freeChars = (u.freeChars || 0) + chars; reservedKeys = keys;
  }
  const token = rid() + rid();
  if (useCr) {
    sess.acc.credits -= chars; logCr(sess.acc, -chars, "Voice banane ke liye " + chars + " characters", now);
    await kput(env, "acc:" + sess.key, sess.acc);
    if (body.gid) await kput(env, "gid:" + clip(body.gid, 40), { token }, 900);
  }
  await kput(env, "res:" + token, { ip: w.ip, keys: reservedKeys, chars, custom, acct: useCr ? sess.key : "", used: 0 }, useCr ? 10800 : 900);
  await kput(env, "u:" + w.ip, u);
  return { ok: true, token, ...(await statusFor(env, cfg, w, body, u, sess)) };
}

async function done(env, req, body) {
  const now = Date.now(), tk = "res:" + clip(body.token, 40);
  const r = await kget(env, tk, null);
  if (!r) return { ok: false, code: "NO_TOKEN" };
  await env.JANUSIA.delete(tk);
  const u = await kget(env, "u:" + r.ip, null);
  if (r.acct) {
    const a = await kget(env, "acc:" + r.acct, null);
    if (a) { if (!body.ok) { a.credits += r.chars; logCr(a, r.chars, "Voice nahi bani — characters wapas", now); } else { a.gens = (a.gens || 0) + 1; a.charsUsed = (a.charsUsed || 0) + r.chars; } await kput(env, "acc:" + r.acct, a); }
  }
  if (!body.ok) {
    if (r.keys.length) await addUsage(env, r.keys, -r.chars);
    if (u) { u.freeChars = Math.max(0, (u.freeChars || 0) - (r.custom ? 0 : r.chars)); u.hits = (u.hits || []).slice(0, -1); await kput(env, "u:" + r.ip, u); }
    return { ok: true, refunded: true };
  }
  const credits = Math.max(1, Math.ceil(r.chars / 10));
  if (u) { u.chars = (u.chars || 0) + r.chars; u.credits = (u.credits || 0) + credits; u.gens = (u.gens || 0) + 1; u.custom = u.custom || r.custom; u.lastGen = now; await kput(env, "u:" + r.ip, u); }
  const g = await getGlobal(env); g.chars += r.chars; g.credits += credits; g.gens += 1; await kput(env, "g", g);
  await addEvent(env, { kind: "gen", ip: r.ip, chars: r.chars, credits, voice: clip(body.voice, 40), key: r.custom ? "own-key" : "free", country: u && u.country });
  return { ok: true };
}

/* ------------------------------ ADMIN ------------------------------ */
async function sha256hex(str) {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(str));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, "0")).join("");
}
async function authAdmin(env, req) {
  const ip = req.headers.get("CF-Connecting-IP") || "x", fk = "adminfail:" + ip;
  const f = await kget(env, fk, { n: 0, until: 0 });
  if (f.until > Date.now()) return { code: "LOCKED", status: 429, error: "Bahut galat try hue. " + Math.ceil((f.until - Date.now()) / 1000) + " sec ruko, phir sahi password se dobara try karo." };
  const pass = String(req.headers.get("x-admin-pass") || "").trim();
  const extra = [env.ADMIN_PASSWORD, env.ADMIN_PASSWORD2].filter(Boolean).flatMap(v => String(v).split(/[\n|]/)).map(v => v.trim()).filter(Boolean);
  const ok = pass.length > 0 && ((await sha256hex(pass)) === OWNER_HASH || extra.includes(pass));
  if (ok) { if (f.n) await kput(env, fk, { n: 0, until: 0 }, 60); return null; }
  f.n++; let left = 8 - f.n;
  if (f.n >= 8) { f.until = Date.now() + 3 * 60000; f.n = 0; left = 0; }
  await kput(env, fk, f, 900);
  return { code: "BAD_PASS", status: 401, error: "Owner password galat hai (" + left + " try bache). Website ke Owner tab wala hi password daalo." };
}

let ovCache = { t: 0, d: null };
async function overview(env) {
  const now = Date.now();
  if (ovCache.d && now - ovCache.t < 6000) return { ...ovCache.d, now };
  const cfg = await getCfg(env);
  const idx = await kget(env, "uidx", []);
  const [users, evs, g] = await Promise.all([Promise.all(idx.map(ip => kget(env, "u:" + ip, null))), kget(env, "evlog", []), getGlobal(env)]);
  const set = new Set(cfg.blocked);
  const rows = users.filter(Boolean).map(u => ({
    ...u, hits: undefined, devs: undefined,
    blocked: set.has(u.ip) || (u.cids || []).some(c => set.has(c)),
    tempBlocked: u.tempUntil > now,
    onlineNow: now - (u.lastPing || 0) < ONLINE_MS,
    vpnAllowed: cfg.vpnAllow.includes(u.ip),
  })).sort((a, b) => (b.lastPing || b.lastSeen) - (a.lastPing || a.lastSeen));
  const online = rows.filter(r => r.onlineNow).map(r => ({ ip: r.ip, ts: r.lastPing, since: r.sessionStart, tab: r.lastTab, browser: (r.browsers || []).slice(-1)[0], country: r.country, city: r.city, region: r.region, isp: r.isp, custom: r.custom, vpn: r.vpn }));
  const d = {
    cfg: { freeChars: cfg.freeChars, budget: cfg.budget, pause: cfg.pause, blocked: cfg.blocked, vpnBlock: cfg.vpnBlock, vpnAllow: cfg.vpnAllow, minGapSec: cfg.minGapSec, maxPerMin: cfg.maxPerMin, maxPerDay: cfg.maxPerDay },
    global: { ...g, visits: rows.reduce((a, r) => a + (r.visits || 0), 0) }, online, users: rows, events: evs,
    totals: { users: rows.length, blocked: rows.filter(r => r.blocked).length, vpn: rows.filter(r => r.vpn).length, onlineIps: online.length, onlineSessions: online.length },
  };
  ovCache = { t: now, d };
  return { ...d, now };
}

// ---- UTR claims (user bheje -> owner confirm karke credits de) + APK ek-baar ----
async function utrClaim(env, body, now) {
  const s = await getSession(env, body.token); if (!s) return { ok: false, code: "LOGIN", message: "Pehle login karo." };
  const utr = String(body.utr || "").replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z0-9]{10,25}$/.test(utr)) return { ok: false, message: "Sahi UTR / Transaction ID daalo (kam se kam 10 character)." };
  if (await rateLimit(env, "utr:" + s.key, 8, 86400)) return { ok: false, message: "Aaj bahut UTR requests ho gayi. Kal try karo ya Telegram par batao." };
  if (await kget(env, "utr:" + utr, null)) return { ok: false, message: "Ye UTR pehle hi submit ho chuka hai." };
  const amount = Math.max(0, Math.min(1000000, Math.round(+body.amount || 0))), credits = Math.max(0, Math.min(50000000, Math.floor(+body.credits || 0))), days = Math.max(1, Math.min(365, Math.floor(+body.days || 1)));
  const id = rid() + rid().slice(0, 4);
  const r = { id, key: s.key, email: s.acc.email, utr, amount, listPrice: Math.round(+body.listPrice || 0), discount: Math.round(+body.discount || 0), promo: body.promo ? "1" : "", plan: clip(body.plan, 80), days, credits, pack: clip(body.pack, 20), account: clip(body.account, 40), tag: clip(body.tag, 40), t: now, status: "pending" };
  await kput(env, "utrc:" + id, r); await kput(env, "utr:" + utr, id);
  const idx = await kget(env, "utridx", []); idx.unshift(id); await kput(env, "utridx", idx.slice(0, 300));
  await addEvent(env, { kind: "utr", email: r.email, name: r.plan, paid: amount, utr });
  return { ok: true, id };
}
async function utrAdmin(env, path, body, now) {
  if (path === "/api/admin/utr-list") {
    const idx = await kget(env, "utridx", []), rows = (await Promise.all(idx.slice(0, 120).map(i => kget(env, "utrc:" + i, null)))).filter(Boolean);
    rows.sort((a, b) => (a.status === "pending" ? 0 : 1) - (b.status === "pending" ? 0 : 1) || b.t - a.t);
    return { ok: true, items: rows.map(r => ({ id: r.id, email: r.email, utr: r.utr, amount: r.amount, discount: r.discount, promo: r.promo, plan: r.plan, days: r.days, credits: r.credits, account: r.account, t: r.t, status: r.status })) };
  }
  const id = safeId(body.id), r = id ? await kget(env, "utrc:" + id, null) : null;
  if (!r) return { ok: false, error: "Request nahi mili" };
  if (r.status !== "pending") return { ok: false, error: "Ye request pehle hi " + r.status + " ho chuki hai" };
  if (body.action === "reject") { r.status = "rejected"; r.at = now; await kput(env, "utrc:" + id, r); return { ok: true }; }
  if (body.action !== "confirm") return { ok: false, error: "action galat" };
  const acc = await applyPlan(env, r.key, { name: r.plan || "Plan", credits: r.credits, days: r.days, payable: r.amount }, "utr:" + r.utr, now);
  if (!acc) return { ok: false, error: "Account nahi mila" };
  r.status = "confirmed"; r.at = now; await kput(env, "utrc:" + id, r);
  return { ok: true, added: r.credits };
}
async function apkClaim(env, body, now) {
  const s = await getSession(env, body.token); if (!s) return { ok: false, code: "LOGIN", message: "Pehle login karo." };
  if (s.acc.apk) return { ok: false, used: true, message: "Is account se APK pehle hi download ho chuki hai." };
  s.acc.apk = now; await kput(env, "acc:" + s.key, s.acc); return { ok: true };
}

async function admin(env, req, path, body) {
  ovCache = { t: 0, d: null };
  if (path === "/api/admin/overview") return overview(env);
  if (path.startsWith("/api/admin/el-")) return elAdmin(env, path, body, Date.now());
  if (path === "/api/admin/utr-list" || path === "/api/admin/utr-decide") return utrAdmin(env, path, body, Date.now());

  if (path === "/api/admin/block") {
    let t = clip(body.target, 80).trim(); if (!t) return { ok: false };
    if (t.includes("@")) { const em = normEmail(t); if (!em) return { ok: false, error: "Sirf valid @gmail.com daalo" }; t = "em:" + em.key; }
    const cfg = await getCfg(env), u = await kget(env, "u:" + t, null);
    const extra = (Array.isArray(body.ids) ? body.ids : []).map(x => clip(x, 80)).filter(Boolean).slice(0, 12), ids = [t, ...(u ? (u.cids || []) : []), ...extra];
    if (body.block) {
      for (const id of ids) if (!cfg.blocked.includes(id)) cfg.blocked.push(id);
      await addAlert(env, "Admin Block", "Owner ne block kiya: " + t, t);
    } else {
      const drop = new Set(ids);
      cfg.blocked = cfg.blocked.filter(x => !drop.has(x));
      if (u) { u.tempUntil = 0; u.strikes = 0; await kput(env, "u:" + t, u); }
      await addAlert(env, "Admin Unblock", "Owner ne unblock kiya: " + t, t);
    }
    await putCfg(env, cfg); return { ok: true, ids };
  }
  if (path === "/api/admin/accounts") {
    const idx = await recentKeys(env, 300), cfg = await getCfg(env), now = Date.now();
    const rows = (await Promise.all(idx.map(k => kget(env, "acc:" + k, null)))).filter(Boolean)
      .map(a => { const id = "em:" + a.key, un = cfg.unb24[id]; return { ...accView(a, now), key: a.key, blocked: cfg.blocked.includes(id), unb24Until: un && un.until > now ? un.until : 0, unb24Used: !!un }; }).sort((a, b) => b.created - a.created);
    return { ok: true, accounts: rows, total: idx.length, spent: rows.reduce((x, r) => x + (r.spent || 0), 0), mail: !!(cv(env, "MAIL_WEBHOOK") || cv(env, "BREVO_KEY")), pay: !!(cv(env, "RZP_KEY_ID") && cv(env, "RZP_KEY_SECRET")) };
  }
  if (path === "/api/admin/engine") {   // TTS engine keys: list / add / remove / clear
    let list = await engineList(env); const act = body.action || "list";
    if (act === "add") { const k = String(body.key || "").trim(); if (!/^sk_car_/.test(k)) return { ok: false, error: "sk_car_ key daalo" }; const c = await cartesiaStatus(k); if (c !== 200) return { ok: false, error: c === 401 ? "Ye key galat hai (provider ne reject ki). Dobara copy karo." : (c === 402 || c === 403 || c === 429) ? "Key sahi hai par uska credit/plan khatam hai (status " + c + "). Naya credit wali key daalo." : c === 0 ? "Provider tak pahunch nahi paaye — thodi der baad try karo." : "Key valid nahi (status " + c + ")" }; await engineAdd(env, k); list = await engineList(env); }
    else if (act === "remove") { list = list.filter(x => x.h !== body.id); await kput(env, ENGINE_KV, list); }
    else if (act === "clear") { list = []; await kput(env, ENGINE_KV, list); }
    return { ok: true, keys: list.map(x => ({ id: x.h, mask: maskKey(x.k), dead: !!x.dead && Date.now() - x.dead < 600000, used: x.used || 0, added: x.added })) };
  }
  if (path === "/api/admin/unblock-24h") {   // custom voice / blocked user ko 24 ghante ke liye EK BAAR unblock
    let t = clip(body.target, 80).trim(); if (!t) return { ok: false, error: "Target do" };
    if (t.includes("@")) { const em = normEmail(t); if (!em) return { ok: false, error: "Sirf valid @gmail.com daalo" }; t = "em:" + em.key; }
    const cfg = await getCfg(env), u = await kget(env, "u:" + t, null), now = Date.now();
    if (cfg.unb24[t]) return { ok: false, error: "Is user ko 24h unblock pehle hi mil chuka hai (ek hi baar milta hai)" };
    const ids = [t, ...(u ? (u.cids || []) : [])].slice(0, 12), until = now + 24 * 3600000;
    for (const id of ids) cfg.unb24[id] = { until, at: now };
    await putCfg(env, cfg); await addAlert(env, "24h Unblock", "Owner ne 24 ghante ke liye unblock kiya: " + t, t);
    return { ok: true, until, ids };
  }
  if (path === "/api/admin/grant") {
    return grantChars(env, body, "owner");
  }
  if (path === "/api/admin/refund") {
    const em = normEmail(body.email), n = Math.max(0, Math.floor(+body.characters || 0));
    if (!em || !n) return { ok: false, error: "Gmail aur characters sahi daalo" };
    const acc = await kget(env, "acc:" + em.key, null); if (!acc) return { ok: false, error: "Is server par ye account nahi mila" };
    const take = Math.min(n, acc.credits || 0); acc.credits = (acc.credits || 0) - take;
    logCr(acc, -take, "Owner ne wapas liye", Date.now()); await kput(env, "acc:" + em.key, acc);
    return { ok: true, refunded: take, account: accView(acc, Date.now()) };
  }
  if (path === "/api/admin/vpn-allow") {
    const t = clip(body.target, 80).trim(); if (!t) return { ok: false };
    const cfg = await getCfg(env);
    cfg.vpnAllow = cfg.vpnAllow.filter(x => x !== t); if (body.allow) cfg.vpnAllow.push(t);
    await putCfg(env, cfg); await addAlert(env, "VPN Allow", (body.allow ? "VPN ki ijazat di: " : "VPN ijazat hatayi: ") + t, t); return { ok: true };
  }
  if (path === "/api/admin/reset-user") {
    const ip = clip(body.ip, 64), u = await kget(env, "u:" + ip, null); if (!u) return { ok: false };
    await Promise.all(["ip:" + ip, ...(u.cids || []).map(c => "cid:" + c)].map(k => kput(env, "use:" + k, { chars: 0 })));
    u.freeChars = 0; u.hits = []; u.strikes = 0; u.tempUntil = 0; await kput(env, "u:" + ip, u);
    await addAlert(env, "Quota Reset", "Owner ne free quota reset kiya: " + ip, ip); return { ok: true };
  }
  if (path === "/api/admin/config") {
    const cfg = await getCfg(env);
    if (body.freeChars != null) cfg.freeChars = Math.max(10, Math.min(5000, +body.freeChars | 0));
    if (body.budget != null) cfg.budget = Math.max(1000, +body.budget | 0);
    if (body.minGapSec != null) cfg.minGapSec = Math.max(0, Math.min(120, +body.minGapSec | 0));
    if (body.maxPerMin != null) cfg.maxPerMin = Math.max(1, Math.min(60, +body.maxPerMin | 0));
    if (body.maxPerDay != null) cfg.maxPerDay = Math.max(1, Math.min(500, +body.maxPerDay | 0));
    if (body.vpnBlock != null) cfg.vpnBlock = !!body.vpnBlock;
    if (body.yt != null) cfg.yt = clip(body.yt, 200);
    if (body.pause) {
      const ms = (Math.max(0, +body.pause.days || 0) * 86400000) + (Math.max(0, +body.pause.hours || 0) * 3600000);
      cfg.pause = ms > 0 ? { until: Date.now() + ms, msg: clip(body.pause.msg, 160) || "Studio maintenance ke liye API temporary band hai." } : { until: 0, msg: "" };
    }
    await putCfg(env, cfg); return { ok: true };
  }
  if (path === "/api/admin/reset-usage") { await kput(env, "g", { chars: 0, credits: 0, gens: 0 }); return { ok: true }; }
  if (path === "/api/admin/wipe") {
    const idx = await kget(env, "uidx", []), keys = ["uidx", "evlog", ...idx.map(ip => "u:" + ip)];
    let cursor; do { const r = await env.JANUSIA.list({ prefix: "use:", cursor, limit: 1000 }); keys.push(...r.keys.map(k => k.name)); cursor = r.list_complete ? null : r.cursor; } while (cursor);
    await Promise.all(keys.map(k => env.JANUSIA.delete(k)));
    await kput(env, "g", { chars: 0, credits: 0, gens: 0 }); return { ok: true, deleted: keys.length };
  }
  return null;
}

const ORIGINS = ["https://janusia.in", "https://www.janusia.in"];
function pickOrigin(req, env) {
  const o = req.headers.get("Origin") || "";
  if (env.ALLOWED_ORIGIN) return env.ALLOWED_ORIGIN;
  return ORIGINS.includes(o) || /^https:\/\/[a-z0-9-]+\.github\.io$/i.test(o) || /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(o) ? o : "https://janusia.in";
}
export default {
  async fetch(req, env) {
    const res = await handle(req, env);
    const h = new Headers(res.headers); h.set("Access-Control-Allow-Origin", pickOrigin(req, env)); h.set("Vary", "Origin");
    return new Response(res.body, { status: res.status, headers: h });
  },
};
async function handle(req, env) {
  {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(env) });
    if (!env.JANUSIA) return json(env, { ok: false, version: "6.8", kv: false, error: "KV binding JANUSIA missing" }, 500);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    if (path === "/") return json(env, { ok: true, service: "janusia-shield", version: "6.8", kv: true, mail: !!(cv(env, "MAIL_WEBHOOK") || cv(env, "BREVO_KEY")), pay: !!(cv(env, "RZP_KEY_ID") && cv(env, "RZP_KEY_SECRET")), time: Date.now() });
    const ip = req.headers.get("CF-Connecting-IP") || "x";
    if (path !== "/api/tts" && tooMany(ip)) return json(env, { ok: false, error: "Bahut zyada requests. Thoda ruko." }, 429);
    if (path === "/api/admin/el-upload" && req.method === "POST") {
      try {
        const a = await authAdmin(env, req); if (a) return json(env, { ok: false, code: a.code, error: a.error }, a.status);
        const q = url.searchParams, id = safeId(q.get("id")), idx = Math.floor(+q.get("idx")), total = Math.floor(+q.get("total")), o = id ? await kget(env, "el:" + id, null) : null;
        if (!o) return json(env, { ok: false, error: "Order nahi mila" }, 404);
        if (!(idx >= 0 && total >= 1 && total <= 12 && idx < total)) return json(env, { ok: false, error: "Chunk galat" }, 400);
        const buf = await req.arrayBuffer(); if (!buf.byteLength || buf.byteLength > 8 * 1048576) return json(env, { ok: false, error: "Chunk 8 MB se chhota hona chahiye" }, 413);
        await env.JANUSIA.put("elf:" + id + ":" + idx, buf);
        if (idx === total - 1) { o.result = { ...(o.result || {}), file: { name: clip(q.get("name") || "voice.mp3", 80).replace(/[^\w.\- ]/g, "_"), parts: total, size: Math.floor(+q.get("size")) || 0, type: /^audio\/[a-z0-9.+-]{2,20}$/.test(q.get("type") || "") ? q.get("type") : "audio/mpeg" } }; o.status = "done"; o.upd = Date.now(); await kput(env, "el:" + id, o); }
        return json(env, { ok: true, idx });
      } catch (e) { return json(env, { ok: false, error: "server error: " + (e && e.message) }, 500); }
    }
    let body = {};
    if (req.method === "POST") {
      if (+req.headers.get("content-length") > (path === "/api/el/order" ? 420000 : 8192)) return json(env, { ok: false, error: "too large" }, 413);
      try { body = await req.json(); } catch (_) {}
      if (!body || typeof body !== "object") body = {};
    }
    try {
      if (path === "/api/plans") return json(env, plansConf(env));
      if (path === "/api/tts") return await ttsProxy(env, body);
      if (path === "/api/key-balance") {
        if (tooMany(ip + "|key", 12)) return json(env, { ok: false, error: "Bahut zyada try. Thoda ruko." }, 429);
        const k0 = cv(env, "API_KEY");
        if (k0.length >= 12 && safeEq(String(body.key || ""), k0)) return json(env, { ok: true, type: "internal", valid: true, available: null, note: "Internal API key — koi limit nahi" });
        const d = await keyInfo(env, req, body); if (d._b) delete d._b; return json(env, d, d.ok ? 200 : 400);
      }
      if (path === "/api/credit") {   // API key se credits bhejna
        if (tooMany(ip + "|key", 12)) return json(env, { ok: false, error: "Bahut zyada try. Thoda ruko." }, 429);
        const k = cv(env, "API_KEY"), given = String(body.key || "");
        if (k.length >= 12 && safeEq(given, k)) return json(env, await grantChars(env, body, "api"));
        const d = await keyInfo(env, req, body, true); if (!d.ok) return json(env, d, 400);
        const want = body.all ? d.available : Math.floor(+(body.characters || body.credits) || 0);
        if (want <= 0) return json(env, { ok: false, error: d.available <= 0 ? "API key mein koi credit available nahi hai (0)" : "Kitne credits bhejne hain wo daalo" }, 400);
        if (want > d.available) return json(env, { ok: false, error: "API key mein sirf " + d.available.toLocaleString("en-IN") + " credits available hain" }, 400);
        const g = await grantChars(env, body, "key", want); if (!g.ok) return json(env, g, 400);
        d._b.st.sent += want; await kput(env, d._b.kk, d._b.st);
        return json(env, { ...g, keyLeft: Math.max(0, d._b.st.pool - d._b.st.sent) });
      }
      if (path === "/api/contact") {   // blocked user bhi owner ko email request bhej sake
        if (tooMany(ip + "|ct", 5)) return json(env, { ok: false, message: "Bahut zyada request. Thoda ruko." }, 429);
        if (await rateLimit(env, "ct:" + normIp(ip), 3, 3600)) return json(env, { ok: false, message: "Aap pehle hi request bhej chuke ho. Owner jaldi dekhega." });
        const E = s => clip(s, 600).replace(/[<>&]/g, c => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;" }[c]));
        const html = `<div style="font-family:Arial,sans-serif"><h3>Janusia — Unblock / Support request</h3><p><b>Message:</b><br>${E(body.msg || "(khaali)")}</p><hr><p>Email: ${E(body.email || "-")}<br>IP: ${E(ip)}<br>Device ID: ${E(body.cid || "-")}<br>Desh/Shehar: ${E(((req.cf && req.cf.country) || "") + " " + ((req.cf && req.cf.city) || ""))}<br>Time: ${new Date().toISOString()}</p><p>Unblock karne ke liye Owner tab → Block list ya IP/Device ID daalo.</p></div>`;
        try { await sendMail(env, cv(env, "OWNER_EMAIL"), "Janusia request: " + clip(body.email || ip, 40), html); } catch (e) { return json(env, { ok: false, message: "Email nahi ja paaya. Telegram se contact karo." }); }
        return json(env, { ok: true });
      }
      if (path === "/api/hello") return json(env, await hello(env, req, body));
      if (path === "/api/ping") return json(env, await ping(env, req, body));
      if (path === "/api/gate") return json(env, await gate(env, req, body));
      if (path.startsWith("/api/auth/") || path.startsWith("/api/pay/")) {
        if (tooMany(ip + "|auth", 25)) return json(env, { ok: false, code: "RATE", message: "Bahut zyada request. Thoda ruko." }, 429);
        const now = Date.now();
        if (path === "/api/auth/signup") return json(env, await startCode(env, req, body, now, "signup"));
        if (path === "/api/auth/forgot") return json(env, await startCode(env, req, body, now, "reset"));
        if (path === "/api/auth/verify") return json(env, await verifyCode(env, body, now));
        if (path === "/api/auth/login") return json(env, await authLogin(env, req, body, now));
        if (path === "/api/auth/me") { const s = await getSession(env, body.token); return json(env, s ? { ok: true, account: accView(s.acc, now), log: (s.acc.log || []).slice(0, 25) } : { ok: false, code: "LOGIN" }); }
        if (path === "/api/auth/logout") { const s = await getSession(env, body.token); if (s) await env.JANUSIA.delete("ses:" + s.h); return json(env, { ok: true }); }
        if (path === "/api/auth/profile") {   // onboarding form + rating
          const s = await getSession(env, body.token); if (!s) return json(env, { ok: false, code: "LOGIN" });
          const name = clip(body.name, 40).trim(), country = clip(body.country, 40).trim(), platform = clip(body.platform, 30).trim(), rating = Math.max(0, Math.min(5, Math.floor(+body.rating || 0)));
          if (!name) return json(env, { ok: false, message: "Naam likho" });
          s.acc.profile = { name, country, platform, rating, t: now }; await kput(env, "acc:" + s.key, s.acc);
          return json(env, { ok: true, account: accView(s.acc, now) });
        }
        if (path === "/api/auth/starter") {   // Rs.0 free starter: sirf ek baar, sirf pehle user ko
          const s = await getSession(env, body.token); if (!s) return json(env, { ok: false, code: "LOGIN", message: "Pehle login karo" });
          if ((s.acc.orders || []).length || s.acc.spent || s.acc.starter) return json(env, { ok: false, message: "Free starter pehle hi liya ja chuka hai" });
          s.acc.starter = now; await kput(env, "acc:" + s.key, s.acc);
          const acc = await applyPlan(env, s.key, { name: "Free Starter", credits: STARTER_CHARS, days: STARTER_DAYS, payable: 0 }, "starter", now);
          return json(env, { ok: true, account: accView(acc, now), added: STARTER_CHARS });
        }
        if (path === "/api/pay/order") return json(env, await payOrder(env, body, now));
        if (path === "/api/pay/verify") return json(env, await payVerify(env, body, now));
      }
      if (path === "/api/time") return json(env, { ok: true, now: Date.now() });
      if (path === "/api/pay/claim-utr") return json(env, await utrClaim(env, body, Date.now()));
      if (path === "/api/apk/claim") return json(env, await apkClaim(env, body, Date.now()));
      if (path === "/api/el/conf") return json(env, { ok: true, cfg: await elCfg(env), max: EL_MAX, deadlines: EL_DEADLINES });
      if (path === "/api/el/order") return json(env, await elOrder(env, body, Date.now()));
      if (path === "/api/el/my") return json(env, await elMine(env, body));
      if (path === "/api/el/file") {
        const s = await getSession(env, body.token), o = s ? await kget(env, "el:" + safeId(body.id), null) : null;
        if (!s || !o || o.key !== s.key) return json(env, { ok: false, error: "Order nahi mila" }, 404);
        return elFile(env, o);
      }
      if (path === "/api/admin/el-file") {
        const a = await authAdmin(env, req); if (a) return json(env, { ok: false, code: a.code, error: a.error }, a.status);
        return elFile(env, await kget(env, "el:" + safeId(body.id), null));
      }
      if (path === "/api/done") return json(env, await done(env, req, body));
      if (path.startsWith("/api/admin/")) {
        const a = await authAdmin(env, req);
        if (a) return json(env, { ok: false, code: a.code, error: a.error }, a.status);
        const r = await admin(env, req, path, body);
        return r ? json(env, r) : json(env, { ok: false, error: "not found" }, 404);
      }
    } catch (e) { return json(env, { ok: false, error: "server error: " + (e && e.message) }, 500); }
    return json(env, { ok: false, error: "not found" }, 404);
  }
}
