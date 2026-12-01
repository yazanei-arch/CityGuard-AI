'use strict';
/**
 * CrisisShield AI — protected municipal web server (hackathon prototype, zero dependencies).
 *
 *   node server.js
 *   Municipal site:  http://localhost:8080/
 *   SOC dashboard:   http://localhost:8080/dashboard
 *
 * SIMULATION NOTES (say this honestly to the judges):
 *  - Client IPs come from X-Forwarded-For so one laptop can simulate thousands of residents and bots.
 *  - X-Sim-Truth (resident|bot) is ground truth sent by the traffic generator. It is used ONLY to
 *    compute the scoreboard on the dashboard (see `outcome()`), never by the detector.
 *  - Server capacity is simulated as a budget of "work units" per second (CAPACITY).
 *  - The geo table and the alert feed are simulated (no real Home Front Command integration).
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');

const PORT = Number(process.env.PORT) || 8080;
const CAPACITY = Number(process.env.CAPACITY) || 300;     // work units per second
const SLICE_MS = 250;
const CITY_AREA = 'South Coast';                          // alert area of the demo city
const CRITICAL = new Set(['/', '/shelters', '/instructions', '/updates']);
const COST = { page: 1, search: 6, service: 3, lite: 0.1, challenge: 0.05, blocked: 0.01, shed: 0.02, notfound: 0.2 };
const SECRET = crypto.randomBytes(16);
const PUBLIC_DIR = path.join(__dirname, 'public');
const SCRIPTED_UA = /python|curl|go-http|wget|libwww|httpclient|scrapy|okhttp|^$/i;

// Simulated geo-IP table (prefix -> country, area)
const GEO = [
  ['31.154.', 'IL', 'South Coast'],
  ['46.116.', 'IL', 'South Coast'],
  ['79.176.', 'IL', 'Center'],
  ['77.137.', 'IL', 'Center'],
  ['109.64.', 'IL', 'North'],
  ['185.220.', 'DE', 'Europe'],
  ['5.188.', 'NL', 'Europe'],
  ['45.95.', 'RU', 'Russia'],
  ['103.21.', 'VN', 'Asia'],
  ['201.17.', 'BR', 'S. America'],
];
function geo(ip) {
  if (ip === '127.0.0.1' || ip === '::1' || ip.startsWith('::ffff:127.')) return { country: 'IL', area: CITY_AREA };
  for (const [p, c, a] of GEO) if (ip.startsWith(p)) return { country: c, area: a };
  return { country: '??', area: 'Unknown' };
}

// ---------------------------------------------------------------- state
const newOut = () => ({ ok: 0, challenged: 0, blocked: 0, failed: 0, shed: 0 });
const newSec = () => ({
  t: Date.now(), n: 0, spent: 0, ips: new Map(),
  f: { foreign: 0, inArea: 0, scripted: 0, search: 0, bust: 0, noSession: 0, hot: 0 },
  out: { resident: newOut(), bot: newOut() },
});

function initIot() {
  const d = {};
  for (let i = 1; i <= 8; i++) d['CAM-0' + i] = { kind: 'Camera', zone: 'VLAN-30', status: 'ok' };
  for (let i = 1; i <= 4; i++) d['TC-' + i] = { kind: 'Traffic controller', zone: 'VLAN-40', status: 'ok' };
  d['WTR-1'] = { kind: 'Water sensor', zone: 'VLAN-50', status: 'ok' };
  d['WTR-2'] = { kind: 'Water sensor', zone: 'VLAN-50', status: 'ok' };
  return d;
}

// Protection modes:
//   off     – no protection (the server takes everything)
//   generic – a typical DDoS filter: per-IP rate limit + "under attack" 5-second check for every visitor on any spike
//   crisis  – CrisisShield (siren-aware scoring, invisible check only for suspicious sources, lite mode, IoT link)
const MODES = ['off', 'generic', 'crisis'];
const MODE_LABEL = { off: 'No protection', generic: 'Generic DDoS filter', crisis: 'CrisisShield' };
const GENERIC = { rateLimit: 2, blockMs: 30000, waitMs: 5000 };
const comparison = {};   // scenario -> mode -> results (kept across resets)

function freshState(mode = 'crisis') {
  const now = Date.now();
  return {
    mode, shield: mode === 'crisis', startedAt: now,
    genUnder: false, genCalm: 0, genBlocks: 0, genLastLog: 0,
    siren: null,
    sessions: new Set(),
    ips: new Map(),
    residents: new Map(),
    slice: { start: now, spent: 0, nonCrit: 0 },
    sec: newSec(),
    history: [],
    timeline: [],
    phase: 'MONITORING', phaseSince: now,
    cls: 'NORMAL', clsSince: now, attackCalm: 0,
    risk: 0, evidence: [], attackEvidence: 0, rps: 0, util: 0, baseline: 5, spikeStart: null,
    lite: false, liteCalm: 0, recoverCalm: 0,
    newBlocks: [], newChallenges: 0, lastChallengeLog: 0,
    incident: null, report: null,
    iot: initIot(), iotEvents: [], correlations: [], multiVector: false,
    totals: { resident: newOut(), bot: newOut() },
    scenario: null, genResult: null,
  };
}
let S = freshState('crisis');
let genProc = null;

function log(level, msg) {
  S.timeline.push({ t: Date.now(), level, msg });
  if (S.timeline.length > 150) S.timeline.shift();
  console.log(`[${new Date().toLocaleTimeString()}] ${level.toUpperCase().padEnd(4)} ${msg}`);
}

const isAttack = c => c === 'ATTACK' || c === 'ATTACK_SURGE';
const sirenActive = now => S.siren && now - S.siren.t < 10 * 60 * 1000;
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const prefix16 = ip => ip.split('.').slice(0, 2).join('.');

// ---------------------------------------------------------------- helpers
function clientIp(req) {
  const xf = req.headers['x-forwarded-for'];
  if (xf) return String(xf).split(',')[0].trim();
  return req.socket.remoteAddress || '0.0.0.0';
}
function parseCookies(h) {
  const out = {};
  if (!h) return out;
  for (const part of h.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
const looksRandom = q => !!q && /^[a-z0-9]{8,}$/i.test(q) && /\d/.test(q);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function ipRec(ip, now) {
  let r = S.ips.get(ip);
  if (!r) {
    const g = geo(ip);
    r = { ip, country: g.country, area: g.area, first: now, last: now, times: [], n: 0, uas: new Set(),
      scripted: false, session: false, search: 0, bust: 0, critical: 0, passedAt: 0, challengedAt: 0,
      ignored: 0, blockedUntil: 0, blocks: 0, score: 0, why: [], action: 'allow' };
    S.ips.set(ip, r);
  }
  return r;
}

// ---- browser challenge (proof-of-work that a real browser solves in ~50ms with JS)
function challengeToken(ip, now) {
  const mac = crypto.createHmac('sha256', SECRET).update(ip + '|' + now).digest('hex').slice(0, 16);
  return now + '.' + mac;
}
function powOk(token, nonce) {
  const h = crypto.createHash('sha256').update(token + '.' + nonce).digest();
  return h[0] === 0 && h[1] < 16;
}
function verifyPass(cookie, ip, now) {
  if (!cookie) return false;
  const parts = cookie.split('.');
  if (parts.length !== 3) return false;
  const [ts, mac, nonce] = parts;
  if (now - Number(ts) > 10 * 60 * 1000) return false;
  const expect = crypto.createHmac('sha256', SECRET).update(ip + '|' + ts).digest('hex').slice(0, 16);
  if (mac !== expect) return false;
  return powOk(ts + '.' + mac, nonce);
}

// ---- simulated server capacity
function rollSlice(now) {
  if (now - S.slice.start >= SLICE_MS) S.slice = { start: now, spent: 0, nonCrit: 0 };
}
function trySpend(cost, crit, now) {
  rollSlice(now);
  const budget = CAPACITY * SLICE_MS / 1000;
  if (S.slice.spent + cost > budget) return false;
  if (S.shield && !crit && S.slice.nonCrit + cost > budget * 0.6) return false;   // reserve 40% for emergency pages
  S.slice.spent += cost;
  if (!crit) S.slice.nonCrit += cost;
  S.sec.spent += cost;
  return true;
}
function spendForced(cost, now) {
  rollSlice(now);
  S.slice.spent += cost;
  S.sec.spent += cost;
}

// Ground-truth scoreboard ONLY. The detector never reads `truth`.
function outcome(truth, kind) {
  S.sec.out[truth][kind]++;
  S.totals[truth][kind]++;
}

// ---------------------------------------------------------------- detection: per-source score
function scoreSource(rec, now) {
  const why = [];
  let s = 0;
  const rate = rec.times.length / 5;
  if (rate > 5) { s += 40; why.push(`high rate ${rate.toFixed(1)}/s`); }
  else if (rate > 2) { s += 20; why.push(`elevated rate ${rate.toFixed(1)}/s`); }
  if (rec.n > 3 && !rec.session) { s += 15; why.push('no session cookie'); }
  if (rec.scripted) { s += 25; why.push('scripted user-agent'); }
  if (rec.uas.size > 2) { s += 15; why.push(`${rec.uas.size} rotating user-agents`); }
  if (rec.n >= 4 && rec.search / rec.n > 0.5) { s += 15; why.push('search flooding'); }
  if (rec.bust >= 3) { s += 10; why.push('cache-busting queries'); }
  const sirenOn = sirenActive(now);
  if (rec.country !== 'IL') { s += sirenOn ? 15 : 5; why.push(`abroad (${rec.country})`); }
  if (rec.ignored >= 2) { s += 30; why.push('ignored browser check'); }
  if (sirenOn && rec.area === S.siren.area && rec.first >= S.siren.t - 5000) { s -= 15; why.push('arrived after alert, from alert area'); }
  if (rec.n >= 2 && rec.critical / rec.n >= 0.5 && rec.bust === 0) { s -= 10; why.push('reading emergency info'); }
  if (rec.passedAt && now - rec.passedAt < 10 * 60 * 1000) { s -= 40; why.push('passed browser check'); }
  rec.score = clamp(s, 0, 100);
  rec.why = why;
}

function decide(rec, now, rate) {
  if (rec.blockedUntil > now) return 'block';
  const passed = rec.passedAt && now - rec.passedAt < 10 * 60 * 1000;
  if (isAttack(S.cls)) {
    if (rec.score >= 70) {
      rec.blockedUntil = now + 60000; rec.blocks++;
      S.newBlocks.push(rec);
      return 'block';
    }
    if (!passed && (rec.score >= 35 || rate > 3)) return 'challenge';
  } else if (S.cls === 'UNEXPLAINED') {
    if (!passed && rec.score >= 50) return 'challenge';
  } else if (!passed && rate > 8) {
    return 'challenge';
  }
  return 'allow';
}

// ---------------------------------------------------------------- municipal site
const CITY = 'עיריית חוף-הדרום (עיר הדגמה)';
const SHELTERS = [
  ['מקלט ציבורי 1', 'רח׳ הנמל 12', 'פתוח'], ['מקלט ציבורי 4', 'שד׳ הים 40', 'פתוח'],
  ['מקלט בית ספר אלון', 'רח׳ האלון 3', 'פתוח'], ['חניון תת-קרקעי מרכז', 'רח׳ העצמאות 1', 'פתוח'],
  ['מקלט ציבורי 9', 'רח׳ הדקל 22', 'פתוח'], ['מקלט מתנ״ס', 'רח׳ הגפן 7', 'פתוח – נגיש'],
];
function page(title, body, banner = '') {
  return `<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} – ${CITY}</title><style>
body{font-family:Arial,sans-serif;margin:0;background:#f4f6f9;color:#1b2430}header{background:#0b3d6e;color:#fff;padding:14px 20px}
header a{color:#cfe4ff;margin-left:14px;text-decoration:none}main{max-width:860px;margin:20px auto;padding:0 16px}
.alert{background:#c62828;color:#fff;padding:12px 20px;font-weight:bold}.lite{background:#ffb300;color:#000;padding:6px 20px;font-size:14px}
.card{background:#fff;border-radius:8px;padding:16px;margin:12px 0;box-shadow:0 1px 3px #0002}table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #e3e7ee;text-align:right}
</style></head><body>${banner}<header><b>${CITY}</b><br><a href="/">ראשי</a><a href="/shelters">מקלטים</a><a href="/instructions">הנחיות</a><a href="/updates">עדכונים</a><a href="/services/payments">תשלומים</a><a href="/search?q=ארנונה">חיפוש</a></header><main>${body}</main></body></html>`;
}
function alertBanner() {
  if (!sirenActive(Date.now())) return '';
  return `<div class="alert">התרעה פעילה באזור ${esc(S.siren.area)} – היכנסו למרחב המוגן. מידע על מקלטים: <a style="color:#fff" href="/shelters">כאן</a></div>`;
}
function shelterTable() {
  return `<table><tr><th>מקלט</th><th>כתובת</th><th>סטטוס</th></tr>${SHELTERS.map(s => `<tr><td>${s[0]}</td><td>${s[1]}</td><td>${s[2]}</td></tr>`).join('')}</table>`;
}
function renderPage(p, url) {
  switch (p) {
    case '/': return page('ראשי', `<div class="card"><h2>ברוכים הבאים</h2><p>מידע חיוני בשעת חירום: <a href="/shelters">מקלטים</a> · <a href="/instructions">הנחיות</a> · <a href="/updates">עדכונים</a></p></div>`, alertBanner());
    case '/shelters': return page('מקלטים', `<div class="card"><h2>מקלטים ציבוריים פתוחים</h2>${shelterTable()}</div>`, alertBanner());
    case '/instructions': return page('הנחיות', `<div class="card"><h2>הנחיות פיקוד העורף</h2><ul><li>בשמיעת התרעה – היכנסו למרחב המוגן.</li><li>המתינו 10 דקות.</li><li>הישארו קשובים לעדכונים.</li></ul></div>`, alertBanner());
    case '/updates': return page('עדכונים', `<div class="card"><h2>עדכונים</h2><p>${sirenActive(Date.now()) ? `${new Date(S.siren.t).toLocaleTimeString('he-IL')} – התרעה באזור ${esc(S.siren.area)}. המקלטים הציבוריים פתוחים.` : 'אין התרעות פעילות.'}</p></div>`, alertBanner());
    case '/search': return page('חיפוש', `<div class="card"><h2>תוצאות חיפוש: ${esc(url.searchParams.get('q') || '')}</h2><p>נמצאו 3 תוצאות.</p></div>`);
    case '/services/payments': return page('תשלומים', `<div class="card"><h2>תשלום ארנונה</h2><p>שירות תשלומים מקוון.</p></div>`);
    case '/services/permits': return page('היתרים', `<div class="card"><h2>היתרים ורישוי</h2></div>`);
    default: return null;
  }
}
function litePage(p) {
  const lite = '<div class="lite">גרסת חירום קלה – CrisisShield מגן על האתר. המידע החיוני זמין.</div>';
  const body = p === '/instructions'
    ? '<div class="card"><h2>הנחיות</h2><ul><li>היכנסו למרחב המוגן.</li><li>המתינו 10 דקות.</li></ul></div>'
    : p === '/updates'
      ? `<div class="card"><h2>עדכונים</h2><p>${sirenActive(Date.now()) ? 'התרעה פעילה באזור ' + esc(S.siren.area) : 'אין התרעות פעילות.'}</p></div>`
      : `<div class="card"><h2>מקלטים פתוחים</h2>${shelterTable()}</div>`;
  return page('חירום', body, lite + alertBanner());
}
// cookie: cs_pass for CrisisShield's invisible check; cs_gpass for the generic filter's 5-second "under attack" page
function challengePage(token, cookie = 'cs_pass', waitMs = 0) {
  const msg = waitMs ? 'בודקים את הדפדפן שלכם. אנא המתינו 5 שניות…' : 'בודקים שאתם דפדפן אמיתי… זה לוקח פחות משנייה.';
  return `<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8"><title>בדיקת דפדפן</title></head>
<body style="font-family:Arial;text-align:center;padding-top:80px" data-wait="${waitMs}" data-cookie="${cookie}"><h2>${msg}</h2><p>הדף ייטען מחדש אוטומטית.</p>
<script>(async()=>{const t="${token}";const e=new TextEncoder();let n=0;
while(true){const b=new Uint8Array(await crypto.subtle.digest('SHA-256',e.encode(t+'.'+n)));if(b[0]===0&&b[1]<16)break;n++}
await new Promise(r=>setTimeout(r,${waitMs}));
document.cookie="${cookie}="+t+"."+n+";path=/;max-age=600";location.reload()})()</script></body></html>`;
}

// Generic filter: what a typical DDoS product does, with no knowledge of the emergency.
function decideGeneric(rec, now, rate, cookies, ip) {
  if (rec.gBlockedUntil > now) return 'block';
  if (rate > GENERIC.rateLimit) {                       // per-IP rate limit
    rec.gBlockedUntil = now + GENERIC.blockMs; S.genBlocks++;
    return 'block';
  }
  if (S.genUnder) {                                     // "under attack" mode: everyone waits 5 s once
    const c = cookies.cs_gpass;
    const ok = verifyPass(c, ip, now) && now - Number(c.split('.')[0]) >= GENERIC.waitMs;
    if (!ok) return 'gchallenge';
  }
  return 'allow';
}
const shedPage = () => page('עומס', `<div class="card"><h2>השירות אינו זמין זמנית</h2><p>בשל מצב חירום אנו מתעדפים מידע מציל חיים. <a href="/shelters">רשימת המקלטים</a></p></div>`);

function send(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(body);
}

function handleSite(req, res, url) {
  const now = Date.now();
  const p = url.pathname;
  const ip = clientIp(req);
  const truth = req.headers['x-sim-truth'] === 'bot' ? 'bot' : 'resident';   // scoreboard only
  const ua = String(req.headers['user-agent'] || '');
  const cookies = parseCookies(req.headers.cookie);
  const rec = ipRec(ip, now);

  // ---- features
  rec.last = now; rec.n++; rec.times.push(now);
  while (rec.times.length && rec.times[0] < now - 5000) rec.times.shift();
  if (rec.uas.size < 6) rec.uas.add(ua);
  const scripted = SCRIPTED_UA.test(ua);
  if (scripted) rec.scripted = true;
  const hasSession = !!(cookies.cs_sid && S.sessions.has(cookies.cs_sid));
  if (hasSession) rec.session = true;
  const isSearch = p === '/search';
  const bust = isSearch ? looksRandom(url.searchParams.get('q')) : url.search.length > 0;
  if (bust) rec.bust++;
  if (isSearch) rec.search++;
  const crit = CRITICAL.has(p);
  if (crit) rec.critical++;
  if (verifyPass(cookies.cs_pass, ip, now)) rec.passedAt = rec.passedAt || now;
  const rate = rec.times.length / 5;

  const sec = S.sec, f = sec.f;
  sec.n++;
  sec.ips.set(ip, (sec.ips.get(ip) || 0) + 1);
  if (rec.country !== 'IL') f.foreign++;
  if (rec.area === CITY_AREA) f.inArea++;
  if (scripted) f.scripted++;
  if (isSearch) f.search++;
  if (bust) f.bust++;
  if (!hasSession) f.noSession++;
  if (rate > 5) f.hot++;

  // resident tracking (scoreboard only): time from first visit to getting shelter info
  let resident = null;
  if (truth === 'resident') {
    const rid = String(req.headers['x-sim-id'] || ip + '|' + ua);
    resident = S.residents.get(rid);
    // 'rn…' ids are the generator's normal-day residents (not looking for shelters)
    if (!resident) { resident = { first: now, shelterAt: null, afterAlert: !!sirenActive(now) && !rid.startsWith('rn') }; S.residents.set(rid, resident); }
  }
  const gotShelter = () => { if (resident && p === '/shelters' && !resident.shelterAt) resident.shelterAt = now; };

  // ---- decision
  let action = 'allow';
  scoreSource(rec, now);                       // always score (detect-only when shield is off)
  if (S.mode === 'crisis') action = decide(rec, now, rate);
  else if (S.mode === 'generic') action = decideGeneric(rec, now, rate, cookies, ip);
  rec.action = action === 'gchallenge' ? 'challenge' : action;

  if (action === 'gchallenge') {
    spendForced(COST.challenge, now); outcome(truth, 'challenged');
    return send(res, 403, challengePage(challengeToken(ip, now), 'cs_gpass', GENERIC.waitMs), { 'x-cs-challenge': '1' });
  }
  if (action === 'block') {
    spendForced(COST.blocked, now); outcome(truth, 'blocked');
    return send(res, 403, 'Blocked by CrisisShield', { 'content-type': 'text/plain' });
  }
  if (action === 'challenge') {
    if (rec.challengedAt && now - rec.challengedAt > 1000) rec.ignored++;
    rec.challengedAt = now; S.newChallenges++;
    spendForced(COST.challenge, now); outcome(truth, 'challenged');
    return send(res, 403, challengePage(challengeToken(ip, now)), { 'x-cs-challenge': '1' });
  }

  const headers = {};
  if (!hasSession) {
    const sid = crypto.randomBytes(8).toString('hex');
    if (S.sessions.size > 100000) S.sessions.clear();
    S.sessions.add(sid);
    headers['set-cookie'] = `cs_sid=${sid}; Path=/; HttpOnly`;
  }

  if (S.shield && S.lite && crit) {
    spendForced(COST.lite, now); outcome(truth, 'ok'); gotShelter();
    return send(res, 200, litePage(p), headers);
  }
  if (S.shield && !crit && S.util > 0.85) {
    spendForced(COST.shed, now); outcome(truth, 'shed');
    return send(res, 503, shedPage(), headers);
  }
  const html = renderPage(p, url);
  if (html === null) { spendForced(COST.notfound, now); outcome(truth, 'ok'); return send(res, 404, 'Not found', { 'content-type': 'text/plain' }); }
  const cost = isSearch ? COST.search : p.startsWith('/services') ? COST.service : COST.page;
  if (!trySpend(cost, crit, now)) {
    outcome(truth, 'failed');
    return send(res, 503, '503 Service Unavailable – server overloaded', { 'content-type': 'text/plain' });
  }
  outcome(truth, 'ok'); gotShelter();
  return send(res, 200, html, headers);
}

// ---------------------------------------------------------------- global detector (every second)
const CLS_LABEL = {
  NORMAL: 'Normal operation',
  SURGE: 'Legitimate emergency surge',
  UNEXPLAINED: 'Unexplained surge – watching',
  ATTACK: 'DDoS attack',
  ATTACK_SURGE: 'DDoS during emergency surge',
};

function setPhase(phase, level, msg) {
  S.phase = phase; S.phaseSince = Date.now();
  log(level, `[${phase}] ${msg}`);
}

function tick() {
  const now = Date.now();
  const sec = S.sec;
  S.sec = newSec();
  S.util = sec.spent / CAPACITY;
  const top10 = [...sec.ips.values()].sort((a, b) => b - a).slice(0, 10).reduce((a, b) => a + b, 0);
  S.history.push({ t: sec.t, n: sec.n, f: sec.f, top10, uniq: sec.ips.size, util: S.util, out: sec.out, risk: S.risk });
  if (S.history.length > 180) S.history.shift();

  // ---- traffic features over last 3 seconds
  const win = S.history.slice(-3);
  const n = win.reduce((a, h) => a + h.n, 0);
  S.rps = n / win.length;
  const share = k => n ? win.reduce((a, h) => a + h.f[k], 0) / n : 0;
  const foreign = share('foreign'), inArea = share('inArea'), scripted = share('scripted'), search = share('search'),
    bust = share('bust'), noSession = share('noSession'), hot = share('hot');
  const topShare = n ? win.reduce((a, h) => a + h.top10, 0) / n : 0;

  const e = 100 * (0.30 * foreign + 0.25 * scripted + 0.20 * bust + 0.25 * hot + 0.15 * Math.max(0, noSession - 0.3) + 0.10 * search);
  S.attackEvidence = Math.round(clamp(e, 0, 100));

  const spike = S.rps > Math.max(25, 3 * S.baseline);
  if (spike && !S.spikeStart) S.spikeStart = now;
  if (!spike && S.cls === 'NORMAL') S.spikeStart = null;
  const sirenOn = sirenActive(now);

  let sirenNote;
  if (!sirenOn) sirenNote = spike ? 'No emergency alert active – surge is NOT explained by an emergency' : 'No emergency alert active';
  else {
    const d = Math.round(((S.spikeStart || now) - S.siren.t) / 1000);
    sirenNote = `Alert in ${S.siren.area} ${Math.round((now - S.siren.t) / 1000)}s ago` +
      (S.spikeStart ? (d >= -3 ? ` · surge began ${Math.max(d, 0)}s after alert (expected)` : ` · surge began ${-d}s BEFORE alert (suspicious)`) : '');
  }
  S.evidence = [
    { label: `Requests from alert area (${CITY_AREA})`, v: inArea, dir: 'legit' },
    { label: 'Requests from abroad', v: foreign, dir: 'attack' },
    { label: 'Scripted / bot user-agents', v: scripted, dir: 'attack' },
    { label: 'Cache-busting / random queries', v: bust, dir: 'attack' },
    { label: 'Traffic from high-rate sources (>5 req/s)', v: hot, dir: 'attack' },
    { label: 'Requests without a session', v: noSession, dir: 'attack' },
    { label: 'Expensive search requests', v: search, dir: 'attack' },
    { label: 'Share of top-10 sources', v: topShare, dir: 'neutral' },
  ];
  S.sirenNote = sirenNote;

  // ---- classification
  let c;
  if (spike && S.attackEvidence >= 25) c = sirenOn && inArea > 0.05 ? 'ATTACK_SURGE' : 'ATTACK';
  else if (spike) c = sirenOn ? 'SURGE' : 'UNEXPLAINED';
  else c = 'NORMAL';
  if (isAttack(S.cls) && !isAttack(c)) { S.attackCalm++; if (S.attackCalm < 5) c = S.cls; } else S.attackCalm = 0;
  if (c !== S.cls) {
    const lvl = isAttack(c) ? 'crit' : c === 'NORMAL' ? 'ok' : 'warn';
    log(lvl, `Classification: ${CLS_LABEL[S.cls]} → ${CLS_LABEL[c]} (attack evidence ${S.attackEvidence}/100, ${Math.round(S.rps)} req/s)`);
    S.cls = c; S.clsSince = now;
  }
  if (c === 'NORMAL') S.baseline = 0.9 * S.baseline + 0.1 * Math.max(S.rps, 1);
  S.history[S.history.length - 1].att = isAttack(S.cls);

  // ---- generic filter: turns on "under attack" mode on ANY spike (it cannot tell a siren crowd from a botnet)
  if (S.mode === 'generic') {
    if (spike) {
      S.genCalm = 0;
      if (!S.genUnder) { S.genUnder = true; log('warn', `Generic filter: traffic spike → "under attack" mode ON – every visitor must wait ${GENERIC.waitMs / 1000}s on a check page`); }
    } else if (S.genUnder && ++S.genCalm >= 15) { S.genUnder = false; log('ok', 'Generic filter: "under attack" mode OFF'); }
    if (S.genBlocks && now - S.genLastLog > 5000) {
      log('crit', `Generic filter: rate limit (> ${GENERIC.rateLimit} req/s per IP) blocked ${S.genBlocks} IP(s) for ${GENERIC.blockMs / 1000}s – this includes shared mobile-carrier IPs used by many residents`);
      S.genBlocks = 0; S.genLastLog = now;
    }
  }

  // ---- risk score
  let risk = S.attackEvidence * 1.2;
  if (S.cls === 'SURGE') risk = Math.max(risk, 25);
  if (S.cls === 'UNEXPLAINED') risk = Math.max(risk, 40);
  risk += Math.max(0, S.util - 0.6) * 50;
  if (S.multiVector && isAttack(S.cls)) risk += 15;
  S.risk = Math.round(0.6 * S.risk + 0.4 * clamp(risk, 0, 100));
  S.history[S.history.length - 1].risk = S.risk;

  // ---- lite emergency mode
  const wantLite = S.shield && (S.util > 0.7 || S.cls !== 'NORMAL');
  if (wantLite) {
    S.liteCalm = 0;
    if (!S.lite) { S.lite = true; log('info', 'Lite emergency mode ON – emergency pages served from cache (10× cheaper), non-critical services capped at 60%'); }
  } else if (S.lite && ++S.liteCalm >= 8) { S.lite = false; log('ok', 'Lite emergency mode OFF – full site restored'); }

  // ---- containment logging
  if (S.newBlocks.length) {
    const top = S.newBlocks.slice().sort((a, b) => b.score - a.score)[0];
    log('crit', `Blocked ${S.newBlocks.length} source(s) for 60s – e.g. ${top.ip} (${top.country}, score ${top.score}): ${top.why.slice(0, 3).join(', ')}`);
    S.newBlocks = [];
  }
  if (S.newChallenges && now - S.lastChallengeLog > 5000) {
    log('warn', `Browser check sent to ${S.newChallenges} suspicious request(s) – real browsers pass automatically, bots don't`);
    S.lastChallengeLog = now; S.newChallenges = 0;
  }

  // ---- phase machine: Detect → Assess → Contain → Recover
  const inc = S.cls !== 'NORMAL';
  switch (S.phase) {
    case 'MONITORING':
      if (inc) {
        S.incident = { start: now, peakRps: 0, hadAttack: false, base: JSON.parse(JSON.stringify(S.totals)) };
        setPhase('DETECT', 'warn', `Traffic spike: ${Math.round(S.rps)} req/s (baseline ${S.baseline.toFixed(1)}). ${sirenNote}.`);
      }
      break;
    case 'DETECT':
      if (now - S.phaseSince >= 2000) {
        const strong = !isAttack(S.cls) ? [] : S.evidence.filter(x => x.dir === 'attack' && x.v > 0.3).map(x => `${x.label.toLowerCase()} ${Math.round(x.v * 100)}%`);
        setPhase('ASSESS', isAttack(S.cls) ? 'crit' : 'warn', `${CLS_LABEL[S.cls]} – risk ${S.risk}/100. ` +
          (strong.length ? `Indicators: ${strong.join('; ')}.` : `No attack indicators; ${Math.round(inArea * 100)}% of traffic from alert area.`));
      }
      break;
    case 'ASSESS':
      if (now - S.phaseSince >= 2000) {
        if (!inc) setPhase('RECOVER', 'ok', 'Surge subsided before containment was needed.');
        else enterContain();
      }
      break;
    case 'CONTAIN':
      if (isAttack(S.cls) && !S.incident.hadAttack) enterContain();
      else if (!isAttack(S.cls) && (S.incident.hadAttack || S.cls === 'NORMAL')) {
        setPhase('RECOVER', 'ok', !S.incident.hadAttack ? 'Surge subsided – returning to normal operation.'
          : S.mode === 'crisis' ? 'Attack traffic subsided – releasing blocks gradually (60s expiry), keeping residents prioritized.'
            : S.mode === 'generic' ? 'Attack traffic subsided – generic filter keeps checking everyone until traffic is calm.'
              : 'Attack traffic subsided – server recovering on its own (no protection was active).');
      }
      break;
    case 'RECOVER':
      if (isAttack(S.cls)) { S.incident.hadAttack = false; enterContain(); break; }
      if (S.cls === 'NORMAL' && S.util < 0.5) S.recoverCalm++; else S.recoverCalm = 0;
      if (S.recoverCalm >= 8) { closeIncident(now); setPhase('MONITORING', 'ok', 'Service fully recovered. Back to monitoring.'); }
      break;
  }
  if (S.incident) S.incident.peakRps = Math.max(S.incident.peakRps, S.rps);

  // ---- housekeeping
  if (S.ips.size > 20000 || now % 10 < 1) {
    for (const [ip, r] of S.ips) if (r.last < now - 120000 && r.blockedUntil < now) S.ips.delete(ip);
  }
}

function enterContain() {
  if (isAttack(S.cls)) {
    S.incident.hadAttack = true;
    if (S.mode === 'crisis') setPhase('CONTAIN', 'crit', 'Containment active: blocking high-confidence bots, browser-checking suspicious sources, residents untouched, emergency pages prioritized.');
    else if (S.mode === 'generic') setPhase('CONTAIN', 'crit', 'Generic filter: per-IP rate limits and a 5-second check page for EVERY visitor, residents included. No emergency context, no priority for shelter pages.');
    else setPhase('CONTAIN', 'crit', 'No protection – attack traffic competes with residents for server capacity.');
  } else {
    setPhase('CONTAIN', 'info', S.mode === 'crisis' ? 'No attack – nothing to block. Load management: lite emergency mode, emergency pages prioritized, everyone served.'
      : S.mode === 'generic' ? 'Generic filter treats the siren crowd as a possible attack: every resident must wait on a check page, and shared mobile IPs hit the rate limit.'
        : 'No attack – no protection, server handling load unassisted.');
  }
}

function closeIncident(now) {
  const inc = S.incident; if (!inc) return;
  const d = k => {
    const o = {}; for (const x of Object.keys(S.totals[k])) o[x] = S.totals[k][x] - inc.base[k][x]; return o;
  };
  const r = d('resident'), b = d('bot');
  const resTotal = r.ok + r.failed + r.blocked + r.shed;
  const botTotal = b.ok + b.failed + b.blocked + b.challenged + b.shed;
  const k = kpiShelter();
  S.report = {
    duration: Math.round((now - inc.start) / 1000), peakRps: Math.round(inc.peakRps), hadAttack: inc.hadAttack,
    residentsServedPct: resTotal ? Math.round(1000 * r.ok / resTotal) / 10 : 100,
    attackStoppedPct: botTotal ? Math.round(1000 * (b.blocked + b.challenged) / botTotal) / 10 : null,
    shelterReached: k.reached, shelterTotal: k.total, medianTtiSec: k.median,
    shield: S.shield, mode: S.mode,
  };
  log('ok', `Incident report: ${S.report.duration}s, peak ${S.report.peakRps} req/s, residents served ${S.report.residentsServedPct}%` +
    (S.report.attackStoppedPct !== null && inc.hadAttack ? `, attack requests stopped ${S.report.attackStoppedPct}%` : '') +
    `, ${k.reached}/${k.total} alert-time residents reached shelter info (median ${k.median ?? '–'}s).`);
  S.incident = null;
}

function kpiShelter() {
  let total = 0, reached = 0; const t = [];
  for (const r of S.residents.values()) {
    if (!r.afterAlert) continue;
    total++;
    if (r.shelterAt) { reached++; t.push((r.shelterAt - r.first) / 1000); }
  }
  t.sort((a, b) => a - b);
  return { total, reached, median: t.length ? Math.round(t[Math.floor(t.length / 2)] * 10) / 10 : null };
}

// ---------------------------------------------------------------- IoT / multi-vector correlation
function handleIot(ev) {
  const now = Date.now();
  const dev = S.iot[ev.device];
  if (!dev) return { error: 'unknown device' };
  if (ev.type === 'restored') {
    dev.status = 'ok';
    S.iotEvents.push({ t: now, ...ev });
    log('ok', `IoT: ${ev.device} restored – ${ev.detail || ''}`);
    return { ok: true };
  }
  dev.status = ev.type === 'offline' ? 'offline' : ev.type === 'config_change' ? 'tampered' : 'alert';
  S.iotEvents.push({ t: now, ...ev });
  if (S.iotEvents.length > 50) S.iotEvents.shift();

  const src = ev.srcIp || '';
  const rec = src && S.ips.get(src);
  let strength = null, reason = null;
  if (rec && (rec.blockedUntil > now || rec.score >= 70)) {
    strength = 'strong'; reason = `Source ${src} (${rec.country}) is an active DDoS source against the web server (score ${rec.score}).`;
  } else if (src && [...S.ips.values()].some(r => r.blockedUntil > now && prefix16(r.ip) === prefix16(src))) {
    strength = 'medium'; reason = `Source ${src} shares network ${prefix16(src)}.0.0/16 with blocked DDoS sources.`;
  } else if (isAttack(S.cls)) {
    strength = 'weak'; reason = 'Happened during an active DDoS (time correlation only).';
  }
  log(ev.type === 'offline' ? 'warn' : 'crit', `IoT: ${ev.device} (${dev.kind}) – ${ev.type}${src ? ' from ' + src : ''}. ${ev.detail || ''}`);
  if (!strength) return { ok: true };

  const recs = [`Isolate ${dev.zone} (${dev.kind.toLowerCase()} segment) from the city network`];
  if (src) recs.push(`Block ${src} at the perimeter firewall for ALL municipal services`);
  if (dev.kind === 'Camera') recs.push(`Rotate admin credentials on ${ev.device}; dispatch patrol to cover its zone`);
  if (dev.kind === 'Traffic controller') recs.push(`Restore ${ev.device} timing plan from signed backup; switch intersection to flashing-yellow until verified`);
  S.correlations.push({ t: now, device: ev.device, type: ev.type, strength, reason, recs });
  if (S.correlations.length > 20) S.correlations.shift();

  if (strength !== 'weak' && !S.multiVector) {
    S.multiVector = true;
    log('crit', 'MULTI-VECTOR ATTACK: the DDoS is linked to attacks on city IoT – the website flood is likely a diversion.');
  }
  if (strength === 'strong' && S.shield && rec && rec.blockedUntil < now + 5 * 60 * 1000) {
    rec.blockedUntil = now + 10 * 60 * 1000;
    log('crit', `Auto-response: ${src} blocked across all municipal services for 10 min; ${dev.zone} flagged for isolation.`);
  }
  return { ok: true, strength };
}

// ---------------------------------------------------------------- scenarios
function startScenario(name) {
  stopScenario(true);
  const mode = S.mode;
  S = freshState(mode);
  S.scenario = { name, startedAt: Date.now() };
  log('info', `Scenario "${name}" started – protection: ${MODE_LABEL[mode]}`);
  genProc = spawn(process.execPath, [path.join(__dirname, 'generator.js'), name, '--port', String(PORT)], { stdio: ['ignore', 'pipe', 'inherit'] });
  const proc = genProc;
  let buf = '';
  proc.stdout.on('data', d => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      if (line.startsWith('RESULT ')) { try { S.genResult = JSON.parse(line.slice(7)); recordComparison(name, S.genResult); } catch { /* ignore */ } }
      else if (line) console.log('  [generator] ' + line);
    }
  });
  proc.on('exit', () => {
    if (genProc === proc) { genProc = null; if (S.scenario) { S.scenario.ended = Date.now(); log('info', `Scenario "${name}" finished`); } }
  });
}
// Store one result per (scenario, mode) so the dashboard can show the three modes side by side.
function recordComparison(name, g) {
  const att = S.history.filter(h => h.att);
  const sum = (arr, k, x) => arr.reduce((a, h) => a + h.out[k][x], 0);
  const served = (arr) => {
    const ok = sum(arr, 'resident', 'ok'), bad = sum(arr, 'resident', 'failed') + sum(arr, 'resident', 'blocked') + sum(arr, 'resident', 'shed');
    return ok + bad ? Math.round(1000 * ok / (ok + bad)) / 10 : null;
  };
  const b = S.totals.bot;
  const botAll = b.ok + b.failed + b.blocked + b.challenged + b.shed;
  comparison[name] = comparison[name] || {};
  comparison[name][S.mode] = {
    at: Date.now(),
    residentsServedDuringAttackPct: att.length ? served(att) : null,
    residentsServedPct: served(S.history),
    residentsBlockedByFilter: S.totals.resident.blocked,
    gotShelter: g.gotShelter, residents: g.residentsEmergency,
    medianTtiSec: g.medianTtiSec, p90TtiSec: g.p90TtiSec,
    attackStoppedPct: botAll ? Math.round(1000 * (b.blocked + b.challenged) / botAll) / 10 : null,
  };
  const r = comparison[name][S.mode];
  log('ok', `Result saved for comparison – ${MODE_LABEL[S.mode]}: residents served during attack ${r.residentsServedDuringAttackPct ?? '–'}%, ` +
    `time to shelter info median ${r.medianTtiSec ?? '–'}s / slowest 10% ${r.p90TtiSec ?? '–'}s, attack stopped ${r.attackStoppedPct ?? '–'}%`);
}
function stopScenario(silent) {
  if (genProc) { genProc.kill(); genProc = null; if (!silent) log('info', 'Scenario stopped'); }
}

// ---------------------------------------------------------------- API
function stateJson() {
  const now = Date.now();
  const last10 = S.history.slice(-10);
  const sum = (k, x) => last10.reduce((a, h) => a + h.out[k][x], 0);
  const resOk = sum('resident', 'ok'), resBad = sum('resident', 'failed') + sum('resident', 'blocked') + sum('resident', 'shed');
  const botStop = sum('bot', 'blocked') + sum('bot', 'challenged');
  const botAll = botStop + sum('bot', 'ok') + sum('bot', 'failed') + sum('bot', 'shed');
  const sources = [...S.ips.values()].filter(r => r.last > now - 5000)
    .map(r => ({ ip: r.ip, country: r.country, area: r.area, rate: r.times.filter(t => t > now - 5000).length / 5, score: r.score, action: (r.blockedUntil > now || r.gBlockedUntil > now) ? 'block' : r.action, why: r.gBlockedUntil > now ? [`generic rate limit (> ${GENERIC.rateLimit} req/s per IP)`] : r.why.slice(0, 3) }))
    .sort((a, b) => b.score - a.score || b.rate - a.rate).slice(0, 12);
  const pre = new Map();
  for (const r of S.ips.values()) {
    if (r.last < now - 5000) continue;
    const k = prefix16(r.ip);
    const x = pre.get(k) || { prefix: k + '.0.0/16', country: r.country, ips: 0, rate: 0, blocked: 0 };
    x.ips++; x.rate += r.times.filter(t => t > now - 5000).length / 5; if (r.blockedUntil > now || r.gBlockedUntil > now) x.blocked++;
    pre.set(k, x);
  }
  return {
    now, shield: S.shield, mode: S.mode, modeLabel: MODE_LABEL[S.mode], genUnder: S.genUnder, comparison,
    capacity: CAPACITY, cityArea: CITY_AREA,
    siren: S.siren ? { area: S.siren.area, ago: Math.round((now - S.siren.t) / 1000), active: !!sirenActive(now) } : null,
    cls: S.cls, clsLabel: CLS_LABEL[S.cls], phase: S.phase, phaseSince: S.phaseSince,
    risk: S.risk, rps: Math.round(S.rps), util: S.util, lite: S.lite, baseline: S.baseline, attackEvidence: S.attackEvidence,
    evidence: S.evidence, sirenNote: S.sirenNote, multiVector: S.multiVector,
    kpi: {
      residentsServedPct: resOk + resBad ? Math.round(1000 * resOk / (resOk + resBad)) / 10 : null,
      attackStoppedPct: botAll ? Math.round(1000 * botStop / botAll) / 10 : null,
      shelter: kpiShelter(), totals: S.totals,
    },
    history: S.history.slice(-120).map(h => ({
      t: h.t, util: h.util, risk: h.risk,
      resOk: h.out.resident.ok, resFail: h.out.resident.failed + h.out.resident.blocked + h.out.resident.shed, resCh: h.out.resident.challenged,
      botStop: h.out.bot.blocked + h.out.bot.challenged, botThrough: h.out.bot.ok + h.out.bot.failed + h.out.bot.shed,
    })),
    timeline: S.timeline.slice(-80),
    sources, prefixes: [...pre.values()].sort((a, b) => b.rate - a.rate).slice(0, 6),
    iot: S.iot, iotEvents: S.iotEvents.slice(-10), correlations: S.correlations.slice(-6),
    scenario: S.scenario ? { ...S.scenario, running: !!genProc, elapsed: Math.round((now - S.scenario.startedAt) / 1000) } : null,
    report: S.report, genResult: S.genResult,
  };
}

function readBody(req) {
  return new Promise(resolve => {
    let d = '';
    req.on('data', c => { d += c; if (d.length > 1e5) req.destroy(); });
    req.on('end', () => { try { resolve(d ? JSON.parse(d) : {}); } catch { resolve({}); } });
  });
}
function json(res, obj, status = 200) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(obj));
}

async function handleApi(req, res, url) {
  const p = url.pathname;
  if (req.method === 'GET' && p === '/api/state') return json(res, stateJson());
  if (req.method !== 'POST') return json(res, { error: 'not found' }, 404);
  const body = await readBody(req);
  switch (p) {
    case '/api/shield': {
      const mode = MODES.includes(body.mode) ? body.mode : (body.on === false ? 'off' : 'crisis');
      S.mode = mode; S.shield = mode === 'crisis';
      if (!S.shield) S.lite = false;
      if (mode !== 'generic') S.genUnder = false;
      log(mode === 'crisis' ? 'ok' : 'crit', `Protection set to: ${MODE_LABEL[mode]}`);
      return json(res, { ok: true });
    }
    case '/api/siren':
      S.siren = { area: String(body.area || CITY_AREA).slice(0, 40), t: Date.now() };
      log('crit', `ALERT FEED (simulated Home Front Command): sirens in ${S.siren.area}`);
      return json(res, { ok: true });
    case '/api/iot':
      return json(res, handleIot(body));
    case '/api/scenario':
      if (!['normal', 'surge', 'attack', 'combo'].includes(body.name)) return json(res, { error: 'unknown scenario' }, 400);
      startScenario(body.name);
      return json(res, { ok: true });
    case '/api/stop':
      stopScenario(false);
      return json(res, { ok: true });
    case '/api/reset':
      stopScenario(true);
      S = freshState(S.mode);
      log('info', 'State reset');
      return json(res, { ok: true });
    default:
      return json(res, { error: 'not found' }, 404);
  }
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  if (p.startsWith('/api/')) return handleApi(req, res, url).catch(e => json(res, { error: String(e) }, 500));
  if (p === '/dashboard' || p === '/dashboard/') {
    return fs.readFile(path.join(PUBLIC_DIR, 'dashboard.html'), (err, data) => err ? send(res, 500, 'missing dashboard') : send(res, 200, data));
  }
  if (p === '/favicon.ico') { res.writeHead(204); return res.end(); }
  return handleSite(req, res, url);
});
server.keepAliveTimeout = 30000;
server.listen(PORT, () => {
  console.log(`CrisisShield running on http://localhost:${PORT}  (dashboard: http://localhost:${PORT}/dashboard)  capacity=${CAPACITY} units/s`);
  log('info', 'CrisisShield started – monitoring municipal web server');
});
setInterval(tick, 1000);
process.on('SIGINT', () => { stopScenario(true); process.exit(0); });
