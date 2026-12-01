'use strict';
/**
 * CrisisShield traffic generator – sends REAL HTTP requests to the server.
 *
 *   node generator.js <normal|surge|attack|combo> [--port 8080]
 *
 * Residents behave like browsers: keep cookies, solve the JS browser check, retry on 503.
 * Bots behave like a botnet: no cookies, cache-busting, ignore browser checks.
 * Every request carries X-Sim-Truth so the server can keep an honest scoreboard
 * (the detector itself never reads it).
 */
const http = require('http');
const crypto = require('crypto');

const args = process.argv.slice(2);
const scenario = args[0] || 'combo';
const pi = args.indexOf('--port');
const PORT = pi >= 0 ? Number(args[pi + 1]) : 8080;
const agent = new http.Agent({ keepAlive: true, maxSockets: 400 });

const SCENARIOS = {
  normal: { dur: 60, normal: 120 },
  surge:  { dur: 90, normal: 60, siren: 3, residents: 1500, spread: 40 },
  attack: { dur: 90, normal: 120, attack: [8, 70] },
  combo:  { dur: 110, normal: 80, siren: 5, residents: 1500, spread: 40, attack: [15, 80], iot: true },
};
const SC = SCENARIOS[scenario];
if (!SC) { console.error('unknown scenario ' + scenario); process.exit(1); }

const BROWSER_UAS = [
  'Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15',
  'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0 Mobile Safari/537.36',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0',
];
const SCRIPTED_UAS = ['python-requests/2.31.0', 'Go-http-client/1.1', 'curl/8.4.0', ''];

const pick = a => a[Math.floor(Math.random() * a.length)];
const rand = (a, b) => a + Math.random() * (b - a);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const randStr = n => crypto.randomBytes(n).toString('hex').slice(0, n) + Math.floor(Math.random() * 10);
const T0 = Date.now() + 300;
const at = s => T0 + s * 1000;
const END = at(SC.dur);

let inflight = 0;
const stats = {
  scenario, residentsEmergency: 0, gotShelter: 0, ttis: [], challengesSolved: 0, waitedChecks: 0, retries: 0,
  botSent: 0, botBlocked: 0, botChallenged: 0, botOk: 0, botFailed: 0,
};

function request(path, who, method = 'GET', body = null) {
  return new Promise(resolve => {
    const headers = {};
    if (who) {
      headers['x-forwarded-for'] = who.ip;
      headers['user-agent'] = who.ua;
      headers['x-sim-truth'] = who.truth;
      if (who.id) headers['x-sim-id'] = who.id;
      const c = who.cookies && Object.entries(who.cookies);
      if (c && c.length) headers.cookie = c.map(([k, v]) => k + '=' + v).join('; ');
    }
    if (body) headers['content-type'] = 'application/json';
    let done = false;
    const finish = r => { if (!done) { done = true; inflight--; resolve(r); } };
    inflight++;
    const req = http.request({ host: '127.0.0.1', port: PORT, path, method, headers, agent, timeout: 10000 }, res => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', d => { if (data.length < 20000) data += d; });
      res.on('end', () => finish({ status: res.statusCode, headers: res.headers, body: data }));
      res.on('error', () => finish({ status: 0, headers: {}, body: '' }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', () => finish({ status: 0, headers: {}, body: '' }));
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
}
const api = (path, body) => request(path, null, 'POST', body);

function storeCookies(jar, headers) {
  const sc = headers && headers['set-cookie'];
  if (!sc) return;
  for (const c of sc) { const kv = c.split(';')[0]; const i = kv.indexOf('='); jar[kv.slice(0, i)] = kv.slice(i + 1); }
}
function solveChallenge(token) {
  for (let n = 0; ; n++) {
    const h = crypto.createHash('sha256').update(token + '.' + n).digest();
    if (h[0] === 0 && h[1] < 16) return n;
  }
}

// ---------------------------------------------------------------- residents
let ipCounter = 1;
function uniqIp(prefixes) {
  const c = ipCounter++;
  return pick(prefixes) + ((c >> 8) & 255) + '.' + (c & 255);
}
function residentIp() {
  const r = Math.random();
  if (r < 0.15) return '31.154.250.' + (1 + Math.floor(Math.random() * 8)); // mobile carrier CGNAT – many residents share an IP
  if (r < 0.82) return uniqIp(['31.154.', '46.116.']);                         // inside the alert area
  if (r < 0.97) return uniqIp(['79.176.', '109.64.']);                         // family elsewhere in Israel
  return uniqIp(['5.188.']);                                                    // relatives abroad
}

async function getPage(path, who, until) {
  while (Date.now() < until) {
    const r = await request(encodeURI(path), who);
    storeCookies(who.cookies, r.headers);
    if (r.status === 200) return true;
    if (r.status === 403 && r.headers['x-cs-challenge']) {
      // a real browser runs the JS check automatically – we do the same computation
      // (the generic filter's page also makes the browser wait a few seconds before the cookie is valid)
      const m = r.body.match(/const t="([^"]+)"/);
      const wait = Number((r.body.match(/data-wait="(\d+)"/) || [])[1] || 0);
      const cookie = (r.body.match(/data-cookie="(\w+)"/) || [])[1] || 'cs_pass';
      if (m) {
        const nonce = solveChallenge(m[1]);
        if (wait) { stats.waitedChecks++; await sleep(wait + 100); }
        who.cookies[cookie] = m[1] + '.' + nonce; stats.challengesSolved++; continue;
      }
    }
    stats.retries++;
    await sleep(r.status === 403 ? 5000 : rand(1500, 4000)); // 503 → the resident hits refresh
  }
  return false;
}

async function resident(id, arriveAt, kind) {
  await sleep(Math.max(0, arriveAt - Date.now()));
  if (Date.now() >= END) return;
  const who = { ip: kind === 'emergency' ? residentIp() : uniqIp(['31.154.', '46.116.', '79.176.']), ua: pick(BROWSER_UAS), cookies: {}, truth: 'resident', id: 'r' + id };
  const t0 = Date.now();
  if (kind === 'normal') {
    for (const p of ['/', pick(['/services/payments', '/services/permits', '/search?q=' + pick(['ארנונה', 'חניה', 'פסולת', 'חוגים'])])]) {
      if (!await getPage(p, who, END)) return;
      await sleep(rand(1000, 4000));
    }
    return;
  }
  stats.residentsEmergency++;
  for (const p of ['/', '/shelters', '/instructions']) {
    if (!await getPage(p, who, END)) return;
    if (p === '/shelters') { stats.gotShelter++; stats.ttis.push((Date.now() - t0) / 1000); }
    await sleep(rand(300, 1500));
  }
  while (Date.now() < END) {
    await sleep(rand(12000, 25000));
    if (Date.now() >= END) break;
    await getPage(Math.random() < 0.7 ? '/updates' : '/shelters', who, END);
  }
}

// ---------------------------------------------------------------- botnet
const FOREIGN = ['45.95.', '185.220.', '103.21.', '201.17.'];
function makeBotnet() {
  const heavy = Array.from({ length: 60 }, () => ({ ip: uniqIp(FOREIGN), ua: pick(SCRIPTED_UAS), kind: 'heavy' }));
  const dist = Array.from({ length: 300 }, (_, i) => ({ ip: uniqIp(i % 2 ? ['77.137.'] : FOREIGN), kind: 'dist' }));
  return { heavy, dist };
}
function botPath(bot) {
  const r = Math.random();
  if (bot.kind === 'heavy') return r < 0.7 ? '/search?q=' + randStr(10) : '/?v=' + randStr(6);
  if (r < 0.6) return '/search?q=' + randStr(10);
  if (r < 0.85) return '/?cb=' + randStr(6);
  return '/shelters?cb=' + randStr(6); // tries to blend in with emergency traffic
}
function runBotnet(net, start, end) {
  const heavyRate = 60 * 5, distRate = 300 * 1, total = heavyRate + distRate;
  let acc = 0;
  const timer = setInterval(() => {
    const now = Date.now();
    if (now < start) return;
    if (now >= end) { clearInterval(timer); return; }
    acc += total * 0.05;
    while (acc >= 1) {
      acc--;
      if (inflight > 900) continue;
      const bot = Math.random() < heavyRate / total ? pick(net.heavy) : pick(net.dist);
      const ua = bot.kind === 'heavy' ? bot.ua : pick(BROWSER_UAS); // distributed bots rotate UA
      stats.botSent++;
      request(botPath(bot), { ip: bot.ip, ua, truth: 'bot' }).then(r => {
        if (r.status === 200) stats.botOk++;
        else if (r.status === 403 && r.headers['x-cs-challenge']) stats.botChallenged++;
        else if (r.status === 403) stats.botBlocked++;
        else stats.botFailed++;
      });
    }
  }, 50);
}

// ---------------------------------------------------------------- run
async function main() {
  console.log(`scenario=${scenario} duration=${SC.dur}s port=${PORT}`);
  const jobs = [];
  for (let i = 0; i < SC.normal; i++) jobs.push(resident('n' + i, T0 + Math.random() * SC.dur * 1000, 'normal'));

  if (SC.siren !== undefined) {
    setTimeout(() => api('/api/siren', { area: 'South Coast' }), at(SC.siren) - Date.now());
    for (let i = 0; i < SC.residents; i++) {
      const arrive = at(SC.siren) + 500 + SC.spread * 1000 * Math.pow(Math.random(), 2); // most arrive in the first seconds
      jobs.push(resident('e' + i, arrive, 'emergency'));
    }
  }

  let net = null;
  if (SC.attack) {
    net = makeBotnet();
    runBotnet(net, at(SC.attack[0]), at(SC.attack[1]));
  }

  if (SC.iot && net) {
    const src = net.heavy[0].ip;
    const ev = (s, body) => setTimeout(() => api('/api/iot', body), at(s) - Date.now());
    ev(28, { device: 'CAM-07', type: 'login_fail', srcIp: src, detail: 'Brute-force on camera admin interface (412 attempts)' });
    ev(31, { device: 'CAM-07', type: 'offline', srcIp: src, detail: 'Video stream stopped' });
    ev(33, { device: 'CAM-08', type: 'offline', detail: 'Video stream stopped' });
    ev(38, { device: 'TC-3', type: 'config_change', srcIp: src, detail: 'Signal timing plan modified outside maintenance window' });
    ev(95, { device: 'CAM-07', type: 'restored', detail: 'Credentials rotated, segment re-admitted' });
    ev(96, { device: 'CAM-08', type: 'restored', detail: 'Stream back online' });
    ev(97, { device: 'TC-3', type: 'restored', detail: 'Timing plan restored from signed backup' });
  }

  const prog = setInterval(() => {
    const s = Math.round((Date.now() - T0) / 1000);
    console.log(`t=${s}s inflight=${inflight} residents=${stats.residentsEmergency} gotShelter=${stats.gotShelter} botSent=${stats.botSent} blocked=${stats.botBlocked} challenged=${stats.botChallenged}`);
  }, 10000);

  await sleep(END - Date.now());
  await Promise.race([Promise.all(jobs), sleep(3000)]);
  clearInterval(prog);
  const t = stats.ttis.sort((a, b) => a - b);
  const result = {
    scenario, residentsEmergency: stats.residentsEmergency, gotShelter: stats.gotShelter,
    medianTtiSec: t.length ? Math.round(t[Math.floor(t.length / 2)] * 10) / 10 : null,
    p90TtiSec: t.length ? Math.round(t[Math.floor(t.length * 0.9)] * 10) / 10 : null,
    challengesSolved: stats.challengesSolved, waitedChecks: stats.waitedChecks, retries: stats.retries,
    botSent: stats.botSent, botBlocked: stats.botBlocked, botChallenged: stats.botChallenged, botOk: stats.botOk, botFailed: stats.botFailed,
  };
  console.log('RESULT ' + JSON.stringify(result));
  agent.destroy();
  process.exit(0);
}
main();
