# CrisisShield AI – keeping the municipal website alive for residents during an emergency DDoS

Beyond Cyber 2026 · Local-government track · Challenge 1 – Smart City Cyber Defense

Author: mohamdbadhe

## What's in this folder

| Path | What it is | How to open |
|---|---|---|
| `server.js`, `generator.js`, `public/dashboard.html` | The working prototype: protected municipal site, traffic simulator (residents + botnet + IoT events), live dashboard | `node server.js` → http://localhost:8080/dashboard |
| `explainer/index.html` | One-minute animated explainer for non-technical audiences (English / Hebrew), for recording a video | Open the file in a browser |
| `presentation/slides.html` | The 12-slide pitch deck as one page | Open the file in a browser |
| `presentation/source/` | Deck source: one HTML file per slide; speaker notes are in each slide's `<aside>` | – |

Requires Node.js 18+. No `npm install` needed.

## The specific problem

During a missile alert, thousands of residents open the municipality website **at the same second** to find the nearest shelter.
Attackers know this and launch a DDoS **exactly then**, because:

1. The site is already under a real load surge, so the attack hides inside it.
2. Classic DDoS protection sees "a huge spike" and either **blocks aggressively** (blocking real residents too) or **lets everything through** (so the site collapses).
3. Either way, a resident who can't load the shelter list in the first ~60 seconds has lost the information that could save their life.

Real-world precedent: city websites and government services in Israel and worldwide are DDoSed during conflicts and emergencies (e.g. hacktivist campaigns during Oct 2023). In Europe in 2023, fake voice messages (deepfakes) were used against city leaders during crises.

## What already exists (and we say so)

| Existing solution | What it does well | What it misses in OUR scenario |
|---|---|---|
| Cloudflare / Akamai / AWS Shield / Imperva | Absorb huge volumetric floods at the network edge | No idea that **a siren just sounded in the city**. It sees an unexplained spike and may challenge or block legitimate residents. |
| Rate limiting / WAF rules | Stop single heavy sources | Mobile carriers put hundreds of residents behind **one IP (CGNAT)**, so rate limits hit real people. Distributed botnets at 1 req/s per IP slip under the limit. |
| Waiting rooms / queues (e.g. Cloudflare Waiting Room) | Protect the server from overload | They make residents **wait in line for shelter info**, and they treat a resident and a bot the same. |
| CAPTCHA | Stops simple bots | Asks a scared person running to a shelter to solve a puzzle on their phone. |
| SOC / SIEM | Correlates alerts | Web, IoT and emergency-alert data usually sit in separate silos. Nobody links the website flood to the camera that just went offline. |

## What CrisisShield adds (our enhancement)

1. **The emergency is evidence.** We ingest the alert feed (simulated Home Front Command). A surge that starts seconds after a siren, from the alert area, going to shelter pages, is **expected**. A surge with no alert, from abroad, hitting random search URLs, is **suspicious**. Generic DDoS tools don't have this signal.
2. **We tell residents and bots apart instead of blocking everyone.** Each source gets an explained score (rate, session cookie, user-agent rotation, cache-busting, geo vs. alert area, siren timing, reading emergency pages).
   - High score → blocked for 60s.
   - Medium score → an **invisible browser check** (about 50 ms of JavaScript, no CAPTCHA). Real phones pass automatically, bots don't.
   - Low score → served normally. Residents behind a shared CGNAT IP pass the check and keep going.
3. **Life-saving pages come first.** In "Lite emergency mode", shelters, instructions and updates are served from a cache that costs 10× less, with 40% of capacity reserved for them. Non-critical services (payments, search) are capped and degrade first.
4. **Multi-vector correlation.** If a camera or traffic controller is attacked from an IP that is also flooding the website, we flag that **the DDoS is a diversion**, block that source across all city services, and recommend isolating the IoT segment.
5. **Measured by what matters.** The main KPI isn't "attacks blocked." It is **% of residents served** and **time until a resident sees the shelter list**.

## Measured results (simulation, same scenario, 1,500 residents + 360-IP botnet)

Scenario "DDoS during emergency", run once in each protection mode (pick the mode at the top right of the dashboard; the dashboard's **Comparison** card fills in as you run them).

| | No protection | Generic DDoS filter | **CrisisShield** |
|---|---|---|---|
| Resident requests served during the attack | 15% | 68% | **100%** |
| Residents who got shelter info | 1,500 / 1,500 (eventually) | **1,279 / 1,500** | **1,500 / 1,500** |
| Time to shelter info – median / slowest 10% | 8.4 s / **53 s** | 6.1 s / 6.6 s | **1.0 s / 1.4 s** |
| Resident requests blocked by the filter | 0 | **4,178** | **0** |
| Attack requests stopped | 0% | 100% | 96.5% (the rest arrive in the first seconds, before detection) |

**What the generic filter is:** what a typical DDoS product does with no knowledge of the emergency – a per-IP rate limit (more than 2 requests/s → blocked for 30 s) and an "under attack" mode that sends **every** visitor to a 5-second check page whenever traffic spikes. It stops the bots, but:
- the siren crowd itself triggers "under attack" mode, so **every resident waits 5+ seconds** before seeing the shelter list;
- residents behind a shared mobile-carrier IP (CGNAT) exceed the per-IP limit and are **blocked** – **221 residents never reached the shelter list**.

CrisisShield stops slightly less attack traffic in the first seconds, but **no resident is blocked** and shelter info arrives in about a second. The IoT link (same source IP attacking cameras and the website) is detected in every mode; only CrisisShield acts on it.

## Run it

Requires Node.js 18+, no `npm install` needed.

```
node server.js
```

- Dashboard: http://localhost:8080/dashboard
- Municipal site (Hebrew): http://localhost:8080/

Buttons on the dashboard start scenarios. Each sends **real HTTP requests** from `generator.js`:

| Button | What happens |
|---|---|
| Normal day | Background traffic only |
| Emergency surge | Siren → 1,500 residents. Classified as a legitimate surge, nobody blocked, lite mode ON |
| DDoS only | Botnet with no siren. Classified as an attack |
| DDoS during emergency | Siren + residents, a DDoS 10s later, IoT attack from a botnet IP at ~28s, recovery at ~80s |

## 7-minute demo script (Demo First)

1. **(30s) Problem:** "Siren in the city: 1,500 residents open the site in the same minute. Attackers time their DDoS for that exact moment."
2. **(1.5 min) Generic filter → "DDoS during emergency":** the bots are stopped, but every resident waits on a 5-second check page and shared mobile IPs are blocked (red resident bars). "This is what a standard DDoS product does in an emergency." (Run *No protection* beforehand so its row is already in the Comparison card.)
3. **(2.5 min) Reset, CrisisShield → same scenario:** walk Detect → Assess → Contain → Recover.
   - The evidence panel shows *why* (alert-area traffic vs. foreign / scripted / cache-busting).
   - Residents stay green at 100%. Shelter info arrives in under 1s.
   - The camera and traffic-controller attacks appear, and the MULTI-VECTOR badge lights up: "The flood was a diversion."
4. **(1 min) Existing tools vs. us:** scroll to the dashboard's Comparison card – all three modes side by side. "Cloudflare doesn't know a siren just sounded. We do."
5. **(30s) Close:** "We don't just stop attacks. We make sure every resident gets to the shelter list."

## Honesty notes for judges

- Client IPs come from `X-Forwarded-For`, so one laptop can simulate thousands of users. The geo table and alert feed are simulated.
- `X-Sim-Truth` (resident/bot) is used **only for the scoreboard**, never by the detector (see `outcome()` in `server.js`).
- Server capacity is simulated as 300 "work units"/s.
- Production path: run the scoring as a reverse-proxy or edge-worker layer in front of the existing site (or alongside a CDN), connect the real Home Front Command alert feed, and send correlations to the municipal SOC.

## Files

- `server.js` – municipal site + CrisisShield (scoring, classification, Detect→Assess→Contain→Recover, lite mode, IoT correlation, API)
- `generator.js` – resident and botnet traffic simulator, plus IoT events
- `public/dashboard.html` – live dashboard
