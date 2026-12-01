"use strict";

const POLL_MS = 1000;
const ZONES = {
  "municipal-it": { title: "Municipal IT", subtitle: "Core servers for resident and staff services" },
  "seg-downtown-a": { title: "Downtown segment · seg-downtown-a", subtitle: "Cameras, video and traffic control" },
};
const ACTIVE_STAGES = new Set(["detected", "awaiting_approval", "approved", "contained", "recovering"]);

const $ = (id) => document.getElementById(id);
let lastVersion = -1;
let lastReplayKey = "";
let previousStatus = {};

// ---------------------------------------------------------------- helpers
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[c]);
}

function timeOf(ts) {
  return ts ? ts.slice(11, 19) : "--:--:--";
}

function continuityColor(score) {
  if (score >= 90) return "var(--online)";
  if (score >= 70) return "var(--degraded)";
  return "var(--compromised)";
}

function toast(message, isError = false) {
  const el = $("toast");
  el.textContent = message;
  el.classList.toggle("error", isError);
  el.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => el.classList.remove("show"), 2800);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || `${response.status} ${response.statusText}`);
  return body;
}

// ---------------------------------------------------------------- renderers
function renderKpis(state) {
  const score = state.continuity;
  $("kpi-continuity").textContent = score.toFixed(score % 1 ? 1 : 0);
  const bar = $("kpi-continuity-bar");
  bar.style.width = `${score}%`;
  bar.style.background = continuityColor(score);

  const active = state.incidents.filter((i) => ACTIVE_STAGES.has(i.stage));
  $("kpi-incidents").textContent = active.length;
  $("kpi-incidents-sub").textContent = active.length
    ? active.map((i) => `${i.incident_id} (${i.severity})`).join(" · ")
    : "none";

  const affected = state.assets.filter((a) => a.status !== "online" || a.impacted_by.length);
  $("kpi-assets").textContent = affected.length;
  $("kpi-assets-sub").textContent = affected.length
    ? `${affected.filter((a) => a.status === "online").length} impacted through dependencies`
    : "all services online";

  const pending = state.incidents.filter((i) => i.stage === "awaiting_approval" || i.stage === "detected");
  $("kpi-pending").textContent = pending.length;
  $("kpi-pending-sub").textContent = pending.length
    ? pending.map((i) => i.incident_id).join(", ")
    : "no approvals pending";
}

function assetCard(asset) {
  const pct = Math.round(asset.availability * 100);
  const changed = previousStatus[asset.asset_id] && previousStatus[asset.asset_id] !== asset.status;
  const notes = [];
  if (asset.impacted_by.length) {
    notes.push(`<div class="asset-note">↳ impacted via ${asset.impacted_by.map(esc).join(", ")}</div>`);
  }
  if (asset.incident_id) {
    notes.push(`<div class="asset-incident">⚑ ${esc(asset.incident_id)}</div>`);
  }
  return `
    <article class="asset s-${esc(asset.status)}${changed ? " hit" : ""}" title="${esc(asset.asset_id)}">
      <div class="asset-top">
        <div>
          <div class="asset-name">${esc(asset.name)}</div>
          <div class="asset-id">${esc(asset.asset_id)}</div>
        </div>
        <span class="asset-kind">${esc(asset.kind)}</span>
      </div>
      <div class="asset-service">${esc(asset.service)}</div>
      <div class="asset-status"><b>${esc(asset.status)}</b><span>${pct}% service</span></div>
      <div class="bar"><div class="bar-fill" style="width:${pct}%"></div></div>
      ${notes.join("")}
    </article>`;
}

function renderAssets(state) {
  const byZone = {};
  for (const asset of state.assets) (byZone[asset.zone] ||= []).push(asset);
  $("zones").innerHTML = Object.entries(byZone).map(([zone, assets]) => {
    const meta = ZONES[zone] || { title: zone, subtitle: "" };
    const down = assets.filter((a) => a.status !== "online").length;
    return `
      <div class="zone">
        <div class="zone-head">
          <h3>${esc(meta.title)}</h3>
          <span>${down ? `${down} of ${assets.length} affected` : esc(meta.subtitle)}</span>
        </div>
        <div class="asset-grid">${assets.map(assetCard).join("")}</div>
      </div>`;
  }).join("");
  previousStatus = Object.fromEntries(state.assets.map((a) => [a.asset_id, a.status]));
}

// ---------------------------------------------------------------- incidents
const STAGE_STEPS = [
  { label: "Detect", time: "detected" },
  { label: "Assess", time: "assessed" },
  { label: "Contain", time: "contained" },
  { label: "Recover", time: "recovered" },
];
// Which tracker step is "in progress" for each lifecycle stage.
const CURRENT_STEP = {
  detected: 1, awaiting_approval: 2, approved: 2, contained: 3, recovering: 3, recovered: 4,
};

function fmtSeconds(seconds) {
  if (seconds === null || seconds === undefined) return "—";
  const s = Math.round(seconds);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
}

function stageTracker(incident) {
  const current = CURRENT_STEP[incident.stage] ?? 0;
  return `<div class="stages">${STAGE_STEPS.map((step, index) => {
    const ts = incident.times[step.time];
    const cls = ts ? "done" : index === current ? "current" : "";
    let note = ts ? timeOf(ts) : index === current ? "in progress" : "";
    if (!ts && index === 2 && incident.stage === "awaiting_approval") note = "needs approval";
    if (!ts && index === 2 && incident.stage === "approved") note = "executing";
    return `<div class="stage ${cls}"><b>${step.label}</b><span class="t">${esc(note)}</span></div>`;
  }).join("")}</div>`;
}

function evidenceLine(evidence) {
  const parts = Object.entries(evidence || {}).map(([key, value]) => {
    const text = Array.isArray(value) ? value.join(", ") : value;
    return `${esc(key.replaceAll("_", " "))}: <span>${esc(text)}</span>`;
  });
  return parts.length ? `<div class="evidence">${parts.join(" · ")}</div>` : "";
}

function recommendationList(incident) {
  const actions = incident.recommendation?.actions || [];
  if (!actions.length) {
    return incident.stage === "detected"
      ? `<div class="evidence">Waiting for a response recommendation…</div>` : "";
  }
  return `<ul class="actions-list">${actions.map((a) => `
    <li>
      <div class="act"><code>${esc(a.asset_id)}</code> <bdi>${esc(a.action)}</bdi></div>
      ${a.trade_off ? `<div class="trade"><bdi>${esc(a.trade_off)}</bdi></div>` : ""}
    </li>`).join("")}</ul>`;
}

function incidentButtons(incident, replayRunning) {
  const id = esc(incident.incident_id);
  if (incident.stage === "detected" || incident.stage === "awaiting_approval") {
    const label = incident.recommendation ? "✔ Approve containment" : "✔ Approve (no recommendation yet)";
    return `<div class="inc-buttons"><button class="primary" data-action="approve" data-id="${id}">${label}</button></div>`;
  }
  if (replayRunning || incident.stage === "recovered") return "";
  // Live mode: the operator (or Team 3) reports progress manually.
  const next = {
    approved: ["contain", "Mark contained"],
    contained: ["recover/start", "Start recovery"],
    recovering: ["recover/complete", "Mark recovered"],
  }[incident.stage];
  return next
    ? `<div class="inc-buttons"><button data-action="${next[0]}" data-id="${id}">${next[1]}</button></div>`
    : "";
}

function incidentCard(incident, state) {
  const replay = state.replay;
  const waiting = replay?.waiting_for_approval === incident.incident_id;
  const m = incident.metrics;
  const confidence = incident.confidence != null ? ` · ${Math.round(incident.confidence * 100)}% confidence` : "";
  return `
    <article class="incident sev-border-${esc(incident.severity)}${waiting ? " waiting" : ""}${incident.stage === "recovered" ? " done" : ""}">
      <div class="inc-head">
        <div>
          <div class="inc-id">${esc(incident.incident_id)}</div>
          <div class="inc-type">${esc(incident.attack_type.replaceAll("_", " "))}${esc(confidence)}</div>
        </div>
        <span class="pill sev-border-${esc(incident.severity)}">${esc(incident.severity)}</span>
      </div>
      <div class="inc-assets">${incident.assets.map((a) => `<code>${esc(a)}</code>`).join("")}</div>
      ${stageTracker(incident)}
      <div class="metrics">
        <span>Detect <b>${fmtSeconds(m.time_to_detect)}</b></span>
        <span>Contain <b>${fmtSeconds(m.time_to_contain)}</b></span>
        <span>Recover <b>${fmtSeconds(m.time_to_recover)}</b></span>
      </div>
      ${incident.stage === "recovered" ? "" : evidenceLine(incident.evidence) + recommendationList(incident)}
      ${incidentButtons(incident, Boolean(replay?.running))}
    </article>`;
}

function renderIncidents(state) {
  const el = $("incidents");
  if (!state.incidents.length) {
    el.className = "empty";
    el.textContent = "No incidents yet.";
    return;
  }
  el.className = "";
  el.innerHTML = state.incidents.map((i) => incidentCard(i, state)).join("");
}

async function onIncidentAction(event) {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  const { action, id } = button.dataset;
  button.disabled = true;
  try {
    const body = action === "approve" ? JSON.stringify({ operator: "duty officer" }) : undefined;
    const result = await api(`/api/incidents/${encodeURIComponent(id)}/${action}`, { method: "POST", body });
    if (result.forward_error) {
      toast(`${id} approved, but Team 3 did not execute it: ${result.forward_error}. Mark contained manually.`, true);
    } else {
      toast(`${id}: ${result.stage.replaceAll("_", " ")}${result.forwarded ? " (via Team 3)" : ""}`);
    }
    lastVersion = -1;
  } catch (error) {
    toast(error.message, true);
    button.disabled = false;
  }
}

// ---------------------------------------------------------------- chart
function chartPoints(history) {
  // Several updates can share a timestamp; keep the last score per second.
  const byTime = new Map();
  for (const point of history) byTime.set(point.timestamp, point.score);
  return [...byTime].map(([timestamp, score]) => ({ t: Date.parse(timestamp), timestamp, score }));
}

function renderChart(state) {
  const el = $("chart");
  const points = chartPoints(state.continuity_history);
  if (points.length < 2) {
    el.innerHTML = `<div class="empty">No data yet.</div>`;
    return;
  }
  const width = el.clientWidth || 400;
  const height = el.clientHeight || 170;
  const pad = { top: 10, right: 44, bottom: 20, left: 30 };
  const t0 = points[0].t;
  const t1 = Math.max(points[points.length - 1].t, t0 + 1000);
  const x = (t) => pad.left + ((t - t0) / (t1 - t0)) * (width - pad.left - pad.right);
  const y = (s) => pad.top + (1 - s / 100) * (height - pad.top - pad.bottom);

  // Step line: the score holds until the next change.
  let path = `M${x(points[0].t)},${y(points[0].score)}`;
  for (let i = 1; i < points.length; i++) {
    path += ` H${x(points[i].t)} V${y(points[i].score)}`;
  }
  const area = `${path} V${y(0)} H${x(points[0].t)} Z`;
  const last = points[points.length - 1];

  const grid = [0, 50, 100].map((v) => `
    <line class="grid" x1="${pad.left}" x2="${width - pad.right}" y1="${y(v)}" y2="${y(v)}"></line>
    <text class="axis-label" x="${pad.left - 6}" y="${y(v) + 3}" text-anchor="end">${v}</text>`).join("");
  const thresholds = [90, 70].map((v) => `
    <line class="threshold" x1="${pad.left}" x2="${width - pad.right}" y1="${y(v)}" y2="${y(v)}"></line>`).join("");
  const timeLabels = `
    <text class="axis-label" x="${pad.left}" y="${height - 4}">${esc(timeOf(points[0].timestamp))}</text>
    <text class="axis-label" x="${width - pad.right}" y="${height - 4}" text-anchor="end">${esc(timeOf(last.timestamp))}</text>`;

  el.innerHTML = `
    <svg viewBox="0 0 ${width} ${height}" aria-hidden="true">
      ${grid}${thresholds}
      <path class="area" d="${area}"></path>
      <path class="series" d="${path}"></path>
      <circle class="end-dot" cx="${x(last.t)}" cy="${y(last.score)}" r="4"></circle>
      <text class="end-label" x="${x(last.t) + 8}" y="${y(last.score) + 4}">${last.score}%</text>
      ${timeLabels}
      <line class="crosshair" y1="${pad.top}" y2="${y(0)}" visibility="hidden"></line>
      <circle class="hover-dot" r="4" visibility="hidden"></circle>
      <rect class="hit" x="${pad.left}" y="0" width="${width - pad.left - pad.right}" height="${height}" fill="transparent"></rect>
    </svg>
    <div class="chart-tip" hidden></div>`;

  const svg = el.querySelector("svg");
  const cross = svg.querySelector(".crosshair");
  const dot = svg.querySelector(".hover-dot");
  const tip = el.querySelector(".chart-tip");
  const hit = svg.querySelector(".hit");
  hit.addEventListener("mousemove", (ev) => {
    const bounds = svg.getBoundingClientRect();
    const px = ev.clientX - bounds.left;
    const t = t0 + ((px - pad.left) / (width - pad.left - pad.right)) * (t1 - t0);
    let point = points[0];
    for (const p of points) if (p.t <= t) point = p;   // value in effect at that time
    const cx = Math.min(Math.max(px, pad.left), width - pad.right);
    cross.setAttribute("x1", cx); cross.setAttribute("x2", cx);
    dot.setAttribute("cx", cx); dot.setAttribute("cy", y(point.score));
    cross.setAttribute("visibility", "visible"); dot.setAttribute("visibility", "visible");
    tip.hidden = false;
    tip.style.left = `${cx}px`;
    tip.style.top = `${y(point.score)}px`;
    tip.innerHTML = `<b>${point.score}%</b><span>${esc(timeOf(point.timestamp))}</span>`;
  });
  hit.addEventListener("mouseleave", () => {
    cross.setAttribute("visibility", "hidden");
    dot.setAttribute("visibility", "hidden");
    tip.hidden = true;
  });
}

function renderTimeline(state) {
  const el = $("timeline");
  if (!state.timeline.length) {
    el.className = "timeline empty";
    el.textContent = "Waiting for activity.";
    return;
  }
  el.className = "timeline";
  el.innerHTML = state.timeline.slice(0, 60).map((item) => `
    <li>
      <time>${esc(timeOf(item.timestamp))}</time>
      <div>
        <div class="tl-title"><span class="tl-sev sev-${esc(item.severity)}"></span>${esc(item.title)}</div>
        ${item.detail ? `<div class="tl-detail">${esc(item.detail)}</div>` : ""}
      </div>
    </li>`).join("");
}

function renderIntegrations(state) {
  const el = $("team3");
  const link = state.integrations?.response;
  if (!link) {
    el.className = "link-badge";
    el.textContent = "Team 3 · off";
    el.title = "Set CITYGUARD_RESPONSE_URL to connect the Response service";
  } else if (link.last_error) {
    el.className = "link-badge err";
    el.textContent = "Team 3 · error";
    el.title = `${link.url}\n${link.last_error}`;
  } else {
    el.className = `link-badge${link.connected ? " ok" : ""}`;
    el.textContent = link.connected ? "Team 3 · linked" : "Team 3 · ready";
    el.title = link.url;
  }
}

function renderClock(state) {
  const replay = state.replay;
  if (replay) {
    $("clock-time").textContent = timeOf(replay.scenario_time);
    let label = replay.finished ? "demo finished" : replay.running ? `replay · ${replay.speed}×` : "replay stopped";
    if (replay.waiting_for_approval) label = `waiting for approval · ${replay.waiting_for_approval}`;
    if (replay.error) label = `replay error: ${replay.error}`;
    $("clock-label").textContent = label;
  } else {
    $("clock-time").textContent = new Date().toISOString().slice(11, 19);
    $("clock-label").textContent = "live · UTC";
  }
}

const renderers = [renderKpis, renderAssets, renderIncidents, renderChart, renderTimeline];
let latestState = null;

function render(state) {
  latestState = state;
  for (const fn of renderers) fn(state);
}

window.addEventListener("resize", () => latestState && renderChart(latestState));

// ---------------------------------------------------------------- polling
async function poll() {
  try {
    const state = await api("/api/state");
    $("conn").className = "conn ok";
    // Ignore the ticking scenario clock here: re-rendering every second would
    // rebuild the buttons under the operator's cursor and swallow clicks.
    const { scenario_time: _tick, ...replayStable } = state.replay || {};
    const replayKey = JSON.stringify(replayStable);
    if (state.version !== lastVersion || replayKey !== lastReplayKey) {
      lastVersion = state.version;
      lastReplayKey = replayKey;
      render(state);
    }
    renderClock(state);
    renderIntegrations(state);
  } catch (error) {
    $("conn").className = "conn err";
    $("clock-label").textContent = "backend unreachable";
  } finally {
    setTimeout(poll, POLL_MS);
  }
}

// ---------------------------------------------------------------- controls
async function loadScenarios() {
  try {
    const { default: fallback, scenarios } = await api("/api/scenarios");
    $("scenario").innerHTML = scenarios
      .map((name) => `<option value="${esc(name)}"${name === fallback ? " selected" : ""}>${esc(name)}</option>`)
      .join("");
  } catch (error) {
    toast(`Could not load scenarios: ${error.message}`, true);
  }
}

function bindControls() {
  $("incidents").addEventListener("click", onIncidentAction);
  $("btn-start").addEventListener("click", async () => {
    try {
      await api("/api/replay/start", {
        method: "POST",
        body: JSON.stringify({
          scenario: $("scenario").value,
          speed: Number($("speed").value),
          auto_approve: $("auto-approve").checked,
        }),
      });
      lastVersion = -1;
      toast("Demo started");
    } catch (error) {
      toast(error.message, true);
    }
  });
  $("btn-stop").addEventListener("click", async () => {
    await api("/api/replay/stop", { method: "POST" }).catch((e) => toast(e.message, true));
    toast("Demo stopped");
  });
  $("btn-reset").addEventListener("click", async () => {
    await api("/api/reset", { method: "POST" }).catch((e) => toast(e.message, true));
    lastVersion = -1;
    toast("Dashboard reset");
  });
}

loadScenarios();
bindControls();
poll();
