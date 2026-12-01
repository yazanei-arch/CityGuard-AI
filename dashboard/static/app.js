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

function renderIncidentsBasic(state) {
  const el = $("incidents");
  if (!state.incidents.length) {
    el.className = "empty";
    el.textContent = "No incidents yet.";
    return;
  }
  el.className = "";
  el.innerHTML = state.incidents.map((i) => `
    <div class="tl-title"><span class="tl-sev sev-${esc(i.severity)}"></span>
      <b>${esc(i.incident_id)}</b> · ${esc(i.attack_type)} · ${esc(i.stage)}</div>`).join("");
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

// Hooks for later features (incident cards, charts) can replace these.
const renderers = [renderKpis, renderAssets, renderIncidentsBasic, renderTimeline];

function render(state) {
  for (const fn of renderers) fn(state);
}

// ---------------------------------------------------------------- polling
async function poll() {
  try {
    const state = await api("/api/state");
    $("conn").className = "conn ok";
    const replayKey = JSON.stringify(state.replay);
    if (state.version !== lastVersion || replayKey !== lastReplayKey) {
      lastVersion = state.version;
      lastReplayKey = replayKey;
      render(state);
    }
    renderClock(state);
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
