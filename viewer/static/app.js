/* ================= Cybrient Console ================= */
const UI_BUILD = "2026-10-12.3";   // keep in sync with server DASHBOARD_BUILD
const SEV = ["critical", "high", "medium", "low", "info"];
const SEV_COLOR = {
  critical: "#ff4d6a", high: "#ff8a3d", medium: "#ffcf3d",
  low: "#35d49a", info: "#5ea0ff",
};
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const api = async (p, o) => {
  try { const r = await fetch(p, o); return await r.json(); }
  catch (e) { console.warn("api", p, e); return null; }
};

let STATE = { run: null, mode: "standard", profiles: null, findings: [], filter: "all", search: "",
  activity: [], actSearch: "", logLines: [], logOffset: 0 };

function showStaleBanner(msg) {
  if (document.getElementById("staleBanner")) return;
  const b = document.createElement("div");
  b.id = "staleBanner";
  b.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:9999;background:#ff8a3d;" +
    "color:#241200;font:600 13px Inter,sans-serif;padding:9px 16px;text-align:center;box-shadow:0 2px 10px rgba(0,0,0,.4)";
  b.textContent = "⚠ " + msg;
  document.body.appendChild(b);
}

async function checkBuild() {
  try {
    const h = await fetch("/api/health");
    if (!h.ok) throw new Error("no health");
    const d = await h.json();
    console.log(`Cybrient dashboard — server build ${d.build}, UI build ${UI_BUILD}`);
    if (d.build !== UI_BUILD)
      showStaleBanner(`Dashboard updated (server ${d.build} ≠ page ${UI_BUILD}). Hard-reload: Ctrl+Shift+R`);
  } catch {
    showStaleBanner("You're on an OLD dashboard. Stop it (Ctrl+C), run `cybrient view` again, then hard-reload (Ctrl+Shift+R).");
  }
}

/* ---------- init ---------- */
async function init() {
  checkBuild();
  await loadProfiles();
  bindNav();
  bindScan();
  bindFilters();
  $("#refreshBtn").onclick = refreshAll;
  $("#runSelect").onchange = (e) => { STATE.run = e.target.value || null; refreshAll(); };
  await loadRuns();
  await refreshAll();
  pollStatus();
  setInterval(pollStatus, 3500);
  // Fast live-log poll while a scan is running (every step, near real-time).
  setInterval(() => { if (LAST_STATUS === "scanning") updateLiveLog(); }, 1500);
}

/* ---------- scan profiles -> mode cards + summary ---------- */
async function loadProfiles() {
  const data = await api("/api/profiles");
  STATE.profiles = data || { profiles: {}, features: [] };
  const order = ["quick", "standard", "deep"];
  const tagCls = { quick: "q", standard: "s", deep: "d" };
  const wrap = $("#modeCards");
  wrap.innerHTML = "";
  order.forEach((m) => {
    const p = (STATE.profiles.profiles || {})[m];
    if (!p) return;
    const el = document.createElement("div");
    el.className = "mode-card" + (m === STATE.mode ? " sel" : "");
    el.dataset.mode = m;
    el.innerHTML = `<div class="mc-top"><span class="mc-name">${p.label}</span>
      <span class="mc-tag ${tagCls[m]}">${m === "deep" ? "PREMIUM" : m.toUpperCase()}</span></div>
      <div class="mc-blurb">${p.blurb || ""}</div>`;
    el.onclick = () => { STATE.mode = m; $$(".mode-card").forEach(c => c.classList.toggle("sel", c.dataset.mode === m)); renderProfileSummary(); };
    wrap.appendChild(el);
  });
  renderProfileSummary();
}

function renderProfileSummary() {
  const box = $("#profileSummary");
  if (!box) return;
  const feats = STATE.profiles.features || [];
  const p = (STATE.profiles.profiles || {})[STATE.mode] || {};
  let html = `<div class="pf"><b>${p.label || STATE.mode}</b> · up to <b>${p.max_steps ?? "?"}</b> steps · payloads: <b>${p.payload_policy || "?"}</b></div>`;
  feats.forEach(f => {
    const on = f.tiers && f.tiers[STATE.mode];
    html += `<div class="pf"><span class="${on ? "ok" : "no"}">${on ? "✔" : "✗"}</span> ${f.label}</div>`;
  });
  box.innerHTML = html;
}

/* ---------- nav / views ---------- */
function bindNav() {
  $$(".nav-item").forEach(b => b.onclick = () => showView(b.dataset.view));
}
function showView(v) {
  $$(".nav-item").forEach(b => b.classList.toggle("active", b.dataset.view === v));
  $$(".view").forEach(s => s.hidden = s.id !== "view-" + v);
  $("#pageTitle").textContent = { overview: "Overview", findings: "Findings", matrix: "Attack Matrix", activity: "Agent Activity" }[v] || v;
  if (v === "matrix") loadMatrix();
  if (v === "activity") loadActivity();
}

/* ---------- runs ---------- */
async function loadRuns() {
  const runs = await api("/api/history") || [];
  const sel = $("#runSelect");
  sel.innerHTML = runs.length
    ? runs.map(r => `<option value="${r.run}">${r.target || r.run} · ${r.findings} find</option>`).join("")
    : `<option value="">— no runs —</option>`;
  if (runs.length && !STATE.run) STATE.run = runs[0].run;
  if (STATE.run) sel.value = STATE.run;
}

/* ---------- refresh all data ---------- */
async function refreshAll() {
  const q = STATE.run ? `?run_id=${encodeURIComponent(STATE.run)}` : "";
  const [ov, finds] = await Promise.all([api("/api/overview" + q), api("/api/findings" + q)]);
  renderOverview(ov);
  STATE.findings = Array.isArray(finds) ? finds : [];
  renderFindings();
  const vv = $$(".view").find(s => !s.hidden);
  if (vv && vv.id === "view-matrix") loadMatrix();
  if (vv && vv.id === "view-activity") loadActivity();
}

/* ---------- overview ---------- */
function renderOverview(ov) {
  ov = ov || { target: "No scans yet", total_findings: 0, severity_breakdown: {}, actions_count: 0, tools_used: [] };
  $("#targetCrumb").textContent = ov.target || "—";
  const b = ov.severity_breakdown || {};
  const total = ov.total_findings || 0;
  $("#statTotal").textContent = total;
  $("#statCrit").textContent = (b.critical || 0) + (b.high || 0);
  $("#statTools").textContent = (ov.tools_used || []).length;
  $("#statActions").textContent = ov.actions_count || 0;
  $("#donutTotal").textContent = total;

  // donut via conic-gradient
  let acc = 0, stops = [];
  SEV.forEach(s => {
    const v = b[s] || 0; if (!v || !total) return;
    const start = acc / total * 100, end = (acc + v) / total * 100;
    stops.push(`${SEV_COLOR[s]} ${start}% ${end}%`); acc += v;
  });
  $("#donut").style.background = stops.length ? `conic-gradient(${stops.join(",")})` : "conic-gradient(var(--border) 0 100%)";

  $("#sevLegend").innerHTML = SEV.map(s =>
    `<li><span class="dot" style="background:${SEV_COLOR[s]}"></span><span class="ln">${s[0].toUpperCase() + s.slice(1)}</span><span class="lv">${b[s] || 0}</span></li>`).join("");

  const chips = ov.tools_used || [];
  $("#toolChips").innerHTML = chips.length ? chips.map(t => `<span class="chip">${esc(t)}</span>`).join("") : `<div class="empty">No tools recorded yet.</div>`;

  // nav badge
  const nb = $("#navFindingCount");
  nb.textContent = total; nb.classList.toggle("show", total > 0);
}

/* ---------- findings ---------- */
function bindFilters() {
  $$("#sevFilters .fbtn").forEach(b => b.onclick = () => {
    $$("#sevFilters .fbtn").forEach(x => x.classList.toggle("active", x === b));
    STATE.filter = b.dataset.sev; renderFindings();
  });
  $("#findSearch").oninput = (e) => { STATE.search = e.target.value.toLowerCase(); renderFindings(); };
  $("#actSearch").oninput = (e) => { STATE.actSearch = e.target.value.toLowerCase(); renderTimeline(); };
}
function renderFindings() {
  const list = $("#findingsList");
  let items = STATE.findings.slice();
  const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  items.sort((a, b) => (rank[(a.severity || "info").toLowerCase()] ?? 9) - (rank[(b.severity || "info").toLowerCase()] ?? 9));
  if (STATE.filter !== "all") items = items.filter(f => (f.severity || "info").toLowerCase() === STATE.filter);
  if (STATE.search) items = items.filter(f => JSON.stringify(f).toLowerCase().includes(STATE.search));
  if (!items.length) { list.innerHTML = `<div class="empty">No findings match.</div>`; return; }
  list.innerHTML = items.map((f, i) => {
    const sev = (f.severity || "info").toLowerCase();
    const cat = f.category || "—", param = f.parameter || "";
    return `<div class="finding sev-${sev}" data-i="${i}">
      <div class="f-head">
        <span class="caret">▶</span>
        <span class="f-title">${esc(f.title || cat)}</span>
        <span class="f-meta">
          ${param ? `<span class="tag">param: ${esc(param)}</span>` : ""}
          <span class="tag">${esc(cat)}</span>
          ${f.confidence ? `<span class="tag">${esc(f.confidence)}</span>` : ""}
          <span class="badge ${sev}">${sev}</span>
        </span>
      </div>
      <div class="f-body">
        ${f.url ? `<h4>Location</h4><pre>${esc(f.url)}</pre>` : ""}
        ${f.description ? `<h4>Description</h4><p>${esc(f.description)}</p>` : ""}
        ${f.poc ? `<h4>Proof of Concept</h4><pre>${esc(typeof f.poc === "string" ? f.poc : JSON.stringify(f.poc, null, 2))}</pre>` : ""}
        ${f.remediation ? `<h4>Remediation</h4><p>${esc(f.remediation)}</p>` : ""}
        ${f.fix_patch ? `<h4>Suggested Fix</h4><pre>${esc(f.fix_patch)}</pre>` : ""}
      </div></div>`;
  }).join("");
  $$("#findingsList .finding").forEach(el => $(".f-head", el).onclick = () => el.classList.toggle("open"));
}

/* ---------- attack matrix ---------- */
async function loadMatrix() {
  const q = STATE.run ? `?run_id=${encodeURIComponent(STATE.run)}` : "";
  const data = await api("/api/attack-matrix" + q);
  const grid = $("#matrixGrid");
  const items = Array.isArray(data) ? data : (data && data.attacks) || [];
  if (!items.length) { grid.innerHTML = `<div class="empty">No attack matrix data.</div>`; return; }
  const hitCats = new Set(STATE.findings.map(f => (f.category || "").toLowerCase()));
  grid.innerHTML = items.map(a => {
    const name = a.display_name || a.name || "—";
    let cls, label;
    if (a.found === true || hitCats.has((a.name || "").toLowerCase())) { cls = "vuln"; label = "Vulnerable"; }
    else if (a.tested === true) { cls = "safe"; label = "Tested · clean"; }
    else { cls = "untested"; label = "Not tested"; }
    const extra = a.description ? ` title="${esc(a.description)}"` : "";
    return `<div class="mcell"${extra}><div class="mc-n">${esc(name)}</div><span class="mc-s ${cls}">${label}</span></div>`;
  }).join("");
}

/* ---------- activity: structured timeline + live log ---------- */
async function loadActivity() {
  const q = STATE.run ? `?run_id=${encodeURIComponent(STATE.run)}` : "";
  const data = await api("/api/activity" + q);
  STATE.activity = Array.isArray(data) ? data : [];
  renderTimeline();
  renderLiveConsole();
}

function renderTimeline() {
  const tl = $("#timeline");
  let items = STATE.activity.slice();
  if (STATE.actSearch) {
    const s = STATE.actSearch;
    items = items.filter(a => JSON.stringify(a).toLowerCase().includes(s));
  }
  const flagged = STATE.activity.filter(a => a.flagged).length;
  const tools = new Set(STATE.activity.map(a => a.tool)).size;
  $("#actStats").innerHTML =
    `<span>Steps <b>${STATE.activity.length}</b></span>
     <span>Tools <b>${tools}</b></span>
     <span>Flagged <b style="color:var(--crit)">${flagged}</b></span>`;

  if (!items.length) {
    tl.innerHTML = `<div class="empty">${STATE.activity.length ? "No steps match." : "No agent activity recorded for this run."}</div>`;
    return;
  }
  tl.innerHTML = items.map(a => {
    const meta = [a.target, a.parameter ? "param: " + a.parameter : ""].filter(Boolean).join(" · ");
    return `<div class="tl${a.flagged ? " flagged" : ""}">
      <div class="tl-row">
        <span class="tl-step">#${a.step}</span>
        <span class="tool-badge">${esc(a.tool || "—")}</span>
        <span class="tl-task">${esc(a.task || "—")}</span>
        ${a.flagged ? `<span class="tl-flag">⚠ finding</span>` : ""}
      </div>
      ${meta ? `<div class="tl-m">${esc(meta)}</div>` : ""}
    </div>`;
  }).join("");
}

function renderLiveConsole() {
  const box = $("#liveConsole"), body = $("#liveBody");
  if (!STATE.logLines.length) { box.hidden = true; return; }
  box.hidden = false;
  $("#lcCount").textContent = `${STATE.logLines.length} lines`;
  const atBottom = body.scrollHeight - body.scrollTop - body.clientHeight < 40;
  body.innerHTML = STATE.logLines.map(l => {
    let cls = "";
    const lo = l.toLowerCase();
    if (/traceback|error|exception|failed|✗/.test(lo)) cls = "bad";
    else if (/finding|detected|✓|confirmed|vulnerable|bypassed/.test(lo)) cls = "ok";
    else if (/waf|blocking|challenge|⚠/.test(lo)) cls = "warn";
    else if (/^\s*\[\*\]|phase|planner|executing|selected/.test(lo)) cls = "dim";
    return `<span class="${cls}">${esc(l)}</span>`;
  }).join("\n");
  if (atBottom) body.scrollTop = body.scrollHeight;
}

async function updateLiveLog() {
  const d = await api(`/api/scan/log?offset=${STATE.logOffset}`);
  if (!d) return;
  if (d.offset < STATE.logOffset) { STATE.logLines = []; STATE.logOffset = 0; } // scan restarted
  if (d.lines && d.lines.length) {
    STATE.logLines.push(...d.lines);
    if (STATE.logLines.length > 800) STATE.logLines.splice(0, STATE.logLines.length - 800);
    STATE.logOffset = d.offset;
    renderLiveConsole();
  }
}

/* ---------- scan control ---------- */
function bindScan() {
  $("#startBtn").onclick = startScan;
  $("#cancelBtn").onclick = async () => { await api("/api/scan/cancel", { method: "POST" }); pollStatus(); };
}
async function startScan() {
  const target = $("#target").value.trim();
  if (!target) { $("#target").focus(); return; }
  const body = { target, scan_mode: STATE.mode, cookie: $("#cookie").value.trim() || null, model: $("#model").value.trim() || null };
  $("#startBtn").disabled = true;

  let r, data = {};
  try {
    r = await fetch("/api/scan/start", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch (e) {
    // The POST never reached the server — almost always a dead tab/port.
    alert("⚠ Cannot reach the dashboard server.\n\n" +
          "The page is open on " + location.origin + " but `cybrient view` isn't\n" +
          "answering there. Fixes:\n" +
          "  • Reopen the tab that `cybrient view` launched (check its port), or\n" +
          "  • Restart it:  Ctrl+C, then  cybrient view\n" +
          "Then reload this page.");
    $("#startBtn").disabled = false;
    return;
  }
  try { data = await r.json(); } catch { data = {}; }

  if (r.ok && data.status === "ok") {
    STATE.logLines = []; STATE.logOffset = 0;      // fresh live log
    showView("activity");                           // jump to live Agent Activity
    setTimeout(pollStatus, 500);
  } else {
    let msg = data.message;
    if (!msg && Array.isArray(data.detail))   // FastAPI 422 validation errors
      msg = data.detail.map(e => (e.loc ? e.loc.slice(1).join(".") + ": " : "") + (e.msg || "invalid")).join("; ");
    msg = msg || (typeof data.detail === "string" ? data.detail : "") || `server error (HTTP ${r.status}).`;
    // A stuck "already in progress" can be cleared by cancelling.
    if (/in progress/i.test(msg)) {
      if (confirm("A scan is already running.\n\nCancel it and start this new one?")) {
        await api("/api/scan/cancel", { method: "POST" });
        setTimeout(startScan, 800);
        return;
      }
    } else {
      alert("Could not start scan: " + msg);
    }
    $("#startBtn").disabled = false;
  }
}

/* ---------- status polling ---------- */
let LAST_STATUS = "idle";
async function pollStatus() {
  const s = await api("/api/scan/status");
  if (!s) return;
  const pill = $("#statusPill");
  pill.className = "status-pill " + (s.status || "idle");
  pill.innerHTML = `<i></i> ${s.status || "idle"}`;

  const scanning = s.status === "scanning";
  $("#startBtn").hidden = scanning;
  $("#cancelBtn").hidden = !scanning;
  $("#startBtn").disabled = scanning;
  $("#scanStatus").hidden = !scanning && s.status !== "error";
  if (scanning || s.status === "error") {
    $("#ssMsg").textContent = s.message || (scanning ? "Scanning…" : "Error");
    $("#ssSub").textContent = s.error ? s.error : (s.target ? `${s.target} · ${s.scan_mode || ""}` : "");
    $(".spinner").style.display = scanning ? "inline-block" : "none";
  }
  if (scanning) await updateLiveLog();
  // on transition scanning -> completed, reload data + runs + activity
  if (LAST_STATUS === "scanning" && s.status !== "scanning") {
    await updateLiveLog();                 // flush final lines
    await loadRuns(); await refreshAll();
    await loadActivity();
    $("#scanStatus").hidden = s.status !== "error";
  }
  LAST_STATUS = s.status;
}

/* ---------- util ---------- */
function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }

init();
