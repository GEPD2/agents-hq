let currentSettings = {};
let watchlistData = {};
let onionData = {};

async function loadSettings() {
  try {
    currentSettings = await HUD.fetchJSON("/api/settings");
    renderEnvKeys(currentSettings.env || {});
    watchlistData = currentSettings.watchlist || {};
    onionData = currentSettings.onion_targets || {};
    renderWatchlist();
    renderOnionTargets();
    loadAccount();
  } catch(e) {
    showToast(`Failed to load settings: ${e.message}`, "error");
  }
}

async function loadAccount() {
  try {
    const d = await HUD.fetchJSON("/api/settings/account");
    const el = document.getElementById("account-username");
    if (el) el.textContent = d.username || "-";
  } catch(e) {}
}

async function saveAccount() {
  const current = document.getElementById("account-current").value;
  const newUsername = document.getElementById("account-new-username").value.trim();
  const newPassword = document.getElementById("account-new-password").value;
  const confirm = document.getElementById("account-confirm").value;
  if (!current) { showToast("Enter your current password", "error"); return; }
  if (!newPassword) { showToast("Enter a new password", "error"); return; }
  if (newPassword !== confirm) { showToast("New passwords do not match", "error"); return; }
  try {
    await HUD.fetchJSON("/api/settings/account", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ current_password: current, new_username: newUsername, new_password: newPassword }),
    });
    ["account-current", "account-new-username", "account-new-password", "account-confirm"].forEach(id => {
      const el = document.getElementById(id); if (el) el.value = "";
    });
    showToast("Account updated", "success");
    loadAccount();
  } catch(e) {
    showToast(`Error: ${e.message}`, "error");
  }
}

function renderEnvKeys(env) {
  const container = document.getElementById("env-keys");
  const allKeys = [
    "OTX_API_KEY", "FINNHUB_API_KEY", "INTELX_API_KEY", "HIBP_API_KEY", "VT_API_KEY",
    "SHODAN_API_KEY", "GREYNOISE_API_KEY", "VIRUSTOTAL_KEY", "HUNTER_KEY",
    "URLSCAN_KEY", "SECURITYTRAILS_KEY", "IPINFO_TOKEN", "ABUSEIPDB_KEY",
  ];
  container.innerHTML = allKeys.map(key => {
    const val = env[key] || "";
    const hasVal = val && val !== "***";
    return `
      <div class="env-row">
        <span class="env-key">${key}</span>
        <span class="env-value">${val || '<span class="text-muted">not set</span>'}</span>
        <div class="env-actions">
          <button class="btn btn-outline btn-sm" ${act("editEnvKey", key)}>Edit</button>
        </div>
      </div>
    `;
  }).join("");
}

function editEnvKey(key) {
  const overlay = document.getElementById("env-modal");
  document.getElementById("env-modal-key").textContent = key;
  document.getElementById("env-modal-value").value = "";
  document.getElementById("env-modal-value").placeholder = "Enter new value…";
  overlay.classList.add("open");
  overlay._currentKey = key;
  document.getElementById("env-modal-value").focus();
}

async function saveEnvKey() {
  const overlay = document.getElementById("env-modal");
  const key = overlay._currentKey;
  const value = document.getElementById("env-modal-value").value.trim();
  if (!value) return;

  try {
    await HUD.fetchJSON("/api/settings/env", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key, value }),
    });
    showToast(`Updated ${key}`, "success");
    closeEnvModal();
    loadSettings();
  } catch(e) {
    showToast(`Error: ${e.message}`, "error");
  }
}

function closeEnvModal() {
  document.getElementById("env-modal").classList.remove("open");
}

function renderWatchlist() {
  const container = document.getElementById("watchlist-editor");
  if (!Object.keys(watchlistData).length) {
    container.innerHTML = '<div class="text-muted">Watchlist not loaded (Agent-09 not mounted)</div>';
    return;
  }
  container.innerHTML = Object.entries(watchlistData).map(([sector, tickers]) => `
    <div class="mb-3">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px">
        <span style="font-size:12px;font-weight:600;color:var(--text)">${sector}</span>
        <button class="btn btn-outline btn-sm" ${act("addTicker", sector)}>+ Add</button>
      </div>
      <div id="tickers-${sector}" style="display:flex;flex-wrap:wrap;gap:5px">
        ${tickers.map(t => `
          <span style="background:var(--surface2);border:1px solid var(--border);border-radius:4px;padding:3px 8px;font-size:11px;display:flex;align-items:center;gap:4px">
            ${escHtml(t)}
            <button style="background:none;border:none;color:var(--muted);cursor:pointer;font-size:12px;padding:0;line-height:1" ${act("removeTicker", sector, t)}>✕</button>
          </span>
        `).join("")}
      </div>
    </div>
  `).join("");
}

function addTicker(sector) {
  const ticker = prompt(`Add ticker to ${sector}:`);
  if (!ticker) return;
  const t = ticker.trim().toUpperCase();
  if (!t) return;
  if (!watchlistData[sector]) watchlistData[sector] = [];
  if (!watchlistData[sector].includes(t)) {
    watchlistData[sector].push(t);
    renderWatchlist();
  }
}

function removeTicker(sector, ticker) {
  if (!watchlistData[sector]) return;
  watchlistData[sector] = watchlistData[sector].filter(t => t !== ticker);
  renderWatchlist();
}

async function saveWatchlist() {
  try {
    await HUD.fetchJSON("/api/settings/watchlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ watchlist: watchlistData }),
    });
    showToast("Watchlist saved", "success");
  } catch(e) {
    showToast(`Error: ${e.message}`, "error");
  }
}

function renderOnionTargets() {
  const container = document.getElementById("onion-editor");
  if (Object.keys(onionData).length === 0) {
    container.innerHTML = `
      <div class="text-muted mb-3" style="font-size:11px">No .onion targets configured. Add them below.</div>
      <div id="onion-rows"></div>
    `;
  } else {
    container.innerHTML = `<div id="onion-rows"></div>`;
  }
  renderOnionRows();
}

function renderOnionRows() {
  const rows = document.getElementById("onion-rows");
  if (!rows) return;
  rows.innerHTML = Object.entries(onionData).map(([name, addr]) => `
    <div class="env-row">
      <span class="env-key" style="flex:0 0 160px">${escHtml(name)}</span>
      <span class="env-value text-muted" style="font-size:11px">${escHtml(addr)}</span>
      <div class="env-actions">
        <button class="btn btn-danger btn-sm" ${act("removeOnion", name)}>✕</button>
      </div>
    </div>
  `).join("") || '<div class="text-muted" style="font-size:11px;padding:8px 0">No entries</div>';
}

function addOnion() {
  const name = document.getElementById("onion-name").value.trim();
  const addr = document.getElementById("onion-addr").value.trim();
  if (!name || !addr) { showToast("Both name and address required", "error"); return; }
  onionData[name] = addr;
  document.getElementById("onion-name").value = "";
  document.getElementById("onion-addr").value = "";
  renderOnionRows();
}

function removeOnion(name) {
  delete onionData[name];
  renderOnionRows();
}

async function saveOnionTargets() {
  try {
    await HUD.fetchJSON("/api/settings/onion", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targets: onionData }),
    });
    showToast("Onion targets saved", "success");
  } catch(e) {
    showToast(`Error: ${e.message}`, "error");
  }
}

async function loadAlerts() {
  try {
    const cfg = await HUD.fetchJSON("/api/settings/alerts");
    document.getElementById("alert-webhook-url").value  = cfg.ALERT_WEBHOOK_URL  || "";
    document.getElementById("alert-smtp-host").value    = cfg.SMTP_HOST          || "";
    document.getElementById("alert-smtp-port").value    = cfg.SMTP_PORT          || "";
    document.getElementById("alert-smtp-user").value    = cfg.SMTP_USER          || "";
    document.getElementById("alert-smtp-password").value= "";  // never prefill password
    document.getElementById("alert-email-to").value     = cfg.ALERT_EMAIL_TO     || "";
  } catch(e) {
    // non-fatal - alert config section just stays empty
  }
}

async function saveAlerts() {
  const pw = document.getElementById("alert-smtp-password").value.trim();
  const config = {
    ALERT_WEBHOOK_URL: document.getElementById("alert-webhook-url").value.trim(),
    SMTP_HOST:         document.getElementById("alert-smtp-host").value.trim(),
    SMTP_PORT:         document.getElementById("alert-smtp-port").value.trim() || "587",
    SMTP_USER:         document.getElementById("alert-smtp-user").value.trim(),
    ALERT_EMAIL_TO:    document.getElementById("alert-email-to").value.trim(),
  };
  if (pw) config.SMTP_PASSWORD = pw;

  try {
    const d = await HUD.fetchJSON("/api/settings/alerts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ config }),
    });
    showToast(`Saved ${d.saved.length} alert setting(s)`, "success");
    document.getElementById("alert-smtp-password").value = "";
  } catch(e) {
    showToast(`Error: ${e.message}`, "error");
  }
}

async function testAlert() {
  const btn = document.getElementById("btn-test-alert");
  btn.disabled = true;
  btn.textContent = "Sending…";
  try {
    const d = await HUD.fetchJSON("/api/alerts/test", { method: "POST" });
    if (d.ok) {
      const channels = Object.entries(d.results || {})
        .map(([k, v]) => `${k}:${v ? "✓" : "✗"}`).join("  ");
      showToast(`Test sent - ${channels || "no channels configured"}`, "success");
    } else {
      showToast(d.detail || "No channels configured - save a webhook URL or SMTP settings first", "error");
    }
  } catch(e) {
    showToast(`Error: ${e.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Send Test";
  }
}

function escHtml(str) {
  if (!str) return "";
  return str.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

function showToast(msg, type="") {
  // Delegates to the shared HUD toast (hud.js).
  window.HUD ? HUD.toast(msg, type) : console.log(msg);
}

document.addEventListener("DOMContentLoaded", () => {
  loadSettings();
  loadAlerts();
  document.getElementById("env-modal")?.addEventListener("click", e => {
    if (e.target === document.getElementById("env-modal")) closeEnvModal();
  });
  document.getElementById("env-modal-value")?.addEventListener("keydown", e => {
    if (e.key === "Enter") saveEnvKey();
  });
});


// LLM model: nothing is loaded until Warm up; Stop unloads it. /api/ps is the source of truth.
let modelPoll = null;

function modelPill(st) {
  const p = (st && st.phase) || "stopped";
  const cls = { ready: "badge-low", warming: "badge-medium", error: "badge-critical" }[p] || "badge-high";
  const label = { ready: "Ready", warming: "Warming up...", error: "Error", stopped: "Stopped" }[p] || p;
  return `<span class="badge ${cls}">${escHtml(label)}</span>`;
}

function renderStatus(kind, d) {
  const st = d.phase[kind] || {};
  const name = (kind === "rag" ? d.rag_model : d.agent_model) || "";
  const mem = d.loaded.find((m) => m.name === name);
  let text = modelPill(st) + " ";
  if (st.phase === "ready" && mem) text += `${escHtml(name)}: ${mem.ram_gb} GB RAM + ${mem.vram_gb} GB VRAM`;
  else if (st.phase === "warming") text += `loading ${escHtml(st.model || name)}, this can take a minute`;
  else if (st.phase === "error") text += escHtml(st.error || "");
  else text += name ? `${escHtml(name)} chosen, not in memory: agent runs are refused` : "no model chosen";
  document.getElementById(`model-status-${kind}`).innerHTML = text;
}

async function loadModels() {
  const tbody = document.getElementById("models-tbody");
  try {
    const d = await HUD.fetchJSON("/api/settings/models");
    const fill = (id, current, fallback) => {
      const sel = document.getElementById(id);
      const active = current || fallback;
      const usable = d.models.filter((m) => m.selectable);
      const opts = usable.map((m) => `<option value="${escHtml(m.name)}"${m.name === active ? " selected" : ""}>${escHtml(m.name)} (${m.size_gb} GB)</option>`);
      if (!usable.some((m) => m.name === active)) {
        opts.unshift(`<option value="" selected disabled>${escHtml(active)} (not installed)</option>`);
      }
      sel.innerHTML = opts.join("");
    };
    fill("model-agent", d.agent_model, d.default_agent_model);
    fill("model-rag", d.rag_model, d.default_rag_model);
    const m = d.memory || {};
    document.getElementById("model-memory").textContent =
      `Memory now: ${m.ram_available_gb} GB of ${m.ram_total_gb} GB RAM available` +
      (m.vram_gb ? `, ${m.vram_gb} GB VRAM (GPU_VRAM_GB)` : ", VRAM not declared (set GPU_VRAM_GB in .env)");
    if (d.error) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty text-critical">${escHtml(d.error)}</td></tr>`;
      return;
    }
    renderStatus("agent", d);
    renderStatus("rag", d);
    tbody.innerHTML = d.models.length
      ? d.models.map((x) => {
          const inMem = d.loaded.find((l) => l.name === x.name);
          const note = x.selectable ? "" : ` <span class="text-muted">(${escHtml((x.capabilities || []).join(", "))}, not selectable)</span>`;
          return `<tr><td style="font-family:monospace">${escHtml(x.name)}${note}</td>
            <td>${escHtml(x.parameters || "")}</td><td>${escHtml(x.quantization || "")}</td>
            <td>${escHtml(String(x.size_gb))} GB</td>
            <td>${inMem ? `${inMem.ram_gb} GB RAM + ${inMem.vram_gb} GB VRAM` : "-"}</td></tr>`;
        }).join("")
      : '<tr><td colspan="5" class="empty">No models installed. Example: ollama pull qwen2.5:14b</td></tr>';
    const warming = ["agent", "rag"].some((k) => (d.phase[k] || {}).phase === "warming");
    clearTimeout(modelPoll);
    if (warming) modelPoll = setTimeout(loadModels, 3000);
  } catch (e) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty text-critical">Error: ${escHtml(e.message)}</td></tr>`;
  }
}

async function warmModel(kind, force) {
  const name = document.getElementById(kind === "rag" ? "model-rag" : "model-agent").value;
  const status = document.getElementById(`model-status-${kind}`);
  if (!name) { HUD.toast("Pick an installed model first", "error"); return; }
  const r = await fetch("/api/settings/models/warm", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ kind, name, force: !!force }),
  });
  const body = await r.json().catch(() => ({}));
  if (r.status === 409 && body.needs_force) {
    status.innerHTML = `<span class="badge badge-high">Low memory</span> ${escHtml(body.detail)} ` +
      `<button class="btn btn-danger btn-sm"${act("warmModel", kind, true)}>Load anyway</button>`;
    return;
  }
  if (!r.ok) { HUD.toast(`Warm-up refused: ${body.detail || r.status}`, "error"); return; }
  HUD.toast(`Loading ${name}...`, "success");
  loadModels();
}

async function stopModel(kind) {
  try {
    const d = await HUD.fetchJSON("/api/settings/models/stop", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kind }),
    });
    HUD.toast(`${d.model} stopped, memory freed`, "success");
  } catch (e) {
    HUD.toast(`Stop failed: ${e.message}`, "error");
  }
  loadModels();
}

document.addEventListener("DOMContentLoaded", loadModels);
