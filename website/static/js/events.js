// Event Log page: shared agent events from reports/events/events.jsonl.
let evTimer = null;

function evStatusClass(status, event) {
  if (event === "error" || status === "failed") return "badge-critical";
  if (event === "webhook_rejected" || status === "rejected" || status === "refused") return "badge-high";
  if (event === "run_end") return "badge-low";
  return "badge-medium";
}

async function loadEvents() {
  const agent = document.getElementById("ev-agent").value;
  const type = document.getElementById("ev-type").value;
  const q = new URLSearchParams({ limit: "300" });
  if (agent) q.set("agent", agent);
  if (type) q.set("event", type);
  const tbody = document.getElementById("ev-tbody");
  try {
    const data = await HUD.fetchJSON(`/api/events?${q}`);
    document.getElementById("ev-count").textContent = `${data.count} events`;
    if (!data.events.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty">No events yet. Agents write here on every run.</td></tr>';
      return;
    }
    tbody.innerHTML = data.events.map((e) => {
      const ts = e.ts_utc || "";
      const local = ts ? new Date(ts).toLocaleString() : "";
      const report = e.report
        ? `<a class="text-purple" href="/reports/${encodeURIComponent(e.report)}">${escHtml(e.report)}</a>`
        : "";
      return `<tr>
        <td style="font-family:monospace;font-size:11px" title="${escHtml(local)}">${escHtml(ts.replace("T", " "))}</td>
        <td>${escHtml(e.agent || "")}</td>
        <td><span class="ioc-tag">${escHtml(e.event || "")}</span></td>
        <td><span class="badge ${evStatusClass(e.status, e.event)}">${escHtml(e.status || "")}</span></td>
        <td style="font-family:monospace;font-size:11px">${escHtml(e.target || "")}</td>
        <td style="font-size:11px">${report}</td>
        <td class="text-muted" style="font-size:11px">${escHtml(e.detail || "")}</td>
      </tr>`;
    }).join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty text-critical">Error: ${escHtml(err.message)}</td></tr>`;
  }
}

function evSchedule() {
  clearInterval(evTimer);
  if (document.getElementById("ev-auto").checked) evTimer = setInterval(loadEvents, 10000);
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("ev-auto").addEventListener("change", evSchedule);
  loadEvents();
  evSchedule();
});
