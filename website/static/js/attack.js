// ATT&CK page: technique counts per tactic from /api/attack/summary.
async function loadAttack() {
  const days = document.getElementById("att-days").value;
  const box = document.getElementById("att-matrix");
  try {
    const data = await HUD.fetchJSON(`/api/attack/summary?days=${encodeURIComponent(days)}`);
    if (!data.installed) {
      box.innerHTML = '<div class="empty">ATT&amp;CK index not installed (data/attack/attack-index.json).</div>';
      return;
    }
    document.getElementById("att-sub").textContent =
      `ATT&CK Enterprise v${data.attack_version}: techniques mapped from Dark Web Monitor findings, by tactic`;
    if (!data.techniques.length) {
      box.innerHTML = '<div class="empty">No mappings in this window yet. Agent-10 adds them on every run.</div>';
      return;
    }
    box.innerHTML = data.tactics.map((tac) => {
      const techs = data.techniques.filter((t) => t.tactics.includes(tac.shortname));
      const cells = techs.map((t) => `
        <div class="att-cell ${t.high ? "att-high" : "att-low"}" title="${escHtml(t.name)}: ${t.high} high, ${t.low} low, ${t.subjects} subject(s)">
          <span class="att-id">${escHtml(t.id)}</span> ${escHtml(t.name)}
          <span class="att-n">${t.high + t.low}</span>
        </div>`).join("");
      return `<div class="att-col">
        <div class="att-head">${escHtml(tac.name || tac.shortname)}<span class="text-muted"> ${techs.length}</span></div>
        ${cells || '<div class="text-muted" style="font-size:10px">none</div>'}
      </div>`;
    }).join("");
  } catch (e) {
    box.innerHTML = `<div class="empty text-critical">Error: ${escHtml(e.message)}</div>`;
  }
}

document.addEventListener("DOMContentLoaded", loadAttack);
