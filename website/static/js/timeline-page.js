// Timeline page bootstrap and legend (moved out of the template for the CSP).
let _tlLegendReports = [];

document.addEventListener("DOMContentLoaded", async () => {
  try {
    const r = await fetch("/api/reports");
    const reports = await r.json();
    _tlLegendReports = reports;
    tlInit(reports);
    buildLegend(reports);
  } catch(e) {
    document.getElementById("tl-main").innerHTML = '<div class="tl-empty">Failed to load reports</div>';
  }
});

function buildLegend(reports) {
  const legend = document.getElementById("tl-legend");
  const colors = tlColors();
  const crit = tlTok("--critical");
  legend.innerHTML = "";
  const seen = {};
  reports.forEach(r => {
    if (r.agent && r.agent !== "unknown" && !seen[r.agent]) {
      seen[r.agent] = true;
      const color = colors[r.agent] || tlTok("--muted");
      const label = TL_LABELS[r.agent] || `Agent-${r.agent}`;
      legend.innerHTML += `<span style="display:flex;align-items:center;gap:5px">
        <span style="width:9px;height:9px;border-radius:50%;background:${color};flex-shrink:0"></span>${label}
      </span>`;
    }
  });
  legend.innerHTML += `<span style="display:flex;align-items:center;gap:5px">
    <span style="width:9px;height:9px;border-radius:50%;background:${crit};box-shadow:0 0 5px ${crit};flex-shrink:0"></span>CRITICAL
  </span>`;
}

window.addEventListener("themechange", () => { if (_tlLegendReports.length) buildLegend(_tlLegendReports); });
