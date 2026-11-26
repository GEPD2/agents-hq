// Event delegation for data-act attributes. Replaces inline on* handlers so the
// CSP can drop 'unsafe-inline' for scripts.
// <button data-act="saveWatchlist"> click, no arguments
// <input data-act="loadGraph" data-on="change">
// JS-built markup: `<span${act("viewActor", name)}>` (arguments JSON-encoded)
// "$this" and "$event" in the argument list become the element and the event.
(function () {
  function escAttr(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
  }

  if (typeof window.escHtml !== "function") window.escHtml = escAttr;

  window.act = function (fn, ...args) {
    const arg = args.length ? ` data-arg="${escAttr(JSON.stringify(args))}"` : "";
    return ` data-act="${escAttr(fn)}"${arg}`;
  };

  function run(el, ev) {
    // Never act on markup that came from agent output (sanitized markdown).
    if (el.closest("[data-md]")) return;
    const fn = window[el.dataset.act];
    if (typeof fn !== "function" || /\[native code\]/.test(Function.prototype.toString.call(fn))) return;
    let args = [];
    if (el.dataset.arg) {
      try { args = JSON.parse(el.dataset.arg); } catch (e) { return; }
      if (!Array.isArray(args)) return;
    }
    args = args.map((a) => (a === "$this" ? el : a === "$event" ? ev : a));
    fn.apply(el, args);
  }

  ["click", "change", "input"].forEach((type) => {
    document.addEventListener(type, (ev) => {
      const el = ev.target.closest("[data-act]");
      if (!el) return;
      if ((el.dataset.on || "click") !== type) return;
      run(el, ev);
    });
  });

  window.clickEl = (id) => { const el = document.getElementById(id); if (el) el.click(); };
  window.hideEl = (id) => { const el = document.getElementById(id); if (el) el.style.display = "none"; };
  window.copyText = (text, el) => {
    navigator.clipboard.writeText(String(text)).then(() => {
      if (el && typeof window.showCopied === "function") window.showCopied(el);
    });
  };
})();
