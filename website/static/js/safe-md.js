// Markdown to HTML for agent output. Reports and threat-actor profiles carry text
// scraped from paste sites and leak forums, so the HTML is always sanitized with
// DOMPurify. If DOMPurify is missing the text is shown escaped, never raw.
(function () {
  function esc(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
  }

  if (window.DOMPurify && DOMPurify.addHook) {
    DOMPurify.addHook("afterSanitizeAttributes", (node) => {
      if (node.tagName === "A") {
        node.setAttribute("rel", "noopener noreferrer nofollow");
        node.setAttribute("target", "_blank");
      }
    });
  }

  window.safeMarkdown = function (md) {
    const text = md == null ? "" : String(md);
    if (!window.marked || !window.DOMPurify) {
      return '<pre class="md-fallback">' + esc(text) + "</pre>";
    }
    const html = marked.parse(text, { breaks: true, gfm: true });
    return DOMPurify.sanitize(html, {
      USE_PROFILES: { html: true },
      FORBID_TAGS: ["style", "form", "input", "button", "textarea", "select", "iframe", "object", "embed", "svg", "math"],
      FORBID_ATTR: ["style", "srcset"],
      ALLOW_DATA_ATTR: false,
    });
  };
})();
