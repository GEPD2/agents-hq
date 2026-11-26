// Set the theme before stylesheets apply, to avoid a flash of the wrong theme.
try {
  var t = localStorage.getItem("ahq-theme");
  if (t) document.documentElement.setAttribute("data-theme", t);
} catch (e) {}
