/* Applies the saved theme before first paint so the page never flashes.
   Kept as a tiny external classic script (not inline) so it also runs under the gateway's
   Content-Security-Policy "script-src 'self'" and from file://. */
(function () {
  "use strict";
  var theme = null;
  try { theme = localStorage.getItem("hg_theme"); } catch (e) { /* storage blocked */ }
  if (theme !== "dark" && theme !== "light") {
    theme = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  document.documentElement.setAttribute("data-theme", theme);
})();
