// Applies the saved theme before the page is painted (no flash).
"use strict";
(function () {
  var t = "black";
  try { t = localStorage.getItem("awgp-theme") || "black"; } catch (e) {}
  if (t !== "black" && t !== "nebula") t = "black";
  document.documentElement.dataset.theme = t;
})();
