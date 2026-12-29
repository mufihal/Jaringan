/* Dimuat di <head> agar tema terpasang sebelum halaman digambar. Bawaan mengikuti pengaturan sistem. */
"use strict";

const systemDark = matchMedia("(prefers-color-scheme: dark)");

function applyTheme() {
  document.documentElement.dataset.bsTheme = localStorage.getItem("theme") || (systemDark.matches ? "dark" : "light");
  document.dispatchEvent(new Event("themechange"));
}

applyTheme();
systemDark.addEventListener("change", applyTheme);
document.addEventListener("click", (event) => {
  if (!event.target.closest("[data-theme-toggle]")) return;
  localStorage.setItem("theme", document.documentElement.dataset.bsTheme === "dark" ? "light" : "dark");
  applyTheme();
});
