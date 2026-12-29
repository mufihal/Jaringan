/* Pengaturan Chart.js bersama. Warna dibaca dari CSS agar grafik mengikuti tema. */
"use strict";

const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

function chartTheme() {
  Chart.defaults.font.family = "Inter, 'Segoe UI', sans-serif";
  Chart.defaults.font.size = 12;
  Chart.defaults.color = css("--ink-2");
  Chart.defaults.animation = false;
  Chart.defaults.maintainAspectRatio = false;
  Chart.defaults.plugins.legend.display = false;
  Object.assign(Chart.defaults.plugins.tooltip, {
    backgroundColor: css("--solid"), titleColor: css("--on-solid"), bodyColor: css("--on-solid"), footerColor: css("--on-solid"), cornerRadius: 8, padding: 9, boxPadding: 4,
  });
}
chartTheme();
document.addEventListener("themechange", chartTheme);
