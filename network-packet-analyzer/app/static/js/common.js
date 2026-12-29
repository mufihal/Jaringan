/* Pembantu kecil: membuat elemen DOM (selalu lewat textContent, jadi aman dari XSS) dan memanggil API. */
"use strict";

function h(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined) node.append(child);
  }
  return node;
}

const SVG = "http://www.w3.org/2000/svg";

function svg(tag, attrs, ...children) {
  const node = document.createElementNS(SVG, tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  node.append(...children);
  return node;
}

const icon = (name) => svg("svg", { class: "icon", "aria-hidden": "true" }, svg("use", { href: `/static/icons.svg#${name}` }));

const $ = (selector) => document.querySelector(selector);

async function api(path, options = {}) {
  const init = { method: options.method || "GET", headers: { "X-Requested-With": "fetch" } };
  if (options.json !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(options.json);
  } else if (options.form) {
    init.body = options.form;
  }
  let response;
  try {
    response = await fetch(path, init);
  } catch {
    throw new Error("Server tidak merespons. Pastikan aplikasi masih berjalan di terminal.");
  }
  const body = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) throw new Error((body && body.error) || `Permintaan gagal (HTTP ${response.status}).`);
  return body;
}

function notify(message, kind = "danger") {
  const box = $("#notice");
  box.replaceChildren(message ? h("div", { class: `alert alert-${kind}`, role: "alert" }, message) : "");
}

const number = (value, digits = 0) =>
  value === null || value === undefined ? "–" : Number(value).toLocaleString("id-ID", { maximumFractionDigits: digits });

const localTime = (iso) =>
  iso ? new Date(iso).toLocaleString("id-ID", { dateStyle: "medium", timeStyle: "medium" }) : "–";

function bytes(value) {
  const units = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (value >= 1000 && i < units.length - 1) { value /= 1000; i += 1; }
  return `${number(value, i ? 1 : 0)} ${units[i]}`;
}

/* "45 menit", "3 jam 10 menit", "2 hari 4 jam". */
function duration(seconds) {
  const minutes = Math.max(0, Math.floor(seconds / 60));
  if (minutes < 1) return "kurang dari 1 menit";
  const parts = [[Math.floor(minutes / 1440), "hari"], [Math.floor((minutes % 1440) / 60), "jam"], [minutes % 60, "menit"]];
  return parts.filter(([value]) => value).slice(0, 2).map(([value, unit]) => `${value} ${unit}`).join(" ");
}
