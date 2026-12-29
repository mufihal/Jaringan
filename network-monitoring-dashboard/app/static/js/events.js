"use strict";

const SEVERITY = { critical: ["crit", "Kritis"], warning: ["warn", "Peringatan"], info: ["", "Pulih"] };

/* Latency jaringan lokal sering di bawah 1 ms, jadi angka kecil butuh desimal lebih banyak. */
const decimals = (value) => (value !== null && value < 1 ? 2 : 1);
const ms = (value) => (value === null || value === undefined ? "–" : `${number(value, decimals(value))} ms`);
const percent = (value) => (value === null || value === undefined ? "–" : `${number(value, 1)}%`);
const pairs = (items) => items.map(([label, value]) => h("div", {}, h("dt", {}, label), h("dd", {}, String(value))));
const clock = (iso) => new Date(iso).toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" });
const downFor = (iso) => duration((Date.now() - new Date(iso)) / 1000);

function eventList(alerts, onAcknowledge) {
  if (!alerts.length) return h("p", { class: "muted m-0" }, "Belum ada peristiwa. Perubahan status dan latency di atas ambang akan muncul di sini.");
  return h("ul", { class: "events" }, alerts.map((alert) => {
    const [css, label] = SEVERITY[alert.severity];
    const acknowledge = async () => {
      try { await api(`/api/alerts/${alert.id}/acknowledge`, { method: "POST" }); await onAcknowledge(); }
      catch (error) { notify(error.message); }
    };
    return h("li", { class: alert.acknowledged_at ? "read" : "" },
      h("div", {}, h("span", { class: `state ${css}` }, label), h("p", {}, alert.message), h("time", { class: "num", datetime: alert.created_at }, localTime(alert.created_at))),
      alert.acknowledged_at ? null : h("button", { class: "ghost", type: "button", "data-ack": alert.id, title: "Tandai dibaca", "aria-label": `Tandai dibaca: ${alert.message}`, onclick: acknowledge }, icon("check")));
  }));
}
