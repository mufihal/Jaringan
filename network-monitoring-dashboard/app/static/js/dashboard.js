"use strict";

const STATUS = { online: ["", "Online"], offline: ["crit", "Offline"], unknown: ["none", "Tidak diketahui"], paused: ["none", "Dijeda"], slow: ["warn", "Lambat"] };
const RANK = { offline: 0, slow: 1, unknown: 2, online: 3, paused: 4 };
const COLUMNS = [["name", "Perangkat", "device"], ["rank", "Status"], [null, "40 pemeriksaan terakhir"], ["latency", "Latency", "text-end"], ["average", "Rata-rata 24 jam", "text-end"], ["loss", "Loss", "text-end"], ["uptime", "Uptime 24 jam", "text-end"]];
const FILTERS = [["all", "Semua"], ["offline", "Offline"], ["slow", "Lambat"], ["online", "Online"], ["unknown", "Tidak diketahui"]];
const modal = new bootstrap.Modal("#host-modal");
const form = $("#host-form");
const view = { filter: "all", sort: "rank", direction: 1 };
let editing = null;
let lastPayload = "";
let data = null;
let trendChart = null;

/* Kondisi untuk pengguna: "lambat" berarti online tetapi latency melewati ambang host itu. */
function condition(host) {
  if (!host.enabled) return "paused";
  const slow = host.status === "online" && host.latency_threshold_ms && host.last.latency_ms > host.latency_threshold_ms;
  return slow ? "slow" : host.status;
}
const matchesFilter = (host, filter) => filter === "all" || condition(host) === filter || (filter === "unknown" && condition(host) === "paused");
const address = (host) => host.address + (host.port ? `:${host.port}` : "");
const VALUES = {
  name: (host) => host.name.toLowerCase(), rank: (host) => RANK[condition(host)],
  latency: (host) => host.last && host.last.latency_ms, average: (host) => host.avg_latency_24h,
  loss: (host) => host.last && host.last.packet_loss, uptime: (host) => host.uptime_24h,
};

function headline(summary) {
  if (!summary.total) return "Belum ada host yang dipantau";
  if (summary.offline) return `${summary.offline} dari ${summary.total} host offline`;
  if (summary.unknown) return `${summary.online} dari ${summary.total} host online, ${summary.unknown} belum diketahui`;
  return summary.total === 1 ? "Host online" : `Semua ${summary.total} host online`;
}

function strip(host) {
  const bars = host.recent.map((check) => {
    const partial = check.status === "online" && check.packet_loss > 0;
    const detail = check.status === "online" ? `${ms(check.latency_ms)}, loss ${number(check.packet_loss, 1)}%` : check.error_message;
    return h("i", { class: partial ? "partial" : check.status, title: `${localTime(check.checked_at)}: ${detail}` });
  });
  const down = host.recent.filter((check) => check.status === "offline").length;
  return h("div", { class: "strip", role: "img", "aria-label": `${host.recent.length} pemeriksaan terakhir, ${down} offline` }, bars);
}

function state(host) {
  const [css, label] = STATUS[condition(host)];
  return h("span", { class: `state ${css}`, title: (host.last && host.last.error_message) || "" }, label);
}

async function checkNow(host) {
  try {
    await api(`/api/hosts/${host.id}/check`, { method: "POST" });
    notify(`Memeriksa ${host.name}. Hasilnya muncul dalam beberapa detik.`, "info");
    setTimeout(() => refresh().then(() => notify("")).catch((error) => notify(error.message)), 6000);
  } catch (error) { notify(error.message); }
}

function menu(host) {
  const item = (label, mark, onclick) => h("li", {}, h("button", { class: "dropdown-item", type: "button", onclick }, icon(mark), label));
  return h("div", { class: "dropdown" },
    h("button", { class: "ghost", type: "button", "data-key": `menu-${host.id}`, "data-bs-toggle": "dropdown", "data-bs-popper-config": '{"strategy":"fixed"}', "aria-expanded": "false", "aria-label": `Menu ${host.name}` }, icon("ellipsis")),
    h("ul", { class: "dropdown-menu dropdown-menu-end" },
      item("Periksa sekarang", "refresh-cw", () => checkNow(host)), item("Ubah", "pencil", () => openForm(host)), item("Hapus", "trash-2", () => openForm(host, true))));
}

function hostRow(host) {
  const last = host.last;
  const cell = (css, ...children) => h("td", { class: css, role: "cell" }, ...children);
  return h("tr", { role: "row" },
    cell("c-name", h("a", { class: "name", "data-key": `host-${host.id}`, href: `/hosts/${host.id}`, title: host.name }, host.name), h("div", { class: "address muted num" }, address(host))),
    cell("c-status", state(host)), cell("c-strip", strip(host)),
    cell(`c-latency text-end num ${condition(host) === "slow" ? "high" : ""}`, ms(last && last.latency_ms)),
    ...[ms(host.avg_latency_24h), percent(last && last.packet_loss), percent(host.uptime_24h)].map((value) => cell("c-extra text-end num", value)),
    cell("c-menu", menu(host)));
}

function visibleHosts() {
  const text = $("#search").value.trim().toLowerCase();
  const value = VALUES[view.sort];
  return data.hosts
    .filter((host) => matchesFilter(host, view.filter) && (!text || `${host.name} ${address(host)} ${host.description}`.toLowerCase().includes(text)))
    .sort((a, b) => {
      const [x, y] = [value(a), value(b)];
      if (x === null || y === null) return (x === null) - (y === null); // yang belum punya angka selalu di bawah
      return (x < y ? -1 : x > y ? 1 : 0) * view.direction || a.name.localeCompare(b.name, "id", { numeric: true });
    });
}

function renderHosts() {
  const focused = document.activeElement && document.activeElement.dataset.key;
  $("#status-filter").replaceChildren(...FILTERS
    .map(([key, label]) => [key, label, data.hosts.filter((host) => matchesFilter(host, key)).length])
    .filter(([key, , count]) => count || key === "all" || key === view.filter)
    .map(([key, label, count]) => h("button", { type: "button", class: "num", "data-key": `filter-${key}`, "aria-pressed": String(view.filter === key), onclick: () => { view.filter = key; renderHosts(); } }, `${label} ${count}`)));
  const rows = visibleHosts();
  if (!data.hosts.length) {
    $("#hosts").replaceChildren(h("p", { class: "empty" }, "Tambahkan host pertama, misalnya router atau server Anda. Statusnya muncul di sini setelah pemeriksaan pertama."));
  } else if (!rows.length) {
    $("#hosts").replaceChildren(h("p", { class: "empty" }, "Tidak ada host yang cocok. Ubah kata pencarian atau pilih Semua."));
  } else {
    const heads = COLUMNS.map(([key, label, css]) => {
      if (!key) return h("th", { role: "columnheader" }, label);
      const active = view.sort === key;
      const arrow = active ? (view.direction === 1 ? " ▲" : " ▼") : "";
      return h("th", { class: css, role: "columnheader", "aria-sort": active ? (view.direction === 1 ? "ascending" : "descending") : null },
        h("button", { class: "sort", type: "button", "data-key": `sort-${key}`, onclick: () => { view.direction = active ? -view.direction : 1; view.sort = key; renderHosts(); } }, label + arrow));
    });
    $("#hosts").replaceChildren(h("div", { class: "table-responsive" }, h("table", { class: "table hosts", role: "table", "aria-labelledby": "hosts-title" },
      h("thead", { role: "rowgroup" }, h("tr", { role: "row" }, heads, h("th", { role: "columnheader" }, h("span", { class: "visually-hidden" }, "Tindakan")))),
      h("tbody", { role: "rowgroup" }, rows.map(hostRow)))));
  }
  if (focused) { const again = $(`[data-key="${focused}"]`); if (again) again.focus(); }
}

function renderIncidents() {
  const down = data.hosts.filter((host) => condition(host) === "offline").sort((a, b) => (a.offline_since < b.offline_since ? 1 : -1));
  const box = $("#incidents");
  box.hidden = !down.length;
  box.replaceChildren(...down.slice(0, 3).map((host) => h("article", {},
    h("div", {}, h("h2", {}, host.name), h("p", { class: "muted num" }, address(host))),
    h("div", {}, h("span", { class: "state crit" }, "Offline"), h("p", { class: "num", title: localTime(host.offline_since) }, `sejak ${clock(host.offline_since)}, ${downFor(host.offline_since)}`)),
    h("p", { class: "muted" }, host.last.error_message || ""),
    h("div", { class: "actions" }, h("a", { class: "btn btn-sm btn-line", href: `/hosts/${host.id}` }, "Lihat riwayat"), h("button", { class: "btn btn-sm btn-line", type: "button", onclick: () => checkNow(host) }, "Periksa sekarang")))),
    ...(down.length > 3 ? [h("div", { class: "more" }, h("button", { class: "btn btn-sm btn-line", type: "button", onclick: () => { view.filter = "offline"; renderHosts(); $("#hosts").scrollIntoView({ block: "center" }); } }, `Tampilkan semua ${down.length} host offline`))] : []));
}

function renderTrend() {
  const trend = data.day.trend;
  if (trendChart) trendChart.destroy();
  trendChart = new Chart($("#trend"), {
    type: "line",
    data: { labels: trend.map((p) => clock(p.t * 1000)), datasets: [{ data: trend.map((p) => p.latency_ms), borderColor: css("--ink"), borderWidth: 2, tension: 0.25, clip: 8, pointRadius: trend.length < 3 ? 4 : 0, pointHoverRadius: 4, pointBackgroundColor: css("--ink") }] },
    options: {
      layout: { padding: { top: 6, right: 6 } }, interaction: { mode: "index", intersect: false },
      plugins: { tooltip: { displayColors: false, callbacks: { label: (item) => ms(item.parsed.y) } } },
      scales: { x: { grid: { display: false }, border: { display: false }, ticks: { maxTicksLimit: 5, maxRotation: 0 } }, y: { beginAtZero: true, border: { display: false }, grid: { color: css("--line") }, ticks: { maxTicksLimit: 4 } } },
    },
  });
}

function render() {
  const s = data.summary;
  $("#headline").textContent = headline(s);
  document.title = `${s.offline ? `(${s.offline} offline) ` : ""}Network Monitoring Dashboard`;
  const checked = data.hosts.map((host) => host.last && host.last.checked_at).filter(Boolean).sort().pop();
  $("#freshness").textContent = checked ? `Pemeriksaan terakhir ${localTime(checked)}. ${s.unacknowledged ? `${s.unacknowledged} peristiwa belum dibaca.` : "Semua peristiwa sudah dibaca."}` : "";
  renderIncidents();
  renderHosts();
  renderTrend();
  $("#day").replaceChildren(...pairs([["Uptime gabungan", percent(data.day.uptime)], ["Probe dijawab", percent(data.day.replies)]]));
  $("#alerts").replaceChildren(eventList(data.alerts, refresh));
  $("#ack-all").hidden = !s.unacknowledged;
}

async function refresh() {
  const fresh = await api("/api/overview");
  const payload = JSON.stringify(fresh);
  // Jangan gambar ulang bila tidak ada perubahan atau menu sedang terbuka, agar fokus tidak hilang.
  if (payload === lastPayload || $(".dropdown-menu.show")) return;
  lastPayload = payload;
  data = fresh;
  render();
}

$("#search").addEventListener("input", () => data && renderHosts());
document.addEventListener("themechange", () => data && renderTrend());

function openForm(host, removing = false) {
  editing = host;
  form.reset();
  $("#form-error").hidden = true;
  $("#host-modal-title").textContent = host ? `Ubah ${host.name}` : "Tambah host";
  $("#delete-host").hidden = !host;
  delete $("#delete-host").dataset.armed;
  $("#delete-host").textContent = "Hapus host";
  if (removing) armDelete();
  if (host) {
    for (const key of ["name", "address", "description", "method", "interval_seconds"]) form.elements[key].value = host[key];
    form.elements.port.value = host.port || 443;
    form.elements.latency_threshold_ms.value = host.latency_threshold_ms ?? "";
    form.elements.enabled.checked = Boolean(host.enabled);
  }
  togglePort();
  modal.show();
}

function armDelete() {
  $("#delete-host").dataset.armed = "1";
  $("#delete-host").textContent = "Hapus beserta seluruh riwayatnya?";
}

function togglePort() { $("#port-field").hidden = form.elements.method.value !== "tcp"; }

function formError(message) { $("#form-error").textContent = message; $("#form-error").hidden = false; }

form.elements.method.addEventListener("change", togglePort);
$("#host-modal").addEventListener("shown.bs.modal", () => form.elements.name.focus());
document.querySelectorAll("[data-add]").forEach((button) => button.addEventListener("click", () => openForm(null)));
document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => { localStorage.setItem("host-view", button.dataset.view); renderHosts(); }));

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const json = Object.fromEntries(new FormData(form));
  json.enabled = form.elements.enabled.checked;
  try {
    await api(editing ? `/api/hosts/${editing.id}` : "/api/hosts", { method: editing ? "PUT" : "POST", json });
    modal.hide();
    await refresh();
  } catch (error) { formError(error.message); }
});

$("#delete-host").addEventListener("click", async (event) => {
  if (!event.currentTarget.dataset.armed) return armDelete();
  try {
    await api(`/api/hosts/${editing.id}`, { method: "DELETE" });
    modal.hide();
    await refresh();
  } catch (error) { formError(error.message); }
});

$("#ack-all").addEventListener("click", () => api("/api/alerts/acknowledge-all", { method: "POST" }).then(refresh).catch((e) => notify(e.message)));

async function poll() {
  try { await refresh(); if (document.querySelector("#notice .alert-danger")) notify(""); }
  catch (error) { notify(error.message); }
  setTimeout(poll, 5000);
}
poll();
