"use strict";

const base = `/api/sessions/${$("#session").dataset.id}`;
const filters = $("#filters");
const COLUMNS = [["number", "No."], ["timestamp", "Detik"], ["src_ip", "Sumber"], ["dst_ip", "Tujuan"], ["protocol", "Protokol"], ["length", "Panjang"], [null, "Info"]];
const CHIPS = { protocol: "Protokol", ip: "IP", src_ip: "Sumber", dst_ip: "Tujuan", port: "Port", time_from: "Mulai detik", time_to: "Sampai detik" };
const state = { page: 1, pages: 1, sort: "number", direction: "asc", start: 0, selected: null };
const TRANSPORTS = ["TCP", "UDP"];
const PER_PAGE = 100;
const wide = matchMedia("(min-width: 1200px)");
let latest = 0;
let latestDetail = 0;
let stats = null;
let chart = null;

/* Keluarga protokol dibedakan dengan warna, seperti pewarnaan baris di Wireshark. */
const FAMILIES = [["web", "Web (HTTP, TLS, QUIC)"], ["service", "Layanan (DNS, SSH, NTP, dan lainnya)"], ["control", "Kontrol (ICMP, ARP)"], ["plain", "TCP dan UDP lain"]];
function family(protocol) {
  if (["HTTP", "TLS", "QUIC"].includes(protocol)) return "web";
  if (/^(ICMP|ARP|IGMP|STP|LLDP)/.test(protocol)) return "control";
  return TRANSPORTS.includes(protocol) ? "plain" : "service";
}
const current = () => Object.fromEntries([...new FormData(filters)].map(([key, value]) => [key, value.trim()]).filter(([, value]) => value));

function setFilter(values) {
  for (const [key, value] of Object.entries(values)) filters.elements[key].value = value;
  apply();
}
const apply = () => { state.page = 1; loadPackets().catch((error) => notify(error.message)); };

/* Baris saringan: klik untuk menyaring, klik lagi untuk melepas. */
function facet(target, items) {
  const active = current();
  const max = Math.max(...items.map((item) => item.value));
  $(target).replaceChildren(items.length ? h("ul", { class: "bars" }, items.map((item) => {
    const fill = h("span", { class: "fill" });
    fill.style.width = `${(100 * item.value) / max}%`;
    const pressed = active[item.key] === String(item.filter);
    return h("li", {}, h("button", { type: "button", "aria-pressed": String(pressed), "data-facet": `${item.key}-${item.filter}`, onclick: () => setFilter({ [item.key]: pressed ? "" : item.filter }) },
      h("span", { class: `text-break ${item.css || ""}` }, item.label), h("span", { class: "num muted" }, item.note), h("span", { class: "track" }, fill)));
  })) : h("p", { class: "muted m-0 px-2" }, "Tidak ada data."));
}

function renderFacets() {
  const focused = document.activeElement && document.activeElement.dataset.facet;
  facet("#protocols", stats.protocols.map((p) => ({ key: "protocol", filter: TRANSPORTS.includes(p.protocol) ? `=${p.protocol}` : p.protocol, label: p.protocol, css: `fam ${family(p.protocol)}`, value: p.packet_count, note: number(p.packet_count) })));
  facet("#ips", stats.top_ips.map((p) => ({ key: "ip", filter: p.ip, label: p.ip, value: p.bytes, note: bytes(p.bytes) })));
  facet("#ports", stats.top_ports.map((p) => ({ key: "port", filter: p.port, label: `${p.port}/${p.transport}`, value: p.packets, note: number(p.packets) })));
  if (focused) { const again = document.querySelector(`[data-facet="${CSS.escape(focused)}"]`); if (again) again.focus(); }
}

function renderChips() {
  const active = Object.entries(current());
  $("#chips").replaceChildren(...active.map(([key, value]) => h("button", { class: "chip num", type: "button", "aria-label": `Lepas filter ${CHIPS[key]} ${value}`, onclick: () => setFilter({ [key]: "" }) },
    `${CHIPS[key]}: ${value.startsWith("=") ? `${value.slice(1)} saja` : value}`, icon("x"))),
  ...(active.length > 1 ? [h("button", { class: "chip clear", type: "button", onclick: () => { filters.reset(); apply(); } }, "Hapus semua filter")] : []));
}

function drawTimeline() {
  const { bucket_seconds: width, timeline } = stats;
  const { time_from: from, time_to: to } = current();
  const inside = (offset) => (!from || offset >= Number(from) - 1e-9) && (!to || offset < Number(to) - 1e-9);
  $("#bucket").textContent = `${number(width, 6)} detik`;
  const used = FAMILIES.filter(([key]) => stats.protocols.some((p) => family(p.protocol) === key));
  $("#legend").replaceChildren(...used.map(([key, label]) => h("li", { class: `fam ${key}` }, label)));
  if (chart) chart.destroy();
  chart = new Chart($("#timeline"), {
    type: "bar",
    data: {
      labels: timeline.map((b) => number(b.offset, 3)),
      datasets: used.map(([key, label]) => ({
        label, data: timeline.map((b) => Object.entries(b.protocols).reduce((sum, [name, count]) => sum + (family(name) === key ? count : 0), 0)),
        backgroundColor: timeline.map((b) => css(`--${key}`) + (inside(b.offset) ? "" : "40")), categoryPercentage: 1, barPercentage: 0.88, maxBarThickness: 40,
      })),
    },
    options: {
      interaction: { mode: "index", intersect: false },
      onClick: (_, items) => {
        if (!items.length) return;
        const start = timeline[items[0].index].offset;
        const same = from === String(start);
        setFilter({ time_from: same ? "" : start, time_to: same ? "" : Number((start + width).toFixed(6)) });
      },
      plugins: { tooltip: { filter: (item) => item.parsed.y > 0, callbacks: { title: (i) => (i.length ? `Detik ${i[0].label}` : ""), label: (i) => `${number(i.parsed.y)} ${i.dataset.label}`, footer: (i) => (i.length ? `${number(timeline[i[0].dataIndex].packets)} paket, ${bytes(timeline[i[0].dataIndex].bytes)}. Klik untuk menyaring` : "") } } },
      scales: {
        x: { stacked: true, grid: { display: false }, border: { display: false }, ticks: { maxTicksLimit: 14, maxRotation: 0 } },
        y: { stacked: true, beginAtZero: true, border: { display: false }, grid: { color: css("--line") }, ticks: { precision: 0, maxTicksLimit: 4 } },
      },
    },
  });
}

function renderSession(session) {
  const rate = stats.duration ? `, ${number(session.packet_count / stats.duration, 1)} paket per detik` : "";
  $("#summary").textContent = `${number(session.packet_count)} paket, ${bytes(session.total_bytes)}, ${number(stats.duration, 1)} detik${rate}. Dimulai ${localTime(session.started_at * 1000)}.`;
  if (session.message) notify(session.message, "warning");
  $("#indicators").replaceChildren(...stats.indicators.map((i) => h("div", { class: "alert alert-danger indicator" },
    h("span", {}, icon("triangle-alert"), h("strong", {}, " Pola mirip port scan. "), `${i.src_ip} mencoba membuka ${i.ports} port berbeda di ${i.dst_ip}. Ini indikasi, bukan bukti serangan.`),
    h("button", { class: "btn btn-sm btn-line", type: "button", onclick: () => { filters.reset(); setFilter({ src_ip: i.src_ip, dst_ip: i.dst_ip }); } }, "Lihat paketnya"))));
  const names = stats.protocols.map((p) => p.protocol).filter((name) => !TRANSPORTS.includes(name));
  filters.elements.protocol.append(...TRANSPORTS.flatMap((name) => [h("option", { value: name }, `${name} dan turunannya`), h("option", { value: `=${name}` }, `${name} saja`)]), ...names.map((name) => h("option", { value: name }, name)));
}

const endpoint = (ip, port, mac) => (ip ? (port === null ? ip : ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`) : mac || "–");

function renderHeads() {
  $("#heads").replaceChildren(...COLUMNS.map(([key, label]) => {
    if (!key) return h("th", {}, label);
    const active = state.sort === key;
    const arrow = active ? (state.direction === "asc" ? " ▲" : " ▼") : "";
    return h("th", { class: key === "length" ? "text-end" : "", "aria-sort": active ? (state.direction === "asc" ? "ascending" : "descending") : null },
      h("button", { class: "sort", type: "button", onclick: () => { state.direction = active && state.direction === "asc" ? "desc" : "asc"; state.sort = key; apply(); } }, label + arrow));
  }));
}

function markSelected() {
  document.querySelectorAll("#rows tr").forEach((row) => row.setAttribute("aria-selected", String(row.dataset.number === String(state.selected))));
}

async function loadPackets() {
  const request = ++latest;
  const active = current();
  const data = await api(`${base}/packets?${new URLSearchParams({ page: state.page, per_page: PER_PAGE, sort: state.sort, direction: state.direction, ...active })}`);
  if (request !== latest) return; // jawaban lama yang datang terlambat
  notify("");
  Object.assign(state, { page: data.page, pages: data.pages });
  renderHeads();
  renderChips();
  renderFacets();
  drawTimeline();
  $("#count").textContent = Object.keys(active).length ? `${number(data.total)} paket cocok, ${bytes(data.bytes)}` : "";
  $("#rows").replaceChildren(...(data.packets.length ? data.packets.map((p) => h("tr", { "data-number": p.number, onclick: (event) => { event.currentTarget.querySelector("button").focus({ preventScroll: true }); showDetail(p.number); } },
    h("td", {}, h("button", { type: "button", "aria-label": `Detail paket ${p.number}` }, String(p.number))),
    h("td", {}, (p.timestamp - state.start).toFixed(6)),
    h("td", {}, endpoint(p.src_ip, p.src_port, p.src_mac)), h("td", {}, endpoint(p.dst_ip, p.dst_port, p.dst_mac)),
    h("td", {}, h("span", { class: `fam ${family(p.protocol)}` }, p.protocol)), h("td", { class: "text-end" }, String(p.length)), h("td", { title: p.info }, p.info)))
    : [h("tr", {}, h("td", { colspan: 7, class: "muted" }, "Tidak ada paket yang cocok. Lepas salah satu filter."))]));
  markSelected();
  $("#scroll").scrollTop = 0;
  $("#page").textContent = `Halaman ${data.page} dari ${data.pages}`;
  $("#prev").disabled = data.page <= 1;
  $("#next").disabled = data.page >= data.pages;
  $("#export-csv").href = `${base}/export.csv?${new URLSearchParams(active)}`;
  $("#export-json").href = `${base}/export.json?${new URLSearchParams(active)}`;
}

async function showDetail(packetNumber) {
  const request = ++latestDetail;
  state.selected = packetNumber;
  markSelected();
  try {
    const p = await api(`${base}/packets/${packetNumber}`);
    if (request !== latestDetail) return;
    $("#detail-title").textContent = `Paket ${p.number}`;
    let inner = null;
    for (const layer of p.details.slice().reverse()) {
      inner = h("section", { class: "layer" }, h("h3", {}, layer.name),
        h("dl", { class: "num" }, Object.entries(layer.fields).filter(([, v]) => v !== null).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v === true ? "ya" : v === false ? "tidak" : String(v))])), inner);
    }
    $("#detail-body").replaceChildren(h("p", { class: "m-0" }, h("span", { class: `fam ${family(p.protocol)}` }, p.protocol), `, ${p.length} byte, ${localTime(p.timestamp * 1000)}`), inner || "");
    $("#detail-body").scrollTop = 0;
    $("#detail").hidden = false;
    $("#work").classList.add("open");
  } catch (error) { notify(error.message); }
}

function closeDetail() {
  if ($("#detail").hidden) return;
  latestDetail += 1;
  const row = document.querySelector('#rows tr[aria-selected="true"] button');
  $("#detail").hidden = true;
  $("#work").classList.remove("open");
  state.selected = null;
  markSelected();
  if (row) row.focus();
}

filters.addEventListener("submit", (event) => { event.preventDefault(); apply(); });
filters.elements.protocol.addEventListener("change", apply);
$("#more").addEventListener("click", (event) => {
  const box = $("#advanced");
  box.hidden = !box.hidden;
  event.currentTarget.setAttribute("aria-expanded", String(!box.hidden));
});
$("#prev").addEventListener("click", () => { state.page -= 1; loadPackets().catch((e) => notify(e.message)); });
$("#next").addEventListener("click", () => { state.page += 1; loadPackets().catch((e) => notify(e.message)); });
$("#close").addEventListener("click", closeDetail);
document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeDetail(); });
/* Panah atas dan bawah memindahkan pilihan, seperti daftar paket di Wireshark. */
$("#rows").addEventListener("keydown", (event) => {
  const step = { ArrowDown: "nextElementSibling", ArrowUp: "previousElementSibling" }[event.key];
  const row = step && event.target.closest("tr")[step];
  if (!row) return;
  event.preventDefault();
  row.querySelector("button").focus({ preventScroll: true });
  row.scrollIntoView({ block: "nearest" });
  showDetail(Number(row.dataset.number));
});
document.addEventListener("themechange", () => stats && drawTimeline());
const placeFacets = () => { $("#facets").open = wide.matches; };
wide.addEventListener("change", placeFacets);
placeFacets();

(async function start() {
  try {
    const session = await api(base);
    if (session.status === "processing" || session.status === "failed") {
      $("#pending").hidden = false;
      $("#pending").textContent = session.status === "failed" ? session.message : `Membaca paket… ${number(session.packet_count)} sejauh ini.`;
      if (session.status === "processing") setTimeout(start, 1000);
      return;
    }
    $("#pending").hidden = true;
    state.start = session.started_at;
    stats = await api(`${base}/statistics`);
    $("#results").hidden = $("#exports").hidden = false;
    await loadPackets();
    renderSession(session);
  } catch (error) { notify(error.message); }
})();
