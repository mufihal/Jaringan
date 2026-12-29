"use strict";

const hostId = $("#host").dataset.id;
const threshold = Number($("#host").dataset.threshold) || null;
const enabled = $("#host").dataset.enabled === "1";
let range = "24h";
let latest = null;
const charts = {};

const tick = (t) => new Date(t * 1000).toLocaleString("id-ID", range === "7d" ? { day: "numeric", month: "short", hour: "2-digit" } : { hour: "2-digit", minute: "2-digit" });

/* Sisipkan bucket kosong agar jeda pemantauan tampak sebagai celah, bukan garis lurus.
   Bucket yang lebih rapat daripada interval host tidak dianggap jeda. */
function withGaps(points, bucket) {
  const steps = points.slice(1).map((p, i) => p.t - points[i].t).sort((a, b) => a - b);
  const usual = Math.max(bucket, steps[Math.floor(steps.length / 2)] || bucket);
  const out = [];
  for (const point of points) {
    const previous = out[out.length - 1];
    if (previous) for (let t = previous.t + usual; t < point.t - usual / 2; t += usual) out.push({ t, latency_ms: null, packet_loss: null });
    out.push(point);
  }
  return out;
}

/* Pita merah di belakang garis menandai waktu host offline, garis putus-putus menandai ambang latency. */
const context = {
  id: "context",
  beforeDatasetsDraw(chart, _, { points = [], threshold }) {
    const { ctx, chartArea: area, scales: { x, y } } = chart;
    ctx.save();
    ctx.fillStyle = css("--bad");
    ctx.globalAlpha = 0.16;
    const step = points.length > 1 ? x.getPixelForValue(1) - x.getPixelForValue(0) : area.width;
    points.forEach((point, i) => {
      if (point.uptime !== 0) return;
      const left = Math.max(area.left, x.getPixelForValue(i) - step / 2);
      ctx.fillRect(left, area.top, Math.min(area.right, x.getPixelForValue(i) + step / 2) - left, area.height);
    });
    ctx.globalAlpha = 1;
    if (threshold && threshold <= y.max) {
      const level = y.getPixelForValue(threshold);
      ctx.strokeStyle = ctx.fillStyle = css("--warn");
      ctx.setLineDash([5, 4]);
      ctx.beginPath(); ctx.moveTo(area.left, level); ctx.lineTo(area.right, level); ctx.stroke();
      ctx.font = "500 12px Inter, sans-serif";
      ctx.textAlign = "right";
      ctx.fillText(`Ambang ${number(threshold)} ms`, area.right, level - 6);
    }
    ctx.restore();
  },
};

function draw(id, type, points, key, dataset, y) {
  const show = key === "latency_ms" ? ms : percent;
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart($(`#${id}`), {
    type,
    data: { labels: points.map((p) => tick(p.t)), datasets: [{ data: points.map((p) => p[key]), ...dataset }] },
    plugins: [context],
    options: {
      layout: { padding: { top: 6, right: 8 } },
      interaction: { mode: "index", intersect: false },
      plugins: { context: { points, threshold: key === "latency_ms" ? threshold : null }, tooltip: { displayColors: false, callbacks: { label: (item) => show(item.parsed.y) } } },
      scales: {
        x: { offset: true, grid: { display: false }, border: { display: false }, ticks: { maxTicksLimit: 8, maxRotation: 0 } },
        // Lebar sumbu disamakan supaya waktu di kedua grafik sejajar.
        y: { beginAtZero: true, grid: { color: css("--line") }, border: { display: false }, ticks: { maxTicksLimit: 5 }, afterFit: (scale) => { scale.width = 44; }, ...y },
      },
    },
  });
}

function renderNow() {
  const { last, offline_since: since } = latest;
  const [css, label] = !enabled ? ["none", "Dijeda"] : !last || last.status === "unknown" ? ["none", "Tidak diketahui"] : last.status === "offline" ? ["crit", `Offline selama ${downFor(since)}`] : threshold && last.latency_ms > threshold ? ["warn", `Lambat, ${ms(last.latency_ms)}`] : ["", `Online, ${ms(last.latency_ms)}`];
  $("#now").replaceChildren(h("span", { class: `state ${css}` }, label));
}

function render() {
  const t = latest.totals;
  renderNow();
  $("#stats").replaceChildren(...pairs([["Uptime", percent(t.uptime)], ["Packet loss", percent(t.packet_loss)], ["Latency rata-rata", ms(t.avg_latency)], ["Terendah", ms(t.min_latency)], ["Tertinggi", ms(t.max_latency)]]));
  const points = withGaps(latest.points, latest.bucket_seconds);
  draw("latency", "line", points, "latency_ms", { borderColor: css("--ink"), borderWidth: 2, tension: 0.2, clip: 8, pointRadius: points.length < 3 ? 4 : 0, pointHoverRadius: 4, pointBackgroundColor: css("--ink") });
  draw("loss", "bar", points, "packet_loss", { backgroundColor: css("--bad"), borderRadius: 2, maxBarThickness: 12 }, { max: 100, ticks: { stepSize: 50 } });
  $("#points").replaceChildren(...latest.points.slice().reverse().map((p) => h("tr", {}, h("td", {}, localTime(p.t * 1000)),
    ...[p.latency_ms, p.packet_loss, p.uptime, p.checks].map((v) => h("td", { class: "text-end" }, number(v, decimals(v)))))));
  $("#alerts").replaceChildren(eventList(latest.alerts, refresh));
}

async function refresh() {
  const asked = range;
  const answer = await api(`/api/hosts/${hostId}/history?range=${asked}`);
  if (asked !== range) return; // jawaban lama yang datang terlambat
  latest = answer;
  render();
}

document.addEventListener("themechange", () => latest && render());
document.querySelectorAll("[data-range]").forEach((button) => button.addEventListener("click", () => {
  document.querySelectorAll("[data-range]").forEach((other) => other.setAttribute("aria-pressed", String(other === button)));
  range = button.dataset.range;
  refresh().catch((error) => notify(error.message));
}));

$("#check").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await api(`/api/hosts/${hostId}/check`, { method: "POST" });
    notify("Pemeriksaan berjalan. Hasilnya muncul dalam beberapa detik.", "info");
    setTimeout(() => refresh().then(() => notify("")).catch((e) => notify(e.message)), 6000);
  } catch (error) { notify(error.message); }
  finally { button.disabled = false; }
});

(async function poll() {
  try { await refresh(); } catch (error) { notify(error.message); }
  setTimeout(poll, 30000);
})();
