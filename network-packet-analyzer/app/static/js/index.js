"use strict";

const STATUS = { processing: ["none", "Diproses"], done: ["", "Selesai"], partial: ["warn", "Sebagian"], failed: ["crit", "Gagal"] };
const form = $("#upload");

function sessionRow(s) {
  const [css, label] = STATUS[s.status];
  const remove = h("button", { class: "btn btn-sm btn-line", type: "button", disabled: s.status === "processing", "aria-label": `Hapus ${s.filename}` }, icon("trash-2"), "Hapus");
  remove.addEventListener("click", async () => {
    if (!remove.dataset.armed) { remove.dataset.armed = "1"; remove.setAttribute("aria-label", `Yakin hapus ${s.filename}?`); remove.replaceChildren("Yakin hapus?"); return; }
    try { await api(`/api/sessions/${s.id}`, { method: "DELETE" }); await refresh(); } catch (error) { notify(error.message); }
  });
  const read = s.status !== "failed";
  return h("tr", {},
    h("td", { class: "text-break" }, read ? h("a", { href: `/sessions/${s.id}` }, s.filename) : s.filename, s.message ? h("div", { class: "why" }, s.message) : null),
    h("td", {}, h("span", { class: `state ${css}` }, label)),
    h("td", { class: "text-end num" }, read ? number(s.packet_count) : "–"),
    h("td", { class: "text-end num optional" }, bytes(s.file_size)), h("td", { class: "num optional" }, localTime(s.created_at)),
    h("td", { class: "text-end" }, remove));
}

async function refresh() {
  const sessions = await api("/api/sessions");
  $("#sessions").replaceChildren(sessions.length ? h("div", { class: "table-responsive" }, h("table", { class: "table sessions" },
    h("thead", {}, h("tr", {}, h("th", {}, "File"), h("th", {}, "Status"), h("th", { class: "text-end" }, "Paket"), h("th", { class: "text-end optional" }, "Ukuran"), h("th", { class: "optional" }, "Dianalisis"), h("th", {}, h("span", { class: "visually-hidden" }, "Tindakan")))),
    h("tbody", {}, sessions.map(sessionRow))))
    : h("p", { class: "empty" }, "Belum ada sesi. Hasil analisis file pertama Anda muncul di sini."));
  if (sessions.some((s) => s.status === "processing")) setTimeout(() => refresh().catch((e) => notify(e.message)), 1500);
}

async function open(request) {
  notify("");
  document.querySelectorAll("#upload button, #sample").forEach((b) => { b.disabled = true; });
  try { location.href = `/sessions/${(await request()).id}`; }
  catch (error) { notify(error.message); }
  finally { document.querySelectorAll("#upload button, #sample").forEach((b) => { b.disabled = false; }); }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!$("#file").files.length) return notify("Pilih file capture terlebih dahulu.");
  open(() => api("/api/sessions", { method: "POST", form: new FormData(form) }));
});
$("#sample").addEventListener("click", () => open(() => api("/api/sessions/sample", { method: "POST" })));
for (const type of ["dragover", "dragleave", "drop"]) {
  form.addEventListener(type, (event) => {
    event.preventDefault();
    form.classList.toggle("over", type === "dragover");
    if (type === "drop" && event.dataTransfer.files.length) $("#file").files = event.dataTransfer.files;
  });
}
refresh().catch((error) => notify(error.message));
