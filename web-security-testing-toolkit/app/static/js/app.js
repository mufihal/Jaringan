"use strict";

document.querySelectorAll("time[datetime]").forEach((node) => { node.textContent = localTime(node.getAttribute("datetime")); });

const form = $("#scan-form");
if (form) {
  document.querySelectorAll("[data-fill]").forEach((button) => button.addEventListener("click", () => {
    form.elements.url.value = button.dataset.fill;
    if (!form.elements.authorized_by.value) form.elements.authorized_by.value = "Lab lokal milik sendiri";
  }));
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("[type=submit]");
    button.disabled = true;
    notify("");
    try {
      const { id } = await api("/api/scans", { method: "POST", json: {
        url: form.elements.url.value, authorized_by: form.elements.authorized_by.value, authorized: form.elements.authorized.checked,
      } });
      location.href = `/scans/${id}`;
    } catch (error) { notify(error.message); }
    finally { button.disabled = false; }
  });
}

const running = $("[data-running]");
if (running) {
  (async function poll() {
    try {
      const scan = await api(`/api/scans/${running.dataset.running}`);
      if (scan.status !== "running") return location.reload();
    } catch (error) { notify(error.message); }
    setTimeout(poll, 1000);
  })();
}

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  const code = button.closest("figure").querySelector("code");
  try {
    await navigator.clipboard.writeText(code.textContent);
    button.textContent = "Tersalin";
    setTimeout(() => { button.textContent = "Salin"; }, 2000);
  } catch {
    getSelection().selectAllChildren(code); // tanpa izin clipboard, teksnya dipilih agar bisa disalin manual
  }
});
