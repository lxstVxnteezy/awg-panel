"use strict";
(() => {
  const down = document.getElementById("start");
  const up = document.getElementById("start-up");
  if (!down || !window.fetch || !window.ReadableStream) return;
  const fill = document.getElementById("fill");
  const status = document.getElementById("status");
  const STALL_MS = 20000;
  const fmt = (n) => n < 1048576 ? (n / 1024).toFixed(1) + " КБ" : (n / 1048576).toFixed(1) + " МБ";
  const rate = (bytes, ms) => (bytes * 8 / 1e6 / Math.max(ms / 1000, 0.001)).toFixed(1) + " Мбит/с";
  const buttons = [down, up].filter(Boolean);

  function begin(label) {
    buttons.forEach((b) => { b.disabled = true; });
    status.className = "";
    status.textContent = label;
    fill.style.width = "0";
  }
  function end(btn) {
    buttons.forEach((b) => { b.disabled = false; });
    btn.textContent = btn === up ? "Проверить отдачу ещё раз" : "Проверить загрузку ещё раз";
  }
  function show(got, total, start) {
    fill.style.width = (100 * got / total).toFixed(1) + "%";
    status.textContent = `${fmt(got)} из ${fmt(total)} · ${rate(got, performance.now() - start)}`;
  }

  // ---- download: the server sends, the page reads ----
  down.hidden = false;
  down.addEventListener("click", async () => {
    const mb = Number(down.dataset.mb);
    const total = mb * 1048576;
    begin("Идёт загрузка…");
    const ctrl = new AbortController();
    const start = performance.now();
    let got = 0, last = start, stalled = false;
    const watch = setInterval(() => {
      if (performance.now() - last > STALL_MS) { stalled = true; ctrl.abort(); }
    }, 1000);
    try {
      const res = await fetch("/test?mb=" + mb, { cache: "no-store", signal: ctrl.signal });
      if (!res.ok) throw new Error(await res.text());
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        got += value.length;
        last = performance.now();
        show(got, total, start);
      }
      const ms = performance.now() - start;
      if (got >= total) fill.style.width = "100%";
      status.className = got >= total ? "ok" : "bad";
      status.textContent = got >= total
        ? `Загрузка: дошло всё, ${mb} МБ за ${(ms / 1000).toFixed(1)} с, ${rate(got, ms)}`
        : `Загрузка: соединение закрылось на ${fmt(got)} из ${mb} МБ`;
    } catch (e) {
      status.className = "bad";
      const at = ((last - start) / 1000).toFixed(1);
      status.textContent = stalled
        ? `Загрузка встала на ${fmt(got)} (через ${at} с) и не продолжилась ${STALL_MS / 1000} с`
        : `Загрузка: ошибка на ${fmt(got)}: ${e.message || e}`;
    } finally {
      clearInterval(watch);
      end(down);
    }
  });

  // ---- upload: the page sends, the server counts ----
  if (!up || !window.XMLHttpRequest || !window.Blob || !window.crypto) return;
  up.hidden = false;

  // random data, so nothing on the way can compress it
  function payload(mb) {
    const chunk = new Uint8Array(1048576);
    for (let i = 0; i < chunk.length; i += 65536) crypto.getRandomValues(chunk.subarray(i, i + 65536));
    return new Blob(new Array(mb).fill(chunk), { type: "application/octet-stream" });
  }

  up.addEventListener("click", () => {
    const mb = Number(up.dataset.mb);
    const total = mb * 1048576;
    begin("Идёт отдача…");
    const xhr = new XMLHttpRequest();
    const start = performance.now();
    let sent = 0, last = start, stalled = false;
    const watch = setInterval(() => {
      if (performance.now() - last > STALL_MS) { stalled = true; xhr.abort(); }
    }, 1000);
    const finish = (cls, text) => {
      clearInterval(watch);
      status.className = cls;
      status.textContent = text;
      end(up);
    };
    xhr.upload.onprogress = (e) => {
      if (e.loaded > sent) { sent = e.loaded; last = performance.now(); }
      show(sent, total, start);
    };
    xhr.onload = () => {
      const ms = performance.now() - start;
      if (xhr.status === 200) {
        fill.style.width = "100%";
        finish("ok", `Отдача: дошло всё, ${mb} МБ за ${(ms / 1000).toFixed(1)} с, ${rate(total, ms)}`);
      } else {
        finish("bad", `Отдача: ${xhr.status} ${xhr.responseText || ""}`.trim());
      }
    };
    xhr.onerror = () => finish("bad", stalled
      ? `Отдача встала на ${fmt(sent)} (через ${((last - start) / 1000).toFixed(1)} с) и не продолжилась`
      : `Отдача: соединение оборвалось на ${fmt(sent)} из ${mb} МБ`);
    xhr.onabort = () => finish("bad", `Отдача встала на ${fmt(sent)} (через ${((last - start) / 1000).toFixed(1)} с) и не продолжилась ${STALL_MS / 1000} с`);
    xhr.open("POST", "/upload?mb=" + mb);
    xhr.send(payload(mb));
  });
})();
