// Takes screenshots of panel pages at several widths with headless Chrome
// over the DevTools protocol (no extra packages).
//
//   node test/screenshots.mjs <base-url> <session-cookie> <out-dir>
//
// e.g. node test/screenshots.mjs http://127.0.0.1:18443/demo/ abc123 shots
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [base, session, out] = process.argv.slice(2);
if (!base || !session || !out) {
  console.error("usage: node test/screenshots.mjs <base-url> <session-cookie> <out-dir>");
  process.exit(2);
}
const chrome = process.env.CHROME || "C:/Program Files/Google/Chrome/Application/chrome.exe";
const port = 9333;
const profile = mkdtempSync(join(tmpdir(), "awgp-shots-"));
mkdirSync(out, { recursive: true });

const proc = spawn(chrome, [
  "--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`,
  "--no-first-run", "--hide-scrollbars", "--force-prefers-reduced-motion=0", "about:blank",
], { stdio: "ignore" });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function target() {
  for (let i = 0; i < 50; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
      const page = list.find((t) => t.type === "page");
      if (page) return page.webSocketDebuggerUrl;
    } catch {}
    await sleep(200);
  }
  throw new Error("Chrome did not start");
}

const ws = new WebSocket(await target());
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let seq = 0;
const pending = new Map();
const waiters = [];
ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
  } else if (msg.method) {
    for (const w of waiters) if (w.method === msg.method) w.resolve(msg.params);
  }
});
const send = (method, params = {}) => new Promise((resolve, reject) => {
  const id = ++seq;
  pending.set(id, { resolve, reject });
  ws.send(JSON.stringify({ id, method, params }));
});
const once = (method) => new Promise((resolve) => {
  const w = { method, resolve: (p) => { waiters.splice(waiters.indexOf(w), 1); resolve(p); } };
  waiters.push(w);
});

const u = new URL(base);
await send("Page.enable");
await send("Network.enable");
await send("Network.setCookie", { name: "awgp_session", value: session, domain: u.hostname, path: u.pathname });

const pages = [["clients", ""], ["client", "clients/1"]];
const widths = [[1440, 1000], [768, 1024], [390, 844]];
for (const [name, path] of pages) {
  for (const [w, h] of widths) {
    await send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: 1, mobile: w < 600 });
    const loaded = once("Page.loadEventFired");
    await send("Page.navigate", { url: base + path });
    await loaded;
    await sleep(1500); // fonts, stars, entry animations
    const { cssContentSize } = await send("Page.getLayoutMetrics");
    const height = Math.ceil(Math.max(h, cssContentSize.height));
    const shot = await send("Page.captureScreenshot", {
      format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width: w, height, scale: 1 },
    });
    const file = join(out, `${name}-${w}.png`);
    writeFileSync(file, Buffer.from(shot.data, "base64"));
    console.log(file, `${w}x${height}`);
  }
}
ws.close();
proc.kill();
await sleep(500);
try { rmSync(profile, { recursive: true, force: true }); } catch {}
