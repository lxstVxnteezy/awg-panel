// One HTTP/3 session of real Chromium against the bench's Caddy: a fresh
// browser, so every session is a new QUIC connection (a new UDP flow).
//
//   node browse.js page|download|upload <caddy-ip> <spki-sha256-base64>
//
// Run it without proxy variables: the bench's traffic must go straight to
// the router. Prints the protocol Chromium used; anything but h3 fails.
const { chromium } = require("playwright");

const [work, ip, spki] = process.argv.slice(2);

(async () => {
  const browser = await chromium.launch({
    args: [
      "--origin-to-force-quic-on=bench.example:443",
      `--host-resolver-rules=MAP bench.example ${ip}`,
      `--ignore-certificate-errors-spki-list=${spki}`,
      "--no-proxy-server",
    ],
  });
  try {
    const page = await (await browser.newContext()).newPage();
    await page.goto("https://bench.example/page.html", { waitUntil: "load", timeout: 60000 });
    if (work === "download") {
      await page.evaluate(async () => (await (await fetch("/20m")).arrayBuffer()).byteLength);
    } else if (work === "upload") {
      await page.evaluate(async () => {
        const body = new Uint8Array(10 << 20);
        for (let i = 0; i < body.length; i += 65536) crypto.getRandomValues(body.subarray(i, i + 65536));
        return (await fetch("/upload", { method: "POST", body })).text();
      });
    }
    const protos = await page.evaluate(() =>
      [performance.getEntriesByType("navigation")[0], ...performance.getEntriesByType("resource")].map((e) => e.nextHopProtocol));
    const bad = protos.filter((p) => p !== "h3");
    if (bad.length) throw new Error("not HTTP/3: " + protos.join(","));
    console.log("h3", protos.length);
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
