// Renders the app and tray icons from the logo SVG (run from the repository
// root with Playwright available: node tools/icons/render.js). Writes
// packaging/windows/icon.ico + appicon.png and cmd/wgclient/assets/*.
const fs = require("fs");
const { chromium } = require("playwright");

const shield = (dot) => `
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="100%" height="100%">
  <defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="#7c5cff"/><stop offset="0.6" stop-color="#5b8cff"/><stop offset="1" stop-color="#22d3ee"/>
  </linearGradient></defs>
  <path d="M16 2 4 6.5v8.6c0 7.3 5.1 13.3 12 14.9 6.9-1.6 12-7.6 12-14.9V6.5L16 2Z" fill="url(#lg)"/>
  <path d="M9.5 11.5 12.2 21l3.8-7 3.8 7 2.7-9.5" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
  ${dot ? `<circle cx="25" cy="25" r="6.2" fill="#0b1020"/><circle cx="25" cy="25" r="4.6" fill="${dot}"/>` : ""}
</svg>`;

// ICO with PNG images (Windows Vista and later).
function ico(images) {
  const head = Buffer.alloc(6 + 16 * images.length);
  head.writeUInt16LE(0, 0);
  head.writeUInt16LE(1, 2);
  head.writeUInt16LE(images.length, 4);
  let off = head.length;
  images.forEach(({ size, png }, i) => {
    const e = 6 + 16 * i;
    head.writeUInt8(size % 256, e);
    head.writeUInt8(size % 256, e + 1);
    head.writeUInt16LE(1, e + 4);
    head.writeUInt16LE(32, e + 6);
    head.writeUInt32LE(png.length, e + 8);
    head.writeUInt32LE(off, e + 12);
    off += png.length;
  });
  return Buffer.concat([head, ...images.map((x) => x.png)]);
}

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const render = async (svg, size) => {
    await page.setViewportSize({ width: size, height: size });
    await page.setContent(`<html><body style="margin:0;background:transparent">${svg}</body></html>`);
    return page.screenshot({ omitBackground: true });
  };
  const app = [];
  for (const size of [16, 20, 24, 32, 40, 48, 64, 128, 256]) app.push({ size, png: await render(shield(""), size) });
  fs.writeFileSync("packaging/windows/icon.ico", ico(app));
  fs.writeFileSync("packaging/windows/appicon.png", await render(shield(""), 512));
  fs.writeFileSync("cmd/wgclient/assets/app.png", app.find((x) => x.size === 256).png);
  const dots = { off: "#9aa3c0", on: "#34d399", busy: "#fbbf24", err: "#f87171" };
  for (const [name, color] of Object.entries(dots)) {
    const imgs = [];
    for (const size of [16, 20, 24, 32, 48]) imgs.push({ size, png: await render(shield(color), size) });
    fs.writeFileSync(`cmd/wgclient/assets/tray-${name}.ico`, ico(imgs));
  }
  await browser.close();
})();
