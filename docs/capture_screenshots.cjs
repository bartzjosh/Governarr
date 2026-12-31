// Capture only the local fixture server. Never connect to production systems.
const { chromium } = require("playwright");
const path = require("node:path");
const fs = require("node:fs");
const base = "http://127.0.0.1:8799";
const output = path.join(__dirname, "screenshots");

(async () => {
  fs.mkdirSync(output, { recursive: true });
  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext({
      viewport: { width: 1440, height: 1000 },
      colorScheme: "dark",
      deviceScaleFactor: 1,
      serviceWorkers: "block",
    });
    await context.route("**/*", (route) => {
      if (route.request().url().startsWith(base + "/")) return route.continue();
      return route.abort();
    });
    const page = await context.newPage();
    for (const [name, location, ready] of [
      ["overview", "/", '[data-bind="current"]'],
      ["applications", "/#applications", "#app-cards .service-card"],
      ["login", "/login", "#username"],
    ]) {
      await page.goto(base + location, { waitUntil: "networkidle" });
      await page.locator(ready).first().waitFor({ state: "visible" });
      if (name !== "login") {
        await page.waitForFunction(() => document.querySelector('[data-bind="current"]')?.textContent === "4");
      }
      await page.screenshot({ path: path.join(output, name + ".png"), animations: "disabled" });
      console.log("Captured fictional preview: " + name);
    }
  } finally {
    await browser.close();
  }
})().catch((error) => { console.error(error.message); process.exitCode = 1; });
