const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");
const { test, expect, chromium } = require("@playwright/test");

let server;
let baseUrl;
let context;
let userDataDir;

test.beforeAll(async () => {
  const testPage = path.join(__dirname, "..", "test", "test-page.html");

  server = http.createServer((request, response) => {
    if (request.url !== "/" && request.url !== "/test-page.html") {
      response.writeHead(404);
      response.end("Not Found");
      return;
    }

    fs.readFile(testPage, (error, data) => {
      if (error) {
        response.writeHead(500);
        response.end("Unable to load test page");
        return;
      }

      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      response.end(data);
    });
  });

  await new Promise((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });

  const address = server.address();
  baseUrl = `http://127.0.0.1:${address.port}/test-page.html`;

  userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "scamiq-playwright-"));
  const extensionPath = path.join(__dirname, "..", "extension");

  context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless: true,
    args: [
      `--disable-extensions-except=${extensionPath}`,
      `--load-extension=${extensionPath}`,
    ],
  });
});

test.afterAll(async () => {
  if (context) {
    await context.close();
  }
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  if (userDataDir) {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("ScamIQ flags suspicious links and dismisses the warning", async () => {
  const page =
    context.pages()[0] ||
    (await context.newPage());

  await page.goto(baseUrl);

  const banner = page.locator(".scamiq-banner");
  await expect(banner).toBeVisible();
  await expect(banner).toContainText(/7\s+suspicious/i);

  await expect(page.locator(".scamiq-flagged")).toHaveCount(7);

  await expect(page.locator(".scamiq-level-badge")).toContainText("High");

  await page.locator(".scamiq-dismiss").click();
  await expect(banner).toHaveCount(0);
});
