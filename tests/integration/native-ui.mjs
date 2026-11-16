// Real Windows Tauri/WebView2 + Rust/SQLite smoke test, no mocked IPC.
// Run only against a debug executable built with --features custom-protocol.
import { chromium, expect } from "@playwright/test";
import { spawn } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import path from "node:path";

const root = process.cwd();
await mkdir(path.join(root, ".local"), { recursive: true });
const data = await mkdtemp(path.join(root, ".local", "native-test-"));
const executable = path.join(root, "target", "debug", "tripath-desktop.exe");
const port = 19347;
const app = spawn(executable, [], {
  windowsHide: true,
  env: {
    ...process.env,
    TRIPATH_TEST_DATA_DIR: data,
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port} --remote-debugging-address=127.0.0.1`,
    WEBVIEW2_USER_DATA_FOLDER: path.join(data, "webview"),
  },
  stdio: ["ignore", "pipe", "pipe"],
});
let output = "";
app.stderr.on("data", (b) => {
  output += b.toString();
});
let browser;
try {
  for (let i = 0; i < 60; i++) {
    try {
      browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  if (!browser) throw new Error(`Native WebView unavailable: ${output}`);
  const context = browser.contexts()[0];
  let page;
  for (let i = 0; i < 30; i++) {
    page = context.pages().find((p) => p.url().includes("tauri.localhost"));
    if (page) break;
    await new Promise((r) => setTimeout(r, 300));
  }
  if (!page) throw new Error("Bundled native application page was not found");
  page.setDefaultTimeout(30000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.getByLabel(/^Username/).fill("native_alice");
  const passphrase = "native-test-only-unique-passphrase";
  await page.getByLabel("Passphrase", { exact: true }).fill(passphrase);
  await page.getByLabel("Confirm passphrase").fill(passphrase);
  await page.getByRole("button", { name: "Decline", exact: true }).click();
  await page.screenshot({
    path: path.join(data, "onboarding.png"),
    fullPage: true,
  });
  await page
    .getByRole("button", { name: "Create identity", exact: true })
    .click();
  await expect(
    page.getByText("Network unavailable", { exact: true }),
  ).toBeVisible({ timeout: 60000 });
  await page.getByRole("button", { name: "Account", exact: false }).click();
  const originalCard = JSON.parse(
    await page.getByLabel("Public contact card").inputValue(),
  );
  expect(originalCard.identity_id).toMatch(/^tp1:[a-f0-9]{64}$/);
  expect(originalCard).not.toHaveProperty("seed");
  await page.getByLabel("Claim or renew username").fill("native_alicia");
  await page.getByRole("button", { name: "Sign local claim" }).click();
  await expect(
    page.getByRole("heading", { name: "native_alicia" }),
  ).toBeVisible();
  await page.getByText("Previous usernames (1)", { exact: true }).click();
  await page.getByRole("button", { name: "Delete native_alice" }).click();
  await expect(
    page.getByText("Previous usernames (0)", { exact: true }),
  ).toBeVisible();
  const renamed = JSON.parse(
    await page.getByLabel("Public contact card").inputValue(),
  );
  expect(renamed.identity_id).toBe(originalCard.identity_id);

  const identity = generateKeyPairSync("ed25519");
  const device = generateKeyPairSync("ed25519");
  const hexPublic = (key) =>
    key.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const now = Math.floor(Date.now() / 1000);
  const card = {
    version: 1,
    identity_id: "tp1:" + hexPublic(identity.publicKey),
    device_key: hexPublic(device.publicKey),
    username: "native_bob",
    issued_at: now,
    expires_at: now + 2592000,
  };
  const transcript = `tripath:contact:v1\n${card.identity_id}\n${card.device_key}\n${card.username}\n${card.issued_at}\n${card.expires_at}`;
  card.signature = sign(
    null,
    Buffer.from(transcript),
    identity.privateKey,
  ).toString("hex");
  await page.getByRole("button", { name: "Contacts", exact: false }).click();
  await page.getByLabel("Signed contact card").fill(JSON.stringify(card));
  await page.getByRole("button", { name: "Add or update contact" }).click();
  await page.getByRole("button", { name: "Open drafts" }).click();
  const message = "native-secret-marker <script>alert(1)</script>";
  await page.getByLabel("Local draft", { exact: true }).fill(message);
  await page.getByRole("button", { name: "Save draft" }).click();
  await expect(page.getByText(message, { exact: true })).toBeVisible();
  await expect(
    page.getByText("Local draft · Not sent", { exact: true }),
  ).toBeVisible();
  await page.screenshot({ path: path.join(data, "desktop.png") });
  // Mobile viewport checks still exercise the real Rust-backed desktop renderer.
  const cdp = await context.newCDPSession(page);
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 390,
    height: 844,
    deviceScaleFactor: 1,
    mobile: true,
  });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBe(true);
  await page.screenshot({ path: path.join(data, "mobile.png") });
  await cdp.send("Emulation.clearDeviceMetricsOverride");

  await page.getByRole("button", { name: "Privacy", exact: false }).click();
  await page.getByLabel("Local history retention").focus();
  await page.getByLabel("Local history retention").press("Home");
  await expect(page.getByText("1 hour", { exact: true }).first()).toBeVisible();
  await page.getByRole("button", { name: "Lock vault", exact: true }).click();
  await page
    .getByLabel("Passphrase", { exact: true })
    .fill("wrong-passphrase-native");
  await page.getByRole("button", { name: "Unlock vault", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("authentication failed", {
    timeout: 60000,
  });
  await page.getByLabel("Passphrase", { exact: true }).fill(passphrase);
  await page.getByRole("button", { name: "Unlock vault", exact: true }).click();
  await expect(
    page.getByText("Network unavailable", { exact: true }),
  ).toBeVisible({ timeout: 60000 });
  await page
    .getByRole("button", { name: "Conversations", exact: false })
    .click();
  await page
    .getByRole("button", { name: /native_bob Presence unavailable/ })
    .click();
  await expect(page.getByText(message, { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Contacts", exact: false }).click();
  await page.getByRole("button", { name: "Block", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Unblock", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Open drafts" }).click();
  await expect(page.getByLabel("Local draft", { exact: true })).toBeDisabled();
  await page.getByRole("button", { name: "Lock vault", exact: true }).click();
  const db = await readFile(path.join(data, "vault.db"));
  for (const secret of [message, "native_alicia", "native_bob", passphrase])
    expect(db.includes(Buffer.from(secret))).toBe(false);
  expect(errors).toEqual([]);
  await writeFile(
    path.join(data, "result.json"),
    JSON.stringify(
      {
        passed: true,
        checks: [
          "native account creation",
          "signed identity card",
          "rename keeps stable ID",
          "delete private name history",
          "real signed contact import",
          "encrypted draft save",
          "escaped text",
          "desktop/mobile screenshots",
          "390px no overflow",
          "retention update",
          "wrong passphrase rejected",
          "lock/unlock persistence",
          "contact blocking",
          "plaintext absent from SQLite",
          "no renderer errors",
        ],
      },
      null,
      2,
    ),
  );
  console.log(`Native smoke PASS. Evidence: ${data}`);
} catch (error) {
  if (browser) {
    const page = browser.contexts()[0]?.pages()[0];
    if (page) {
      await page
        .screenshot({ path: path.join(data, "failure.png") })
        .catch(() => {});
      console.error((await page.locator("body").innerText()).slice(0, 6000));
    }
  }
  throw error;
} finally {
  if (browser) await browser.close();
  app.kill();
}
