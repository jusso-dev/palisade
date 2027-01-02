#!/usr/bin/env node
/**
 * Palisade End-to-End User-Journey Suite (Headless Chrome CDP + REST API).
 *
 * Zero external npm dependencies (uses Node.js built-in fetch + WebSocket and
 * Google Chrome / Chromium via Chrome DevTools Protocol).
 *
 * Covers:
 *   1. Unauthenticated redirects, strict CSP & security headers, login screen
 *   2. Real browser CSRF-protected form login -> Dashboard & static assets
 *   3. Fleet / Computers view + Groups & Assignment Rules REST API
 *   4. Policies view + Policy Lifecycle, Static Lint, Simulation & GitOps API
 *   5. Files view + Hash Lookup, Fleet Inventory & REST Coverage Matrix API
 *   6. Osquery Live Companion view + Nodes & Saved Queries API
 *   7. Events & PQL Search view + PQL API + Admin Audit Hash-Chain Verification
 *   8. Approvals view + Elevation (JIT, Offline C/R, Discovery, Audit) & Self-Service API
 *   9. Reports Suite: Executive Summary, Essential Eight Posture, Readiness, Agent Health
 *  10. Settings, Messages, Branding + SIEM, OTLP, Webhooks, Alerting, ITSM, Dev Mode, Signing CA, Dev Exceptions
 *  11. Every link reachable from the console opens (no dead links)
 *  12. Filter bar, grouping, bad-query message and global search in the browser
 *  13. No sideways page scroll on a phone or small laptop; short table values stay on one line
 *  14. (--write-journeys) Approve a request; create, edit, publish and deploy a policy; revoke an exception
 *  15. Browser Logout & Session Revocation Verification
 *
 * Environment variables (never logged or written to reports):
 *   PALISADE_E2E_BASE_URL   Target server URL (overridable by --base-url)
 *   PALISADE_E2E_USERNAME   Console login username (overridable by --username)
 *   PALISADE_E2E_PASSWORD   Console login password
 *   PALISADE_E2E_TOKEN      Optional bearer token (or --token-file <path>)
 *   CHROME_BIN              Optional path to Chrome/Chromium binary
 */

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve as resolvePath } from "node:path";
import { pathToFileURL } from "node:url";

function parseArgs(argv) {
  const opts = {
    baseUrl: process.env.PALISADE_E2E_BASE_URL || "",
    username: process.env.PALISADE_E2E_USERNAME || "e2e-admin",
    password: process.env.PALISADE_E2E_PASSWORD || "",
    token: process.env.PALISADE_E2E_TOKEN || "",
    tokenFile: "",
    screenshotsDir: "",
    reportJson: "",
    readOnly: false,
    writeJourneys: false,
    viewportWidth: 1440,
    viewportHeight: 900,
    fullPage: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--base-url") opts.baseUrl = argv[++i] || "";
    else if (arg === "--username") opts.username = argv[++i] || "";
    else if (arg === "--token-file") opts.tokenFile = argv[++i] || "";
    else if (arg === "--screenshots-dir") opts.screenshotsDir = argv[++i] || "";
    else if (arg === "--report-json") opts.reportJson = argv[++i] || "";
    else if (arg === "--read-only") opts.readOnly = true;
    else if (arg === "--write-journeys") opts.writeJourneys = true;
    else if (arg === "--full-page") opts.fullPage = true;
    else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node tools/e2e/user_journeys.mjs --base-url <url> [--username <user>] " +
          "[--token-file <path>] [--screenshots-dir <dir>] [--report-json <path>] [--read-only] " +
          "[--write-journeys]\n\n--write-journeys approves requests, publishes and deploys a policy, and revokes an " +
          "exception.\nUse it only against a disposable server.",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (opts.tokenFile && !opts.token) {
    opts.token = readFileSync(opts.tokenFile, "utf8").trim();
  }
  opts.baseUrl = opts.baseUrl.replace(/\/+$/, "");
  if (!opts.baseUrl) {
    throw new Error("--base-url or PALISADE_E2E_BASE_URL is required");
  }
  if (!opts.password) {
    throw new Error("PALISADE_E2E_PASSWORD environment variable is required");
  }
  return opts;
}

function findChromeBinary() {
  const candidates = [
    process.env.CHROME_BIN,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter(Boolean);
  for (const bin of candidates) {
    try {
      readFileSync(bin, { flag: "r" });
      return bin;
    } catch {
      // keep trying
    }
  }
  throw new Error(
    "Could not locate Chrome/Chromium binary. Set CHROME_BIN to the browser executable.",
  );
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
  }

  async connect() {
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;
      ws.addEventListener("open", () => resolve());
      ws.addEventListener("error", (err) => reject(err));
      ws.addEventListener("message", (evt) => {
        const msg = JSON.parse(String(evt.data));
        if (msg.id) {
          const entry = this.pending.get(msg.id);
          if (entry) {
            this.pending.delete(msg.id);
            if (msg.error) {
              entry.reject(new Error(`CDP ${entry.method}: ${msg.error.message}`));
            } else {
              entry.resolve(msg.result);
            }
          }
        } else if (msg.method) {
          const handlers = this.listeners.get(msg.method) || [];
          for (const fn of handlers) fn(msg.params || {});
        }
      });
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout waiting for ${method}`));
      }, 20_000);
      this.pending.set(id, {
        method,
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  close() {
    if (this.ws && this.ws.readyState <= 1) {
      this.ws.close();
    }
  }
}

const TRANSIENT_RM_ERROR_CODES = new Set(["ENOTEMPTY", "EBUSY", "EPERM"]);

export function buildBrowserArgs(opts, userDataDir) {
  return [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-extensions",
    "--disable-component-extensions-with-background-pages",
    "--disable-default-apps",
    "--disable-sync",
    "--disable-background-networking",
    "--ignore-certificate-errors",
    `--window-size=${opts.viewportWidth},${opts.viewportHeight}`,
    `--user-data-dir=${userDataDir}`,
    "--remote-debugging-port=0",
    "about:blank",
  ];
}

export async function removeProfileDirWithRetry(
  dir,
  {
    removeFn = (target) => rmSync(target, { recursive: true, force: true }),
    maxAttempts = 12,
    initialDelayMs = 50,
    maxDelayMs = 300,
    sleepFn = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  } = {},
) {
  let delayMs = initialDelayMs;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      removeFn(dir);
      return;
    } catch (err) {
      const code = err && typeof err === "object" ? err.code : undefined;
      if (!TRANSIENT_RM_ERROR_CODES.has(code) || attempt === maxAttempts) {
        throw err;
      }
      await sleepFn(delayMs);
      delayMs = Math.min(delayMs * 2, maxDelayMs);
    }
  }
}

export async function waitForExitOrKill(
  proc,
  exitPromise,
  {
    gracefulWaitMs = 2_000,
    termWaitMs = 2_000,
    killWaitMs = 2_000,
    isExited = () => proc.exitCode !== null || proc.signalCode !== null,
    sleepFn = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  } = {},
) {
  const wait = (ms) => Promise.race([exitPromise, sleepFn(ms)]);
  if (!isExited() && gracefulWaitMs > 0) {
    await wait(gracefulWaitMs);
  }
  if (!isExited()) {
    try {
      proc.kill("SIGTERM");
    } catch {
      // Process may have exited between the check and signal delivery.
    }
    await wait(termWaitMs);
  }
  if (!isExited()) {
    try {
      proc.kill("SIGKILL");
    } catch {
      // Process may have exited between the check and signal delivery.
    }
    await wait(killWaitMs);
  }
}

export async function launchBrowser(opts) {
  const chromeBin = findChromeBinary();
  const userDataDir = mkdtempSync(join(tmpdir(), "palisade-e2e-chrome-"));
  const args = buildBrowserArgs(opts, userDataDir);
  const proc = spawn(chromeBin, args, { stdio: ["ignore", "pipe", "pipe"] });
  let exited = false;
  const exitPromise = new Promise((resolve) => {
    proc.once("exit", () => {
      exited = true;
      resolve();
    });
  });

  let cdp = null;

  async function terminateChrome() {
    if (cdp && !exited) {
      try {
        await Promise.race([
          cdp.send("Browser.close"),
          new Promise((r) => setTimeout(r, 1_500)),
        ]);
      } catch {
        // Fall through to process signalling if CDP is already closed.
      }
    }
    if (cdp) {
      cdp.close();
      cdp = null;
    }
    await waitForExitOrKill(proc, exitPromise, {
      gracefulWaitMs: 2_000,
      termWaitMs: 2_000,
      killWaitMs: 2_000,
      isExited: () => exited,
    });
    await removeProfileDirWithRetry(userDataDir);
  }

  try {
    let stderrBuf = "";
    const wsEndpoint = await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        reject(new Error(`Timed out starting Chrome. stderr: ${stderrBuf.slice(-400)}`));
      }, 15_000);
      proc.stderr.on("data", (chunk) => {
        stderrBuf += chunk.toString("utf8");
        const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) {
          clearTimeout(timeout);
          resolve(m[1]);
        }
      });
      proc.once("exit", (code) => {
        clearTimeout(timeout);
        reject(new Error(`Chrome exited early (${code}). stderr: ${stderrBuf.slice(-400)}`));
      });
    });

    const debugBase = wsEndpoint.replace(/^ws:/, "http:").replace(/\/devtools\/.*$/, "");
    const targetsResp = await fetch(`${debugBase}/json/list`);
    const targets = await targetsResp.json();
    const pageTarget = targets.find((t) => t.type === "page") || targets[0];
    if (!pageTarget || !pageTarget.webSocketDebuggerUrl) {
      throw new Error("Could not find Chrome page debugging target");
    }

    cdp = new CdpClient(pageTarget.webSocketDebuggerUrl);
    await cdp.connect();
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Log.enable");
    await cdp.send("Network.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: opts.viewportWidth,
      height: opts.viewportHeight,
      deviceScaleFactor: 2,
      mobile: false,
    });
  } catch (err) {
    await terminateChrome();
    throw err;
  }

  return {
    cdp,
    userDataDir,
    async close() {
      await terminateChrome();
    },
  };
}

function waitForLoad(cdp, timeoutMs = 15_000) {
  let done = false;
  let timer = null;
  let handler = null;
  const cleanup = () => {
    if (timer) clearTimeout(timer);
    if (handler) {
      const list = cdp.listeners.get("Page.loadEventFired") || [];
      const idx = list.indexOf(handler);
      if (idx >= 0) list.splice(idx, 1);
    }
  };
  const promise = new Promise((resolve, reject) => {
    handler = () => {
      if (done) return;
      done = true;
      cleanup();
      resolve();
    };
    timer = setTimeout(() => {
      if (done) return;
      done = true;
      cleanup();
      reject(new Error("Timed out waiting for page load"));
    }, timeoutMs);
    cdp.on("Page.loadEventFired", handler);
  });
  // Prevent unhandledRejection if navigation itself fails before promise is awaited.
  promise.catch(() => {});
  return { promise, cancel: cleanup };
}

async function evalJs(cdp, expression) {
  const res = await cdp.send("Runtime.evaluate", {
    expression,
    returnByValue: true,
    awaitPromise: true,
  });
  if (res.exceptionDetails) {
    throw new Error(
      `Browser JS evaluation error: ${res.exceptionDetails.text || JSON.stringify(res.exceptionDetails)}`,
    );
  }
  return res.result ? res.result.value : undefined;
}

async function navigateAndCheck(cdp, telemetry, url, opts, screenshotName) {
  telemetry.resetPage();
  const load = waitForLoad(cdp);
  try {
    const nav = await cdp.send("Page.navigate", { url });
    if (nav && nav.errorText) {
      throw new Error(`Navigation error for ${url}: ${nav.errorText}`);
    }
    await load.promise;
  } finally {
    load.cancel();
  }
  // Let layout/fonts settle briefly.
  await new Promise((r) => setTimeout(r, 250));

  const info = await evalJs(
    cdp,
    `(() => ({
      href: window.location.href,
      pathname: window.location.pathname,
      title: document.title,
      bodyLen: (document.body?.innerText || "").trim().length,
      bodyText: (document.body?.innerText || "").slice(0, 20000),
      stylesheets: document.styleSheets.length,
    }))()`,
  );

  if (telemetry.exceptions.length > 0) {
    throw new Error(`Uncaught JS exceptions on ${url}: ${telemetry.exceptions.join("; ")}`);
  }
  if (telemetry.consoleErrors.length > 0) {
    throw new Error(`Console errors on ${url}: ${telemetry.consoleErrors.join("; ")}`);
  }
  if (telemetry.badResponses.length > 0) {
    throw new Error(`Failed network responses on ${url}: ${telemetry.badResponses.join("; ")}`);
  }
  if (info.bodyLen < 20) {
    throw new Error(`Page ${url} rendered empty or near-empty body (${info.bodyLen} chars)`);
  }

  if (opts.screenshotsDir && screenshotName) {
    mkdirSync(opts.screenshotsDir, { recursive: true });
    const shot = await cdp.send("Page.captureScreenshot", {
      format: "png",
      fromSurface: true,
      captureBeyondViewport: opts.fullPage,
    });
    const outPath = join(opts.screenshotsDir, screenshotName);
    writeFileSync(outPath, Buffer.from(shot.data, "base64"));
  }

  return info;
}

/** Runs `action`, then waits for the page load it causes. */
async function afterReload(cdp, action, label = "the action") {
  const load = waitForLoad(cdp, 8_000);
  try {
    await action();
    await load.promise.catch(async (err) => {
      const shown = await evalJs(
        cdp,
        "location.pathname + ': ' + [...document.querySelectorAll('#palisade-toast-region .badge, .modal-backdrop:not([hidden]) h2')].map((n) => n.innerText).join('; ')",
      );
      throw new Error(`${err.message} after ${label} (${shown})`);
    });
  } finally {
    load.cancel();
  }
  await new Promise((r) => setTimeout(r, 150));
}

/** Fills named fields (and fields by id), submits the form as a user would, and waits for the reload. */
async function submitForm(cdp, selector, fields, byId = {}) {
  await afterReload(cdp, async () => {
    const problem = await evalJs(
      cdp,
      `(() => {
        const form = document.querySelector(${JSON.stringify(selector)});
        if (!form) return "no form " + ${JSON.stringify(selector)};
        for (const [name, value] of Object.entries(${JSON.stringify(fields)})) {
          if (!form.elements[name]) return "no field " + name;
          form.elements[name].value = value;
        }
        for (const [id, value] of Object.entries(${JSON.stringify(byId)})) document.getElementById(id).value = value;
        if (!form.reportValidity()) return "the form is not valid";
        const button = form.querySelector("button[type=submit]");
        if (!button || button.disabled) return "no enabled submit button";
        button.click();
        return "";
      })()`,
    );
    assert(!problem, `${selector}: ${problem}`);
  }, `submitting ${selector}`);
}

async function clickButton(cdp, label) {
  const ok = await evalJs(
    cdp,
    `(() => { const b = [...document.querySelectorAll("button")].find((x) => x.innerText.trim() === ${JSON.stringify(label)} && x.offsetParent); if (b) b.click(); return Boolean(b); })()`,
  );
  assert(ok, `No visible "${label}" button`);
}

async function apiFetch(baseUrl, path, { method = "GET", headers = {}, body } = {}) {
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body,
    redirect: "manual",
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    // non-JSON response
  }
  return { status: res.status, headers: res.headers, text, json };
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

async function run() {
  const opts = parseArgs(process.argv.slice(2));
  const results = [];
  let passed = 0;
  let failed = 0;

  async function journey(name, fn) {
    const start = Date.now();
    try {
      await fn();
      const ms = Date.now() - start;
      passed += 1;
      results.push({ name, status: "pass", durationMs: ms });
      console.log(`  PASS  ${name} (${ms}ms)`);
    } catch (err) {
      const ms = Date.now() - start;
      failed += 1;
      results.push({ name, status: "fail", durationMs: ms, error: String(err.message || err) });
      console.error(`  FAIL  ${name} (${ms}ms): ${err.message || err}`);
    }
  }

  console.log(`[palisade-journeys] Target: ${opts.baseUrl} (user=${opts.username})`);
  if (opts.screenshotsDir) {
    console.log(`[palisade-journeys] Capturing screenshots to: ${opts.screenshotsDir}`);
  }

  const browser = await launchBrowser(opts);
  const { cdp } = browser;

  const telemetry = {
    exceptions: [],
    consoleErrors: [],
    badResponses: [],
    resetPage() {
      this.exceptions = [];
      this.consoleErrors = [];
      this.badResponses = [];
    },
  };

  cdp.on("Runtime.exceptionThrown", (params) => {
    const detail = params.exceptionDetails || {};
    telemetry.exceptions.push(detail.text || "uncaught exception");
  });
  cdp.on("Runtime.consoleAPICalled", (params) => {
    if (params.type === "error") {
      const msg = (params.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
      telemetry.consoleErrors.push(msg || "console.error");
    }
  });
  // CSP violations and failed integrity checks arrive here, not as exceptions.
  cdp.on("Log.entryAdded", ({ entry }) => {
    if (entry.level === "error" && entry.source === "security") {
      telemetry.consoleErrors.push(entry.text);
    }
  });
  cdp.on("Network.responseReceived", (params) => {
    const resp = params.response || {};
    const status = resp.status || 0;
    const url = resp.url || "";
    if (status >= 500 || (status >= 400 && params.type === "Document")) {
      telemetry.badResponses.push(`${status} ${url}`);
    } else if (
      status >= 400 &&
      (url.includes("/assets/") || url.includes("/static/"))
    ) {
      telemetry.badResponses.push(`${status} ${url}`);
    }
  });

  // Establish API auth headers (prefer bearer token if supplied; otherwise establish cookie+CSRF via API login).
  let apiAuthHeaders = {};
  let apiSessionCleanup = null;

  try {
    if (opts.token) {
      apiAuthHeaders = { Authorization: `Bearer ${opts.token}` };
    } else {
      const loginResp = await apiFetch(opts.baseUrl, "/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: opts.username, password: opts.password }),
      });
      assert(loginResp.status === 200, `API login failed with ${loginResp.status}`);
      const setCookies = loginResp.headers.getSetCookie ? loginResp.headers.getSetCookie() : [];
      const cookiePairs = setCookies.map((c) => c.split(";")[0]).filter(Boolean);
      const csrf = loginResp.json?.csrf_token || "";
      apiAuthHeaders = {
        Cookie: cookiePairs.join("; "),
        "X-Palisade-CSRF": csrf,
      };
      apiSessionCleanup = async () => {
        await apiFetch(opts.baseUrl, "/api/v1/auth/logout", {
          method: "POST",
          headers: apiAuthHeaders,
        });
      };
    }

    // Journey 1: Unauthenticated redirect, security headers & Login screen
    await journey("01 Unauthenticated redirect, strict CSP headers & login page", async () => {
      const rootResp = await apiFetch(opts.baseUrl, "/");
      assert(
        [302, 303, 307].includes(rootResp.status),
        `GET / expected redirect, got ${rootResp.status}`,
      );
      assert(
        (rootResp.headers.get("location") || "").includes("/login"),
        "GET / did not redirect to /login",
      );

      const loginResp = await apiFetch(opts.baseUrl, "/login");
      assert(loginResp.status === 200, `GET /login status=${loginResp.status}`);
      const csp = loginResp.headers.get("content-security-policy") || "";
      assert(csp.includes("default-src 'self'"), `Unexpected CSP: ${csp}`);
      assert(!csp.includes("unsafe-inline"), `CSP must forbid unsafe-inline: ${csp}`);
      assert(loginResp.headers.get("x-frame-options") === "DENY", "X-Frame-Options must be DENY");
      assert(
        loginResp.headers.get("x-content-type-options") === "nosniff",
        "X-Content-Type-Options must be nosniff",
      );

      const page = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/`,
        opts,
        "01-login.png",
      );
      assert(
        page.pathname.startsWith("/login"),
        `Expected browser redirect to /login, got ${page.pathname}`,
      );
      assert(page.stylesheets >= 1, "Login page loaded zero stylesheets");
    });

    // Journey 2: Real browser form login -> Dashboard
    await journey("02 Browser CSRF form login -> Dashboard & static assets", async () => {
      // Fill form fields inside real Chrome DOM without logging credentials.
      await evalJs(
        cdp,
        `(() => {
          const u = document.querySelector('input[name="username"]');
          const p = document.querySelector('input[name="password"]');
          if (!u || !p) throw new Error('Login inputs not found');
          u.value = ${JSON.stringify(opts.username)};
          p.value = ${JSON.stringify(opts.password)};
          const form = u.closest('form');
          if (!form) throw new Error('Login form not found');
          return form.getAttribute('action');
        })()`,
      );
      telemetry.resetPage();
      const load = waitForLoad(cdp);
      try {
        await evalJs(cdp, `document.querySelector('form[action="/login"]').submit()`);
        await load.promise;
      } finally {
        load.cancel();
      }
      await new Promise((r) => setTimeout(r, 300));

      const dash = await evalJs(
        cdp,
        `({ pathname: window.location.pathname, title: document.title, len: document.body.innerText.trim().length })`,
      );
      assert(
        dash.pathname.startsWith("/dashboard"),
        `Expected /dashboard after browser login, got ${dash.pathname}`,
      );
      assert(telemetry.exceptions.length === 0, `JS exceptions: ${telemetry.exceptions.join("; ")}`);
      assert(telemetry.badResponses.length === 0, `Bad responses: ${telemetry.badResponses.join("; ")}`);

      if (opts.screenshotsDir) {
        mkdirSync(opts.screenshotsDir, { recursive: true });
        const shot = await cdp.send("Page.captureScreenshot", {
          format: "png",
          fromSurface: true,
          captureBeyondViewport: opts.fullPage,
        });
        writeFileSync(join(opts.screenshotsDir, "02-dashboard.png"), Buffer.from(shot.data, "base64"));
      }
    });

    // Journey 3: Computers & Fleet management
    await journey("03 Computers view & Groups / Assignment Rules API", async () => {
      const page = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/computers`,
        opts,
        "03-computers.png",
      );
      assert(page.pathname === "/computers", `Unexpected path: ${page.pathname}`);

      const groups = await apiFetch(opts.baseUrl, "/api/v1/groups", { headers: apiAuthHeaders });
      assert(groups.status === 200, `GET /api/v1/groups status=${groups.status}`);
      const rules = await apiFetch(opts.baseUrl, "/api/v1/assignment-rules", {
        headers: apiAuthHeaders,
      });
      assert(rules.status === 200, `GET /api/v1/assignment-rules status=${rules.status}`);
    });

    // Journey 4: Policies, Policy-as-Code, Static Lint, Simulation & GitOps
    await journey("04 Policies view + Static Lint, Simulation & GitOps API", async () => {
      const page = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/policies`,
        opts,
        "04-policies.png",
      );
      assert(page.pathname === "/policies", `Unexpected path: ${page.pathname}`);

      const policies = await apiFetch(opts.baseUrl, "/api/v1/policies", { headers: apiAuthHeaders });
      assert(policies.status === 200, `GET /api/v1/policies status=${policies.status}`);

      const lint = await apiFetch(opts.baseUrl, "/api/v1/lint", {
        method: "POST",
        headers: { ...apiAuthHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({
          yaml:
            'schema_version: "1.0.0"\npolicy:\n  id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f\n  name: E2E Lint Check\n  revision: 1\n  mode: audit\n',
          format: "json",
        }),
      });
      assert(lint.status === 200, `POST /api/v1/lint expected 200, got ${lint.status}: ${lint.text}`);
      assert(lint.json && typeof lint.json === "object", "POST /api/v1/lint returned non-JSON");

      const gitops = await apiFetch(opts.baseUrl, "/api/v1/gitops-sources", {
        headers: apiAuthHeaders,
      });
      assert(gitops.status === 200, `GET /api/v1/gitops-sources status=${gitops.status}`);
    });

    // Journey 5: Files, Hash Lookup, Fleet Inventory & REST Coverage Matrix
    await journey("05 Files view + Hash Lookup, Inventory & API Coverage Matrix", async () => {
      const page = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/files`,
        opts,
        "05-files.png",
      );
      assert(page.pathname === "/files", `Unexpected path: ${page.pathname}`);

      const cov = await apiFetch(opts.baseUrl, "/api/v1/catalogue/coverage", {
        headers: apiAuthHeaders,
      });
      assert(cov.status === 200, `GET /api/v1/catalogue/coverage status=${cov.status}`);

      const inv = await apiFetch(opts.baseUrl, "/api/v1/inventory/search", {
        headers: apiAuthHeaders,
      });
      assert(inv.status === 200, `GET /api/v1/inventory/search status=${inv.status}`);

      const hashes = await apiFetch(opts.baseUrl, "/api/v1/hashes/query", {
        method: "POST",
        headers: { ...apiAuthHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({
          hashes: ["0000000000000000000000000000000000000000000000000000000000000000"],
        }),
      });
      assert(
        hashes.status === 200,
        `POST /api/v1/hashes/query expected 200, got ${hashes.status}: ${hashes.text}`,
      );
      assert(
        hashes.json && typeof hashes.json === "object",
        "POST /api/v1/hashes/query returned non-JSON",
      );
    });

    // Journey 6: Osquery Companion Live Queries
    await journey("06 Osquery Live Queries view + Nodes & Saved Queries API", async () => {
      const page = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/osquery`,
        opts,
        "06-osquery.png",
      );
      assert(page.pathname === "/osquery", `Unexpected path: ${page.pathname}`);

      const nodes = await apiFetch(opts.baseUrl, "/api/v1/osquery/nodes", {
        headers: apiAuthHeaders,
      });
      assert(nodes.status === 200, `GET /api/v1/osquery/nodes status=${nodes.status}`);
      const saved = await apiFetch(opts.baseUrl, "/api/v1/osquery/saved-queries", {
        headers: apiAuthHeaders,
      });
      assert(saved.status === 200, `GET /api/v1/osquery/saved-queries status=${saved.status}`);
    });

    // Journey 7: Events, PQL Search & Tamper-Evident Audit Chain
    await journey("07 Events & PQL Search view + Audit Chain Verification", async () => {
      const page = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/events`,
        opts,
        "07-events.png",
      );
      assert(page.pathname === "/events", `Unexpected path: ${page.pathname}`);

      const filtered = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/events?q=${encodeURIComponent('decision = "block"')}`,
        opts,
        null,
      );
      assert(filtered.pathname === "/events", "Filtered /events failed");

      const pql = await apiFetch(opts.baseUrl, "/api/v1/events/search", {
        method: "POST",
        headers: { ...apiAuthHeaders, "Content-Type": "application/json" },
        body: JSON.stringify({ query: "" }),
      });
      assert(pql.status === 200, `POST /api/v1/events/search status=${pql.status}`);

      const auditVerify = await apiFetch(opts.baseUrl, "/api/v1/audit/verify", {
        headers: apiAuthHeaders,
      });
      assert(auditVerify.status === 200, `GET /api/v1/audit/verify status=${auditVerify.status}`);
      assert(auditVerify.json?.valid === true, `Audit chain verify returned ${auditVerify.text}`);
    });

    // Journey 8: Approvals, Privilege Elevation & Discovery
    await journey("08 Approvals view + Elevation JIT, C/R, Discovery & Audit API", async () => {
      const page = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/approvals`,
        opts,
        "08-approvals.png",
      );
      assert(page.pathname === "/approvals", `Unexpected path: ${page.pathname}`);

      for (const ep of [
        "/api/v1/approvals",
        "/api/v1/exceptions",
        "/api/v1/windows",
        "/api/v1/elevation/grants",
        "/api/v1/elevation/challenge-responses/grants",
        "/api/v1/privilege-discovery/applications",
        "/api/v1/elevation/audit/verify",
      ]) {
        const resp = await apiFetch(opts.baseUrl, ep, { headers: apiAuthHeaders });
        assert(resp.status === 200, `GET ${ep} status=${resp.status}`);
      }
    });

    // Journey 9: Executive, Essential Eight, Readiness & Agent Health Reports
    await journey("09 Reports suite (Executive, Essential Eight, Readiness, Agents)", async () => {
      const execPage = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/reports/executive`,
        opts,
        "09-reports-executive.png",
      );
      assert(execPage.pathname === "/reports/executive", "Executive report route mismatch");

      const e8Page = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/reports/e8`,
        opts,
        "10-reports-e8.png",
      );
      assert(e8Page.pathname === "/reports/e8", "E8 report route mismatch");
      assert(e8Page.bodyText.includes("ISM-0843"), "E8 posture page missing ISM-0843 control");

      const readyPage = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/reports/readiness`,
        opts,
        "11-reports-readiness.png",
      );
      assert(readyPage.pathname === "/reports/readiness", "Readiness report route mismatch");

      const agentsPage = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/reports/agents`,
        opts,
        "12-reports-agents.png",
      );
      assert(agentsPage.pathname === "/reports/agents", "Agents report route mismatch");
    });

    // Journey 10: Settings, Messages, Branding & Integrations / Developer Workstations API
    await journey("10 Settings, Messages, Branding & Integrations/Dev-Workstation API", async () => {
      await navigateAndCheck(cdp, telemetry, `${opts.baseUrl}/settings`, opts, "13-settings.png");
      await navigateAndCheck(cdp, telemetry, `${opts.baseUrl}/messages`, opts, "14-messages.png");
      await navigateAndCheck(cdp, telemetry, `${opts.baseUrl}/branding`, opts, "15-branding.png");

      for (const ep of [
        "/api/v1/health/server",
        "/api/v1/rbac/roles",
        "/api/v1/siem/destinations",
        "/api/v1/integrations/otlp/status",
        "/api/v1/webhooks",
        "/api/v1/alert-rules",
        "/api/v1/integrations/itsm/examples",
        "/api/v1/dev-mode/profiles",
        "/api/v1/dev-exceptions/risk-table",
        "/api/v1/signing/ca",
        "/api/v1/ci-signing/summary",
      ]) {
        const resp = await apiFetch(opts.baseUrl, ep, { headers: apiAuthHeaders });
        assert(resp.status === 200, `GET ${ep} status=${resp.status}`);
      }
    });

    await journey("11 Every console link opens", async () => {
      const queue = ["/dashboard"];
      const seen = new Set();
      const broken = [];
      while (queue.length > 0 && seen.size < 300) {
        const path = queue.shift();
        if (seen.has(path)) continue;
        seen.add(path);
        const res = await evalJs(
          cdp,
          `fetch(${JSON.stringify(path)}).then(async (r) => {
            const html = (r.headers.get("content-type") || "").includes("text/html") ? await r.text() : "";
            const doc = new DOMParser().parseFromString(html, "text/html");
            return { status: r.status, links: [...doc.querySelectorAll("a[href^='/']")].map((a) => a.getAttribute("href").split("#")[0]) };
          })`,
        );
        if (res.status >= 400) broken.push(`${res.status} ${path}`);
        queue.push(...res.links);
      }
      assert(broken.length === 0, `Dead links: ${broken.join(", ")}`);
      assert(seen.size > 30, `Only ${seen.size} pages were reachable`);
    });

    await journey("12 Filter bar, grouping, bad query & global search", async () => {
      await navigateAndCheck(cdp, telemetry, `${opts.baseUrl}/events?range=30d`, opts);
      const total = await evalJs(cdp, "document.querySelectorAll('.data-table tbody tr').length");
      await submitForm(cdp, ".pql-bar", { pql: 'decision = "block"' });
      const badges = await evalJs(
        cdp,
        "[...document.querySelectorAll('.data-table tbody tr td:nth-child(4)')].map((n) => n.innerText)",
      );
      assert(badges.every((b) => b === "Blocked"), `Filter kept: ${badges.join(", ")}`);
      assert(total === 0 || badges.length <= total, "Filtering added rows");
      await submitForm(cdp, ".pql-bar", { pql: "", group_by: "computer" });
      const grouped = await evalJs(cdp, "document.querySelector('.data-table thead').innerText");
      assert(/events/i.test(grouped), `Grouping did not apply: ${grouped}`);
      await submitForm(cdp, ".pql-bar", { pql: "nonsense = = 1", group_by: "none" });
      const alert = await evalJs(cdp, "document.querySelector('.form-error')?.innerText || ''");
      assert(alert.includes("not applied"), "A bad query was not reported");
      await submitForm(cdp, "form[action='/search']", { q: "a" });
      const found = await evalJs(cdp, "location.pathname + ' ' + document.querySelector('h1').innerText");
      assert(found === "/search Search", `Global search landed on ${found}`);
    });

    await journey("13 Phone and laptop viewports", async () => {
      const checkPageWidth = async (path) => {
        await navigateAndCheck(cdp, telemetry, `${opts.baseUrl}${path}`, opts);
        const over = await evalJs(
          cdp,
          "document.documentElement.scrollWidth - document.documentElement.clientWidth",
        );
        assert(over <= 1, `${path} scrolls sideways by ${over}px`);
      };
      await cdp.send("Emulation.setDeviceMetricsOverride", {
        width: 390,
        height: 844,
        deviceScaleFactor: 2,
        mobile: true,
      });
      try {
        for (const path of ["/dashboard", "/approvals", "/events", "/settings"]) {
          await checkPageWidth(path);
        }
        // The menu starts closed on a phone, so the page comes first.
        const menu = `(() => {
          const shown = () => document.querySelector("#primary-nav").offsetHeight > 0;
          const button = document.querySelector(".nav-toggle");
          const before = shown();
          button.click();
          const opened = shown() && button.getAttribute("aria-expanded") === "true";
          button.click();
          return [before, opened, shown()].join();
        })()`;
        const states = await evalJs(cdp, menu);
        assert(states === "false,true,false", `The phone menu went ${states}`);
        // The same on a small laptop, where tables are wider than their card.
        await cdp.send("Emulation.setDeviceMetricsOverride", {
          width: 1100,
          height: 800,
          deviceScaleFactor: 2,
          mobile: false,
        });
        for (const path of [
          "/computers",
          "/computers/groups",
          "/policies",
          "/files",
          "/files/publishers",
          "/osquery",
          "/events",
          "/events/audit",
          "/approvals",
          "/approvals/exceptions",
          "/reports/e8",
          "/settings",
        ]) {
          await checkPageWidth(path);
          // IP addresses, versions and short hashes stay on one line.
          // Skip collapsed `<details>` content: Chromium reports empty `innerText`
          // for hidden `<details>` children while still computing `offsetHeight`.
          const split = await evalJs(
            cdp,
            `[...document.querySelectorAll(".data-table code.mono")]
              .filter((c) => !c.closest("details:not([open])") && c.innerText.trim().length > 0 && c.innerText.length <= 15 && c.offsetHeight > 30)
              .map((c) => c.innerText).join(", ")`,
          );
          assert(split === "", `${path} splits short values over several lines: ${split}`);
        }
      } finally {
        await cdp.send("Emulation.setDeviceMetricsOverride", {
          width: opts.viewportWidth,
          height: opts.viewportHeight,
          deviceScaleFactor: 2,
          mobile: false,
        });
      }
    });

    if (opts.writeJourneys && !opts.readOnly) {
      await journey("14 Approve, publish, deploy & revoke in the browser", async () => {
        await navigateAndCheck(cdp, telemetry, `${opts.baseUrl}/approvals`, opts);
        const number = await evalJs(cdp, "document.querySelector('.data-table tbody a').innerText");
        await clickButton(cdp, "Approve");
        await submitForm(cdp, "#reason-form", {}, { "reason-modal-input": "E2E approval" });
        await navigateAndCheck(cdp, telemetry, `${opts.baseUrl}/approvals/${number}`, opts);
        const row = await evalJs(
          cdp,
          `[...document.querySelectorAll('.data-table tbody tr')].find((r) => r.innerText.includes(${JSON.stringify(number)}))?.innerText || ""`,
        );
        assert(row.includes("approved"), `${number} was not approved: ${row}`);

        await navigateAndCheck(cdp, telemetry, `${opts.baseUrl}/policies`, opts);
        const name = `E2E policy ${Date.now()}`;
        await submitForm(cdp, "form[data-api-path='/api/v1/policies']", { name });
        const title = await evalJs(cdp, "document.querySelector('h1').innerText");
        assert(title === name, `Creating a policy opened "${title}"`);
        await submitForm(cdp, "form[data-api-path$='/rules']", {
          name: "Allow example",
          match_value: "Example Software",
          justification: "E2E",
        });
        const rules = await evalJs(cdp, "document.querySelector('.data-table tbody').innerText");
        assert(rules.includes("Allow example"), "The new rule is not in the draft");
        await clickButton(cdp, "Publish Revision");
        await evalJs(
          cdp,
          `(() => { const i = document.querySelector("[data-confirm-phrase]"); i.value = "PUBLISH"; i.dispatchEvent(new Event("input", { bubbles: true })); })()`,
        );
        await submitForm(cdp, "#modal-publish-policy form", { reason: "E2E publish" });
        const sub = await evalJs(cdp, "document.querySelector('.page-subtitle').innerText");
        assert(sub.includes("Active: r1"), `Publishing left the policy at: ${sub}`);

        await navigateAndCheck(cdp, telemetry, `${opts.baseUrl}/policies/deployments`, opts);
        await clickButton(cdp, "Deploy now");
        await submitForm(cdp, "#reason-form", {}, { "reason-modal-input": "E2E deploy" });
        const deployed = await evalJs(cdp, "document.querySelector('.data-table tbody').innerText");
        assert(deployed.includes(name), `The deployment is not listed: ${deployed}`);

        await navigateAndCheck(cdp, telemetry, `${opts.baseUrl}/approvals/exceptions`, opts);
        await afterReload(cdp, () => clickButton(cdp, "Revoke"));
        const state = await evalJs(cdp, "document.querySelector('.data-table tbody').innerText");
        assert(state.includes("revoked"), `The exception is still open: ${state}`);
        assert(telemetry.exceptions.length === 0, telemetry.exceptions.join("; "));
      });
    }

    // Journey 15: Browser Logout & Session Revocation
    await journey("15 Browser logout & session revocation guard", async () => {
      const hasLogout = await evalJs(
        cdp,
        `Boolean(document.querySelector('form[action="/logout"]'))`,
      );
      assert(hasLogout, "Logout form not present in console shell");

      telemetry.resetPage();
      const load = waitForLoad(cdp);
      try {
        await evalJs(cdp, `document.querySelector('form[action="/logout"]').submit()`);
        await load.promise;
      } finally {
        load.cancel();
      }
      await new Promise((r) => setTimeout(r, 200));

      const afterLogout = await navigateAndCheck(
        cdp,
        telemetry,
        `${opts.baseUrl}/dashboard`,
        opts,
        null,
      );
      assert(
        afterLogout.pathname.startsWith("/login"),
        `Revoked session was not redirected to /login (got ${afterLogout.pathname})`,
      );
    });
  } finally {
    if (apiSessionCleanup) {
      try {
        await apiSessionCleanup();
      } catch {
        // best-effort cleanup
      }
    }
    await browser.close();
  }

  const summary = {
    target: opts.baseUrl,
    passed,
    failed,
    total: passed + failed,
    journeys: results,
  };
  if (opts.reportJson) {
    writeFileSync(opts.reportJson, JSON.stringify(summary, null, 2) + "\n");
  }
  console.log(`\n[palisade-journeys] Summary: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

const isDirectRun =
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(resolvePath(process.argv[1])).href;

if (isDirectRun) {
  run().catch((err) => {
    console.error(`[palisade-journeys] Fatal error: ${err.message || err}`);
    process.exit(1);
  });
}
