import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  buildBrowserArgs,
  launchBrowser,
  removeProfileDirWithRetry,
  waitForExitOrKill,
} from "./user_journeys.mjs";

test("buildBrowserArgs disables extensions without bypassing the sandbox", () => {
  const args = buildBrowserArgs({ viewportWidth: 1440, viewportHeight: 900 }, "/tmp/profile");
  assert.ok(args.includes("--disable-extensions"), "must disable extensions");
  assert.ok(
    args.includes("--disable-component-extensions-with-background-pages"),
    "must disable component extensions",
  );
  assert.ok(args.includes("--disable-default-apps"), "must disable default apps");
  assert.ok(args.includes("--disable-sync"), "must disable browser sync");
  assert.ok(
    args.includes("--disable-background-networking"),
    "must disable background networking",
  );
  assert.ok(!args.includes("--no-sandbox"), "must never disable Chromium sandbox");
  assert.ok(!args.includes("--disable-setuid-sandbox"), "must never bypass setuid sandbox");
});

test("removeProfileDirWithRetry retries transient ENOTEMPTY/EBUSY/EPERM errors and succeeds", async () => {
  const codes = ["ENOTEMPTY", "EBUSY", "EPERM"];
  let calls = 0;
  const delays = [];

  await removeProfileDirWithRetry("/tmp/fake-profile", {
    maxAttempts: 6,
    initialDelayMs: 10,
    maxDelayMs: 25,
    sleepFn: async (ms) => {
      delays.push(ms);
    },
    removeFn: () => {
      if (calls < codes.length) {
        const err = new Error(`simulated ${codes[calls]}`);
        err.code = codes[calls];
        calls += 1;
        throw err;
      }
      calls += 1;
    },
  });

  assert.equal(calls, 4);
  assert.deepEqual(delays, [10, 20, 25]);
});

test("removeProfileDirWithRetry fails immediately on non-transient errors", async () => {
  let calls = 0;
  await assert.rejects(
    () =>
      removeProfileDirWithRetry("/tmp/fake-profile", {
        maxAttempts: 5,
        sleepFn: async () => {},
        removeFn: () => {
          calls += 1;
          const err = new Error("permission denied");
          err.code = "EACCES";
          throw err;
        },
      }),
    (err) => err.code === "EACCES",
  );
  assert.equal(calls, 1);
});

test("removeProfileDirWithRetry reports persistent transient failures after bound", async () => {
  let calls = 0;
  await assert.rejects(
    () =>
      removeProfileDirWithRetry("/tmp/fake-profile", {
        maxAttempts: 4,
        sleepFn: async () => {},
        removeFn: () => {
          calls += 1;
          const err = new Error("directory still busy");
          err.code = "ENOTEMPTY";
          throw err;
        },
      }),
    (err) => err.code === "ENOTEMPTY",
  );
  assert.equal(calls, 4);
});

test("removeProfileDirWithRetry handles a real profile directory that is still being written to", async () => {
  const dir = mkdtempSync(join(tmpdir(), "palisade-e2e-cleanup-test-"));
  const nested = join(dir, "Default");
  mkdirSync(nested, { recursive: true });
  writeFileSync(join(nested, "Preferences"), "{}");

  let simulatedBusy = 2;
  await removeProfileDirWithRetry(dir, {
    maxAttempts: 5,
    initialDelayMs: 5,
    maxDelayMs: 10,
    removeFn: (target) => {
      if (simulatedBusy > 0) {
        simulatedBusy -= 1;
        writeFileSync(join(nested, `pending-${simulatedBusy}.tmp`), "writing");
        const err = new Error("ENOTEMPTY: directory not empty");
        err.code = "ENOTEMPTY";
        throw err;
      }
      rmSync(target, { recursive: true, force: true });
    },
  });

  assert.equal(existsSync(dir), false, "temporary profile directory must be fully removed");
});

test("waitForExitOrKill respects graceful shutdown without sending signals", async () => {
  const signals = [];
  let exited = false;
  let resolveExit;
  const exitPromise = new Promise((r) => {
    resolveExit = r;
  });
  const proc = {
    kill(sig) {
      signals.push(sig);
    },
  };

  setTimeout(() => {
    exited = true;
    resolveExit();
  }, 5);

  await waitForExitOrKill(proc, exitPromise, {
    gracefulWaitMs: 500,
    termWaitMs: 500,
    killWaitMs: 500,
    isExited: () => exited,
  });

  assert.deepEqual(signals, []);
});

test("waitForExitOrKill escalates SIGTERM then SIGKILL only when process refuses to exit", async () => {
  const signals = [];
  const proc = {
    kill(sig) {
      signals.push(sig);
    },
  };
  const neverExits = new Promise(() => {});

  await waitForExitOrKill(proc, neverExits, {
    gracefulWaitMs: 1,
    termWaitMs: 1,
    killWaitMs: 1,
    isExited: () => false,
    sleepFn: async () => {},
  });

  assert.deepEqual(signals, ["SIGTERM", "SIGKILL"]);
});

test("real headless Chromium keeps application console errors visible and removes profile dir on close", async () => {
  const browser = await launchBrowser({ viewportWidth: 1280, viewportHeight: 720 });
  const { cdp, userDataDir } = browser;
  const consoleErrors = [];
  cdp.on("Runtime.consoleAPICalled", (params) => {
    if (params.type === "error") {
      const msg = (params.args || []).map((a) => a.value ?? a.description ?? "").join(" ");
      consoleErrors.push(msg);
    }
  });

  try {
    assert.ok(existsSync(userDataDir), "temporary Chrome profile directory must exist while running");
    await cdp.send("Runtime.evaluate", {
      expression: 'console.error("palisade-app-error-sentinel")',
    });
    await new Promise((r) => setTimeout(r, 100));
    assert.ok(
      consoleErrors.some((msg) => msg.includes("palisade-app-error-sentinel")),
      `application console.error must not be muted; got: ${JSON.stringify(consoleErrors)}`,
    );
    assert.ok(
      !consoleErrors.some((msg) => msg.includes("Error sending browser metadata to extension")),
      `unrelated extension error leaked into console: ${JSON.stringify(consoleErrors)}`,
    );
  } finally {
    await browser.close();
  }

  assert.equal(
    existsSync(userDataDir),
    false,
    `temporary Chrome profile directory was left behind: ${userDataDir}`,
  );
});
