import { build } from "esbuild";
import { chromium } from "playwright";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { resolve, join, dirname } from "node:path";
import { createRequire } from "node:module";
import assert from "node:assert/strict";
import { launchAuthorBrowser } from "../../scripts/author_browser.mjs";
import { verifyNetworkBoundary } from "./web-network-boundary.mjs";
import { measureWebPerformance } from "./web-performance.mjs";
import { validateWebEvidence } from "../../scripts/verify_web_evidence.mjs";
const root = resolve(import.meta.dirname, "../..");
const source = resolve(root, "testdata/browser-harness/web-application");
function waitForState(page, predicate, options = {}) {
  return page.waitForFunction(predicate, undefined, { polling: 25, ...options });
}
function safeURL(value) {
  try {
    const url = new URL(value);
    const parts = url.pathname.split("/");
    const connections = parts.indexOf("connections");
    if (connections >= 0 && parts.length > connections + 2) parts[connections + 2] = "[redacted]";
    return url.origin + parts.join("/");
  } catch { return value; }
}
function safeText(value) {
  return value.replace(/https?:\/\/[^\s'"]+/g, candidate => safeURL(candidate));
}
if (process.argv[2] === "--build") {
  const files = {};
  for (const entry of ["host", "app"]) {
    const result = await build({ entryPoints: [resolve(source, entry + ".ts")], bundle: true, format: "esm", platform: "browser", target: "es2022", write: false, external: ["./chunk.js"] });
    files[entry + ".js"] = result.outputFiles[0].text;
  }
  for (const file of ["index.html", "plain.html", "chunk.js", "worker.js", "app.css"]) files[file] = await readFile(resolve(source, file), "utf8");
  files["说明.txt"] = "Unicode package resource";
  await writeFile(process.argv[3], JSON.stringify(files));
} else if (process.argv[2] === "--performance") {
  await measureWebPerformance(process.argv[3]);
} else {
  const localBrowser = process.env.REDEVPLUGIN_LOCAL_CHROMIUM_WS;
  if (localBrowser && !/^ws:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/devtools\/browser\/[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/.test(localBrowser)) throw new Error("Expected a local qualification browser");
  const browser = await launchAuthorBrowser();
  const page = await browser.newPage();
  const errors = [];
  const evidenceDir = resolve(process.env.REDEVPLUGIN_WEB_EVIDENCE_DIR || "dist/web-evidence");
  await mkdir(evidenceDir, { recursive: true });
  page.on("pageerror", e => { errors.push(e.message); console.error("pageerror", safeText(e.message)); });
  page.on("console", m => { if (m.type() === "error") console.error(safeText(m.text())); });
  page.on("response", r => { if (r.status() >= 400) console.error("HTTP", r.status(), safeURL(r.url())); });
  try {
    // Hold the actual application module after document replacement. The old
    // bootstrap document can still report complete while the new parser starts.
    const cold = await browser.newPage();
    cold.on("pageerror", e => console.error("cold pageerror", safeText(e.message)));
    cold.on("console", m => { if (m.type() === "error") console.error("cold console", safeText(m.text())); });
    cold.on("requestfailed", request => console.error("cold requestfailed", safeURL(request.url()), request.failure()?.errorText));
    cold.on("response", response => { if (response.status() >= 400) console.error("cold HTTP", response.status(), safeURL(response.url())); });
    await cold.addInitScript(() => {
      if (window === top) return;
      const post = MessagePort.prototype.postMessage;
      MessagePort.prototype.postMessage = function(message, ...rest) {
        if (message?.type === "redevplugin.bridge.client_ready") {
          setTimeout(() => post.call(this, message, ...rest), 200);
        } else post.call(this, message, ...rest);
      };
    });
    let releaseModule;
    let moduleRequested;
    const requested = new Promise(resolve => { moduleRequested = resolve; });
    const released = new Promise(resolve => { releaseModule = resolve; });
    await cold.route("**/app.js", async route => { moduleRequested(); await released; await route.continue(); });
    try {
      await cold.goto(process.argv[3]);
      await requested;
      await cold.waitForTimeout(100);
      const opening = await cold.locator("iframe").first().evaluate(frame => ({ opacity: frame.style.opacity, inert: frame.inert }));
      assert.deepEqual(opening, { opacity: "0", inert: true }, "cold application stays concealed until its original module graph loads");
      releaseModule();
      await waitForState(cold, () => globalThis.testState?.ready || globalThis.testState?.error);
      assert.equal(await cold.evaluate(() => globalThis.testState.error), "");
      for (const frame of cold.frames().filter(frame => frame !== cold.mainFrame())) {
        assert.equal(await frame.evaluate(() => document.documentElement.dataset.contextColorScheme), "dark", "initial context reaches the SDK before reveal");
      }
      await cold.evaluate(async () => { for (const slot of globalThis.testSlots) await slot.close(); });
    } finally { releaseModule(); await cold.close(); }
    for (const cancel of [false, true]) {
      const delayed = await browser.newPage();
      try {
        await delayed.addInitScript(() => {
          if (window !== top) globalThis.firstPresentationGate = new Promise(resolve => { globalThis.commitFirstPresentation = resolve; });
        });
        await delayed.goto(process.argv[3] + "?mode=presentation");
        await waitForState(delayed, () => document.querySelector("iframe")?.src.includes(".localhost"));
        const child = delayed.frames().find(frame => frame !== delayed.mainFrame());
        await waitForState(child, () => globalThis.appState?.methodsReady);
        assert.equal(await delayed.evaluate(() => testState.ready), false, "bridge calls complete before presentation");
        assert.equal(await delayed.locator("iframe").evaluate(node => node.style.opacity), "0");
        await delayed.evaluate(() => testSlots[0].updateContext({
          schema_version: "redevplugin.surface_context.v1", revision: 2,
          appearance: { color_scheme: "light", colors: {
            canvas: "#ffffff", surface: "#ffffff", surface_elevated: "#ffffff", text: "#000000", text_muted: "#444444", border: "#888888",
            accent: "#0066aa", accent_text: "#ffffff", success: "#008844", warning: "#886600", danger: "#cc0000", focus: "#0066aa",
          } }, locale: { language_tag: "en-US", direction: "ltr" },
        }));
        await waitForState(child, () => document.documentElement.dataset.contextColorScheme === "light");
        if (cancel) {
          await delayed.evaluate(() => testSlots[0].dispose());
          assert.equal(await delayed.locator("iframe").count(), 0, "retirement prevents a delayed reveal");
        } else {
          await child.evaluate(() => commitFirstPresentation());
          await waitForState(delayed, () => testState.ready || testState.error);
          assert.equal(await delayed.evaluate(() => testState.error), "");
          assert.equal(await child.evaluate(() => document.documentElement.dataset.contextColorScheme), "light");
          assert.equal(await delayed.locator("iframe").evaluate(node => node.style.opacity), "");
          await delayed.evaluate(() => testSlots[0].close());
        }
      } finally { await delayed.close(); }
    }
    await page.goto(process.argv[3]);
    await waitForState(page, () => globalThis.testState?.ready || globalThis.testState?.error);
    assert.equal(await page.evaluate(() => globalThis.testState.error), "");
    const frames = page.frames().filter(f => f !== page.mainFrame());
    assert.equal(frames.length, 2);
    assert.equal(await page.evaluate(() => globalThis.testState.prepared.length), 2);
    for (const frame of frames) await waitForState(frame, () => globalThis.appState?.ready);
    const state = await frames[0].evaluate(() => globalThis.appState);
    assert.deepEqual(state.nativeNetwork, { uri: "/signed%2fpath?q=%2f", method: "GET" });
    assert.equal(state.firstChunk, "first"); assert.equal(state.streamCanceled, true); assert.equal(state.remoteScriptDenied, true);
    assert.equal(state.networkHeaders.challenge, null); assert.equal(state.networkHeaders.cookie, null);
    assert.ok(state.networkHeaders.csp.includes("connect-src 'self'"));
    assert.equal(state.unicode, "Unicode package resource");
    assert.equal(state.chunk, "native chunk"); assert.equal(state.worker, "native chunk worker");
    assert.deepEqual(state.pixel, [18,52,86,255]); assert.equal(state.wasm, true); assert.equal(state.webgl, true); assert.equal(state.indexedDB, true);
    assert.equal(state.parentBlocked, true); assert.equal(state.cookie, ""); assert.equal(state.storage, "isolated");
    assert.notEqual(new URL(frames[0].url()).origin, new URL(frames[1].url()).origin);
    await frames[0].locator("input").fill("中文 native selection"); await frames[0].getByRole("button", { name: "Apply", exact: true }).click();
    assert.equal(await frames[0].locator("output").textContent(), "中文 native selection");
    assert.equal(new URL(frames[0].url()).pathname, "/notes/current");
    const input = frames[0].locator("input");
    await input.fill("native"); await input.focus(); await input.press("End"); await input.pressSequentially(" editing");
    await input.press(process.platform === "darwin" ? "Meta+z" : "Control+z");
    assert.equal(await input.inputValue(), "native");
    await input.evaluate(element => element.setSelectionRange(1, 4));
    assert.deepEqual(await input.evaluate(element => [element.selectionStart, element.selectionEnd]), [1, 4]);
    await frames[0].getByRole("button", { name: "Open file", exact: true }).click();
    await frames[0].getByRole("status").filter({ hasText: /^Opened$/ }).waitFor();
    assert.equal(await frames[0].getByLabel("Selected document").inputValue(), "Existing document");
    await frames[0].getByLabel("Selected document").fill("Saved 中文 document");
    await frames[0].getByRole("button", { name: "Save file", exact: true }).click();
    await frames[0].getByRole("status").filter({ hasText: /^Saved$/ }).waitFor();
    assert.equal(await frames[1].getByLabel("Selected document").inputValue(), "");

    for (const frame of frames) await waitForState(frame, () => globalThis.appState?.hostViewReady);
    const viewButton = frames[0].getByRole("button", { name: "Read from host view", exact: true });
    assert.equal(await viewButton.evaluate(button => getComputedStyle(button).color), "rgb(12, 34, 56)");
    await viewButton.click();
    await viewButton.evaluate(button => new Promise(resolve => {
      if (button.dataset.result) return resolve();
      const observer = new MutationObserver(() => { if (button.dataset.result) { observer.disconnect(); resolve(); } });
      observer.observe(button, { attributes: true });
    }));
    assert.equal(await viewButton.getAttribute("data-result"), "Saved 中文 document");
    assert.notEqual(await frames[0].getByRole("button", { name: "Apply", exact: true }).evaluate(button => getComputedStyle(button).color), "rgb(12, 34, 56)", "host styles remain inside their own view");
    await frames[0].evaluate(() => globalThis.detachHostView());
    assert.equal(await viewButton.count(), 0);
    assert.equal(await frames[0].evaluate(() => globalThis.abortHostView()), true, "aborting a slow mount disposes its late result");
    assert.equal(await frames[0].getByLabel("Selected document").inputValue(), "Saved 中文 document", "detaching the view keeps the application state");

    for (const frame of frames) await waitForState(frame, () => globalThis.appState?.methodsReady);
    const saved = await frames[0].evaluate(() => globalThis.storageListProbe(true));
    assert.equal(saved.before, 0, "empty private storage must list successfully");
    assert.deepEqual(saved.keys, ["persisted:habit"]);
    assert.deepEqual(saved.value, { index: 7 });
    assert.equal(typeof saved.usage.usage_bytes, "number");
    const reopened = await frames[1].evaluate(() => globalThis.storageListProbe(false));
    assert.equal(reopened.before, 1, "another independent Surface must discover the saved record");
    assert.deepEqual(reopened.keys, saved.keys);
    assert.deepEqual(reopened.value, saved.value);
    const documentState = await page.evaluate(() => globalThis.invokeDocument(0, "document.read"));
    assert.equal(documentState.data.text, "Saved 中文 document");
    const changed = await page.evaluate(revision => globalThis.invokeDocument(0, "document.apply", { expected_revision: revision, text: "Agent 中文 change" }), documentState.data.revision);
    assert.equal(changed.data.conflict, false);
    assert.equal(await frames[0].getByLabel("Selected document").inputValue(), "Agent 中文 change");
    assert.equal(await frames[1].getByLabel("Selected document").inputValue(), "");
    const conflict = await page.evaluate(revision => globalThis.invokeDocument(0, "document.apply", { expected_revision: revision, text: "Must not overwrite" }), documentState.data.revision);
    assert.equal(conflict.data.conflict, true);
    assert.equal(await frames[0].getByLabel("Selected document").inputValue(), "Agent 中文 change");
    await frames[0].getByLabel("Selected document").press(process.platform === "darwin" ? "Meta+z" : "Control+z");
    assert.equal(await frames[0].getByLabel("Selected document").inputValue(), "Saved 中文 document");
    const ambiguous = await page.evaluate(async () => { try { await globalThis.invokeDocument(undefined, "document.read"); return "accepted"; } catch (error) { return error.errorCode; } });
    assert.equal(ambiguous, "PLUGIN_SURFACE_METHOD_AMBIGUOUS");
    const originalOrigin = new URL(frames[0].url()).origin;
    await frames[0].evaluate(() => location.reload());
    await waitForState(frames[0], () => globalThis.appState?.ready);
    await waitForState(frames[0], () => globalThis.appState?.methodsReady);
    const reloadedDocument = await page.evaluate(() => globalThis.invokeDocument(0, "document.read"));
    assert.equal(reloadedDocument.data.text, "");
    assert.equal(new URL(frames[0].url()).origin, originalOrigin);
    assert.equal(new URL(frames[0].url()).pathname, "/notes/current");
    assert.equal(await frames[0].evaluate(() => localStorage.getItem("sample")), "isolated");
    assert.equal(await page.evaluate(() => globalThis.testState.error), "");
    assert.equal(await page.evaluate(() => globalThis.testState.prepared.length), 2, "reload must retain the exact product route");
    await page.screenshot({ path: join(evidenceDir, "web-supported.png"), fullPage: true });
    const blocked = await frames[0].evaluate(async () => {
      let network = false, sw = false;
      try { await fetch("https://example.com/"); } catch { network = true; }
      try { await navigator.serviceWorker.register("/worker.js"); } catch { sw = true; }
      return { network, sw };
    });
    assert.deepEqual(blocked, { network: true, sw: true });
    assert.equal(await page.evaluate(() => globalThis.testSlots[0].requestClose()), undefined);
    assert.equal(await page.locator("iframe").count(), 2);
    await frames[0].evaluate(() => { globalThis.appState.unsaved = false; });
    const close = await page.evaluate(() => globalThis.testSlots[0].requestClose());
    assert.equal(close.quiesce.outcome, "acknowledged");
    assert.equal(await frames[1].locator("input").inputValue(), "native");
    await page.evaluate(() => globalThis.testSlots[1].close());
    await waitForState(page, () => globalThis.testState.released.length === 2);
    for (const mode of ["hidden", "zero-size", "offscreen", "blocked-raf"]) {
      const check = await browser.newPage();
      try {
        if (mode === "blocked-raf") await check.addInitScript(() => { if (window !== top) { requestAnimationFrame = () => 1; cancelAnimationFrame = () => {}; } });
        await check.goto(process.argv[3] + "?mode=" + mode);
        await waitForState(check, () => globalThis.testState?.ready || globalThis.testState?.error, { timeout: 10000 });
        assert.equal(await check.evaluate(() => globalThis.testState.error), "", mode);
        assert.equal(await check.locator("iframe").count(), 2);
        await check.evaluate(async () => { for (const slot of globalThis.testSlots) await slot.close(); });
      } finally { await check.close(); }
    }
    // Full Chromium supports native pointer lock; headless-shell does not.
    const pointerBrowser = localBrowser
      ? await chromium.connectOverCDP(localBrowser)
      : await chromium.launch({ channel: "chromium", headless: true,
        // Full Chromium on macOS uses its own override for the profile socket directory.
        ...(process.platform === "darwin" && process.env.TMPDIR ? {env: {...process.env, MAC_CHROMIUM_TMPDIR: process.env.MAC_CHROMIUM_TMPDIR || process.env.TMPDIR}} : {}),
      });
    if (localBrowser) {
      const require = createRequire(import.meta.url);
      const browsersPath = resolve(dirname(require.resolve("playwright-core/package.json")), "browsers.json");
      const pinned = JSON.parse(await readFile(browsersPath, "utf8")).browsers.find(entry => entry.name === "chromium");
      assert.ok(pinned, "Playwright must pin the qualification Chromium version");
      assert.equal(pointerBrowser.version(), pinned.browserVersion, "qualification must use the pinned Chromium version");
    }
    const plain = await pointerBrowser.newPage();
    try {
      await plain.goto(process.argv[3] + "?mode=plain");
      await waitForState(plain, () => globalThis.testState?.ready || globalThis.testState?.error);
      assert.equal(await plain.evaluate(() => globalThis.testState.error), "");
      const application = plain.frames().find(frame => frame !== plain.mainFrame());
      await plain.bringToFront();
      await application.locator("input").fill("No application SDK required");
      assert.equal(await application.locator("output").textContent(), "No application SDK required");
      const lock = async () => {
        // Pointer lock belongs to the visible, focused application document.
        await waitForState(application, () => document.hasFocus() && !document.hidden);
        await application.evaluate(() => { delete globalThis.lockError; });
        await application.getByRole("button", { name: "Lock mouse" }).click();
        await waitForState(application, () => !!document.pointerLockElement || !!globalThis.lockError);
        const outcome = await application.evaluate(() => ({ locked: !!document.pointerLockElement, error: globalThis.lockError, focused: document.hasFocus(), visible: document.visibilityState }));
        assert.ok(outcome.locked, "Native pointer lock was rejected: " + JSON.stringify(outcome));
        await waitForState(plain, () => globalThis.testState.pointerLocks.at(-1) === true);
      };
      const released = async () => {
        await waitForState(application, () => !document.pointerLockElement);
        await waitForState(plain, () => globalThis.testState.pointerLocks.at(-1) === false);
      };
      const retryWithoutGesture = () => application.evaluate(async () => {
        await document.body.requestPointerLock().catch(() => {});
        await new Promise(resolve => setTimeout(resolve, 100));
      });
      await lock();
      await plain.evaluate(() => globalThis.testHosts[0].sendLifecycle({ type: "hidden" }));
      await released();
      await plain.evaluate(() => globalThis.testHosts[0].sendLifecycle({ type: "visible" }));
      await retryWithoutGesture(); await released();
      await lock();
      await plain.evaluate(() => globalThis.testHosts[0].setPointerLockEnabled(false));
      await released();
      await retryWithoutGesture(); await released();
      await plain.evaluate(() => globalThis.testHosts[0].setPointerLockEnabled(true));
      await retryWithoutGesture(); await released();
      await lock();
      await plain.keyboard.press("Escape");
      await released();
      assert.equal(await application.locator("input").inputValue(), "No application SDK required");
      await lock();
      const close = await plain.evaluate(() => globalThis.testSlots[0].requestClose());
      assert.equal(close.quiesce.outcome, "acknowledged");
      await plain.evaluate(() => globalThis.testSlots[1].close());
    } finally {
      await plain.close();
      await pointerBrowser.close();
    }
    const comments = await browser.newPage();
    try {
      await comments.goto(process.argv[3] + "?mode=context-menu");
      await waitForState(comments, () => globalThis.testState?.ready || globalThis.testState?.error);
      assert.equal(await comments.evaluate(() => globalThis.testState.error), "");
      const application = comments.frames().find(frame => frame !== comments.mainFrame());
      const target = application.getByRole("button", { name: "Apply", exact: true });
      await target.dispatchEvent("contextmenu", { bubbles: true });
      assert.equal(await comments.evaluate(() => globalThis.testState.contextMenus.length), 0, "synthetic events are ignored");
      await target.click({ button: "right" });
      await waitForState(comments, () => globalThis.testState.contextMenus.length === 1);
      const context = await comments.evaluate(() => globalThis.testState.contextMenus[0]);
      assert.equal(context.target.tag, "button"); assert.equal(context.target.text, "Apply");
      assert.ok(context.target.selector.includes("button:nth-of-type("));
      assert.ok(context.target.bounds.width > 0); assert.ok(context.point.x >= 0 && context.point.x <= 1);
      await application.locator("input").first().fill("private form value");
      await application.locator("input").first().click({ button: "right" });
      await waitForState(comments, () => globalThis.testState.contextMenus.length === 2);
      assert.equal(await comments.evaluate(() => globalThis.testState.contextMenus[1].target.text), "");
      assert.equal(await comments.evaluate(() => JSON.stringify(globalThis.testState.contextMenus).includes("private form value")), false);
      assert.equal(await target.evaluate(element => getComputedStyle(element).cursor), "pointer");
      assert.equal(await application.locator("canvas").evaluate(element => getComputedStyle(element).cursor), "grab");
      await comments.evaluate(() => globalThis.testHosts[0].setSelectionEnabled(true));
      await waitForState(application, () => [document.documentElement, document.querySelector("button"), document.querySelector("input"), document.querySelector("canvas")].every(element => getComputedStyle(element).cursor === "default"), { timeout: 2000 });
      await target.hover();
      await waitForState(comments, () => globalThis.testState.selections.some(event => event.phase === "hover" && event.target?.text === "Apply"));
      const input = application.locator("input").first();
      await input.hover(); await target.hover();
      await waitForState(comments, () => globalThis.testState.selections.at(-1)?.target?.text === "Apply");
      await target.click();
      await waitForState(comments, () => globalThis.testState.selections.some(event => event.phase === "select" && event.target?.text === "Apply"));
      assert.equal(await comments.evaluate(() => globalThis.testState.interactions.includes("action")), false, "selection never activates the application");
      const targetBox = await target.boundingBox();
      await comments.mouse.move(targetBox.x + 2, targetBox.y + 2); await comments.mouse.down();
      await comments.mouse.move(targetBox.x + targetBox.width * .7, targetBox.y + targetBox.height * .8, { steps: 5 });
      assert.equal(await application.locator("html").evaluate(element => getComputedStyle(element).cursor), "default", "pointer capture keeps the arrow during dragging");
      await comments.mouse.up();
      await waitForState(comments, () => globalThis.testState.selections.some(event => event.phase === "select" && event.target === null && event.bounds?.width > 0));
      await comments.keyboard.press("Escape");
      await waitForState(comments, () => globalThis.testState.selections.some(event => event.phase === "cancel"));
      assert.equal(await target.evaluate(element => getComputedStyle(element).cursor), "pointer");
      assert.equal(await application.locator("canvas").evaluate(element => getComputedStyle(element).cursor), "grab");
      await comments.evaluate(() => globalThis.testHosts[0].setSelectionEnabled(true));
      await waitForState(application, () => getComputedStyle(document.querySelector("canvas")).cursor === "default");
      await comments.evaluate(() => globalThis.testHosts[0].setSelectionEnabled(false));
      await waitForState(application, () => getComputedStyle(document.querySelector("canvas")).cursor === "grab");
      await comments.evaluate(() => globalThis.testHosts[0].setSelectionEnabled(true));
      await waitForState(application, () => getComputedStyle(document.querySelector("canvas")).cursor === "default");
      await comments.evaluate(() => globalThis.testHosts[0].sendLifecycle({ type: "hidden" }));
      await waitForState(application, () => getComputedStyle(document.querySelector("canvas")).cursor === "grab");
      await comments.evaluate(() => globalThis.testHosts[0].sendLifecycle({ type: "visible" }));
      await target.click();
      await waitForState(comments, () => globalThis.testState.interactions.includes("action"));
      await comments.evaluate(async () => { for (const slot of globalThis.testSlots) await slot.close(); });
    } finally { await comments.close(); }
    const unsupported = await browser.newPage();
    try {
      let applicationRequests = 0;
      unsupported.on("request", request => { if (new URL(request.url()).pathname === "/app.js") applicationRequests++; });
      await unsupported.route("**/*", async route => {
        const url = new URL(route.request().url());
        if (!url.hostname.endsWith(".localhost")) { await route.continue(); return; }
        const response = await route.fetch({ maxRedirects: 0 });
        const headers = { ...response.headers() }; delete headers["connection-allowlist"];
        await route.fulfill({ response, headers });
      });
      await unsupported.goto(process.argv[3]);
      await waitForState(unsupported, () => globalThis.testState?.error);
      assert.match(await unsupported.evaluate(() => globalThis.testState.error), /browser cannot isolate application network access/u);
      assert.equal(applicationRequests, 0);
      assert.equal(await unsupported.locator("iframe").count(), 0);
      await unsupported.screenshot({ path: join(evidenceDir, "web-unsupported.png") });
    } finally { await unsupported.close(); }
    await verifyNetworkBoundary(browser, process.argv[3]);
    const report = { schema_version: "redevplugin.web_acceptance.v1", evidence_source: "go-host-http-adapter-chromium", browser: browser.version(), checks: { application_method_targeting: true, application_revision_conflict: true, application_agent_undo: true, application_receiver_reload: true, origin_preparation: true, native_modules: true, dynamic_import: true, worker: true, canvas: true, webgl: true, wasm: true, indexeddb: true, native_input_undo_selection: true, independent_origins: true, parent_isolation: true, network_denied: true, receiver_network_boundary: true, service_worker_denied: true, quiesce_acknowledged: true, unsaved_close_protected: true, native_navigation: true, independent_close: true, retained_container_opening: true, unsupported_before_application: true } };
    validateWebEvidence(report);
    await writeFile(join(evidenceDir, "web-acceptance.json"), JSON.stringify(report, null, 2) + "\n");
    assert.deepEqual(errors, []);
    console.log(JSON.stringify({ browser: browser.version(), nativeApplication: state, blocked, independentClose: true }));
  } finally { await browser.close(); }
}
