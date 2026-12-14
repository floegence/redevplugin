import assert from "node:assert/strict";
import { test } from "node:test";
import {
  isPluginRecoveryCurrent,
  defaultPluginSurfaceReloadMax,
  defaultPluginSurfaceReloadWindowMs,
  decodePluginInstallProgressEvent,
  pluginBridgeErrorCodes,
  pluginClientErrorCodes,
  pluginPlatformErrorCodes,
  PluginPlatformClient,
  PluginPlatformRequestError,
  PluginSurfaceReloadLimiter,
  type FetchInitLike,
  type FetchLike,
  type FetchResponseLike,
  type PluginEvent,
  type PluginExternalPackageInspection,
  type PluginRuntimeHealth,
} from "../src/trusted-parent.js";
import { PluginMutationLifecycleError, PluginTransportError } from "../src/errors.js";
import { PluginLocalImportClient } from "../src/local-import.js";
import { createPluginSurfaceScope, registerPluginSurface } from "../src/surface-scope.js";

type FetchCall = {
  input: string;
  init: Omit<FetchInitLike, "body"> & { body?: any };
};

class FakeFetch {
  readonly calls: FetchCall[] = [];
  #responses: Array<{ body: unknown; status: number }> = [];

  push(response: unknown, status?: number): void {
    const inferredStatus = typeof response === "object" && response !== null && "ok" in response && response.ok === false ? 400 : 200;
    this.#responses.push({ body: response, status: status ?? inferredStatus });
  }

  fetch = async (input: string, init: FetchInitLike): Promise<FetchResponseLike> => {
    this.calls.push({ input, init });
    const response = this.#responses.shift() ?? { body: undefined, status: 500 };
    return {
      ok: response.status >= 200 && response.status < 300,
      status: response.status,
      json: async () => response.body,
    };
  };
}

function sessionScopeRevokeResult(state: "fenced" | "draining" | "incomplete" | "complete" = "complete") {
  return {
    state,
    fenced: true as const,
    complete: state === "complete",
    counts: {
      surfaces: 3,
      asset_tickets: 1,
      asset_sessions: 1,
      plugin_gateway_tokens: 1,
      confirmation_tokens: 0,
      handle_grants: 0,
      confirmations: 0,
      executions: 0,
      active_network_requests: 0,
      sockets: 0,
      network_streams: 0,
      storage_hostcalls: 0,
    },
  };
}

function externalPackageInspectionResult(inspectionId: string, pluginInstanceId: string): PluginExternalPackageInspection {
  const assessedAt = "2026-07-23T00:00:00Z";
  const hashes = {
    package_sha256: `sha256:${"a".repeat(64)}`,
    manifest_sha256: `sha256:${"b".repeat(64)}`,
    entries_sha256: `sha256:${"c".repeat(64)}`,
  };
  const sourceProvenance: PluginExternalPackageInspection["source_provenance"] = {
    kind: "package_url",
    source_origin: "https://plugins.example.test",
    source_path: "/containers-2.0.1.redevplugin",
    redirect_chain: [],
    package_sha256: hashes.package_sha256,
    resolved_at: assessedAt,
  };
  const executionApproval: PluginExternalPackageInspection["execution_approval"] = {
    state: "pending",
    reason_codes: ["user_confirmation_required"],
    assessed_at: assessedAt,
  };
  const updateEligibility: PluginExternalPackageInspection["update_eligibility"] = {
    state: "manual_only",
    reason_codes: ["manual_confirmation_required"],
    assessed_at: assessedAt,
  };
  const securitySummary: PluginExternalPackageInspection["security_summary"] = {
    summary_sha256: `sha256:${"d".repeat(64)}`,
    permissions: [{ permission_id: "containers.read", methods: ["containers.list"], required: true, effects: ["read"] }],
    methods: [],
    capability_contracts: [],
    workers: [],
    network: [],
    storage: [],
    secret_refs: [],
    core_actions: [],
    intents: [],
    surfaces: [],
  };
  return {
    inspection_id: inspectionId,
    expires_at: "2026-07-23T00:10:00Z",
    intent: {
      action: "update",
      plugin_instance_id: pluginInstanceId,
      expected_management_revision: 7,
    },
    publisher_id: "example.publisher",
    app_id: "example.containers",
    version: "2.0.1",
    presentation: {
      default_locale: "en",
      locales: [{ locale: "en", app_name: "Containers", summary: "Manage containers", description: [], highlights: [], keywords: [], surfaces: [], settings: [] }],
    },
    presentation_sha256: `sha256:${"e".repeat(64)}`,
    inspected_hashes: hashes,
    source_provenance: sourceProvenance,
    execution_approval: executionApproval,
    update_eligibility: updateEligibility,
    security_summary: securitySummary,
  };
}


test("stable error-code exports separate platform, bridge, and client-only codes", () => {
  assert.equal(pluginPlatformErrorCodes.includes("PLUGIN_JSON_LIMIT_EXCEEDED"), true);
  assert.equal(pluginPlatformErrorCodes.includes("PLUGIN_AUTHORIZATION_REVISION_MISMATCH"), true);
  assert.equal(pluginBridgeErrorCodes.includes("PLUGIN_BRIDGE_HANDSHAKE_REQUIRED"), true);
  assert.equal(pluginBridgeErrorCodes.includes("PLUGIN_BRIDGE_CANCELLED"), true);
  assert.equal(pluginClientErrorCodes.includes("PLUGIN_PLATFORM_REQUEST_FAILED"), true);
  assert.equal((pluginPlatformErrorCodes as readonly string[]).includes("PLUGIN_PLATFORM_REQUEST_FAILED"), false);
  assert.equal((pluginBridgeErrorCodes as readonly string[]).includes("PLUGIN_STREAM_FAILED"), false);
});

test("platform client revokes the authenticated session scope without caller-supplied identity", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: sessionScopeRevokeResult() });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  const result = await client.revokeSessionScope();

  assert.equal(result.state, "complete");
  assert.equal(result.counts.surfaces, 3);
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/session/revoke-scope");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), {});
  assert.equal("revokeSurfaceScope" in client, false);
});

test("successful envelope cannot report an incomplete session revoke", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: sessionScopeRevokeResult("incomplete") });
  let invalidated = 0;
  let unknown = 0;
  const scope = createPluginSurfaceScope();
  registerPluginSurface(scope, "plugin_instance_1", () => undefined, () => { invalidated += 1; });
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { unknown += 1; },
  });

  await assert.rejects(() => client.revokeSessionScope(), (error: unknown) => error instanceof PluginTransportError);
  assert.equal(invalidated, 1);
  assert.equal(unknown, 1);
});

test("committed session teardown failure invalidates locally without reporting unknown outcome", async () => {
  const fetch = new FakeFetch();
  fetch.push({
    ok: false,
    error: {
      code: "PLUGIN_SESSION_TEARDOWN_INCOMPLETE",
      message: "plugin session teardown is incomplete",
      details: { session_scope: sessionScopeRevokeResult("incomplete") },
      mutation_outcome: "committed",
    },
  }, 503);
  let invalidated = 0;
  let unknown = 0;
  const scope = createPluginSurfaceScope();
  registerPluginSurface(scope, "plugin_instance_1", () => undefined, () => { invalidated += 1; });
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { unknown += 1; },
  });

  await assert.rejects(() => client.revokeSessionScope(), (error: unknown) => {
    assert.equal(error instanceof PluginPlatformRequestError, true);
    assert.equal((error as PluginPlatformRequestError).mutationOutcome, "committed");
    return true;
  });
  assert.equal(invalidated, 1);
  assert.equal(unknown, 0);
  assert.equal(fetch.calls.length, 1);
});

test("committed session teardown failure requires exact incomplete scope details", async () => {
  const fetch = new FakeFetch();
  fetch.push({
    ok: false,
    error: {
      code: "PLUGIN_SESSION_TEARDOWN_INCOMPLETE",
      message: "plugin session teardown is incomplete",
      details: {},
      mutation_outcome: "committed",
    },
  }, 503);
  let invalidated = 0;
  let unknown = 0;
  const scope = createPluginSurfaceScope();
  registerPluginSurface(scope, "plugin_instance_1", () => undefined, () => { invalidated += 1; });
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { unknown += 1; },
  });

  await assert.rejects(() => client.revokeSessionScope(), (error: unknown) =>
    error instanceof PluginTransportError && error.mutationOutcome === "unknown"
  );
  assert.equal(invalidated, 1);
  assert.equal(unknown, 1);
});

test("not-committed session revoke preserves local surfaces without unknown notification", async () => {
  const fetch = new FakeFetch();
  fetch.push({
    ok: false,
    error: {
      code: "PLUGIN_ADAPTER_FAILURE",
      message: "session close was rejected before commit",
      details: {},
      mutation_outcome: "not_committed",
    },
  }, 503);
  let invalidated = 0;
  let unknown = 0;
  const scope = createPluginSurfaceScope();
  const unregister = registerPluginSurface(scope, "plugin_instance_1", () => undefined, () => { invalidated += 1; });
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { unknown += 1; },
  });

  await assert.rejects(() => client.revokeSessionScope(), (error: unknown) =>
    error instanceof PluginPlatformRequestError && error.mutationOutcome === "not_committed"
  );
  assert.equal(invalidated, 0);
  assert.equal(unknown, 0);
  unregister();
});

test("post-dispatch session revoke abort invalidates locally and reports unknown once", async () => {
  const controller = new AbortController();
  let calls = 0;
  const fetch: FetchLike = (_input, init) => new Promise((_resolve, reject) => {
    calls += 1;
    init.signal?.addEventListener("abort", () => reject(init.signal?.reason), { once: true });
  });
  let invalidated = 0;
  let unknown = 0;
  const scope = createPluginSurfaceScope();
  registerPluginSurface(scope, "plugin_instance_1", () => undefined, () => { invalidated += 1; });
  const client = new PluginPlatformClient({
    fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { unknown += 1; },
  });
  const revocation = client.revokeSessionScope({ signal: controller.signal });
  assert.equal(calls, 1);
  controller.abort("session closed while request was in flight");

  await assert.rejects(revocation, (error: unknown) =>
    error instanceof PluginTransportError && error.mutationOutcome === "unknown"
  );
  assert.equal(invalidated, 1);
  assert.equal(unknown, 1);
});

test("pre-aborted session revoke remains not committed and preserves local surfaces", async () => {
  const fetch = new FakeFetch();
  const controller = new AbortController();
  controller.abort("session close cancelled before dispatch");
  let invalidated = 0;
  let unknown = 0;
  const scope = createPluginSurfaceScope();
  const unregister = registerPluginSurface(scope, "plugin_instance_1", () => undefined, () => { invalidated += 1; });
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { unknown += 1; },
  });

  await assert.rejects(client.revokeSessionScope({ signal: controller.signal }), (error: unknown) =>
    error instanceof PluginTransportError && error.mutationOutcome === "not_committed"
  );
  assert.equal(fetch.calls.length, 0);
  assert.equal(invalidated, 0);
  assert.equal(unknown, 0);
  unregister();
});

test("invalid session revoke result is unknown and invalidates local surfaces", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: { ...sessionScopeRevokeResult(), unexpected: true } });
  let invalidated = 0;
  let unknown = 0;
  const scope = createPluginSurfaceScope();
  registerPluginSurface(scope, "plugin_instance_1", () => undefined, () => { invalidated += 1; });
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { unknown += 1; },
  });

  await assert.rejects(client.revokeSessionScope(), (error: unknown) =>
    error instanceof PluginTransportError && error.mutationOutcome === "unknown"
  );
  assert.equal(invalidated, 1);
  assert.equal(unknown, 1);
});

test("session revoke result validation is exact and JavaScript-safe", async () => {
  const withoutExecutions = sessionScopeRevokeResult() as Record<string, any>;
  const incompleteCounts = { ...withoutExecutions.counts };
  delete incompleteCounts.executions;
  const invalidResults = [
    { ...sessionScopeRevokeResult(), state: "active", complete: false },
    { ...sessionScopeRevokeResult(), complete: false },
    { ...sessionScopeRevokeResult(), counts: incompleteCounts },
    { ...sessionScopeRevokeResult(), counts: { ...sessionScopeRevokeResult().counts, executions: -1 } },
    { ...sessionScopeRevokeResult(), counts: { ...sessionScopeRevokeResult().counts, executions: Number.MAX_SAFE_INTEGER + 1 } },
    { ...sessionScopeRevokeResult(), counts: { ...sessionScopeRevokeResult().counts, operations: 0 } },
  ];

  for (const data of invalidResults) {
    const fetch = new FakeFetch();
    fetch.push({ ok: true, data });
    let invalidated = 0;
    let unknown = 0;
    const scope = createPluginSurfaceScope();
    registerPluginSurface(scope, "plugin_instance_1", () => undefined, () => { invalidated += 1; });
    const client = new PluginPlatformClient({
      fetch: fetch.fetch,
      surfaceScope: scope,
      onMutationOutcomeUnknown: () => { unknown += 1; },
    });

    await assert.rejects(client.revokeSessionScope(), (error: unknown) =>
      error instanceof PluginTransportError && error.mutationOutcome === "unknown"
    );
    assert.equal(invalidated, 1);
    assert.equal(unknown, 1);
  }
});

test("platform response reader ignores unknown optional envelope fields", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: sessionScopeRevokeResult(), future_trace: "trace_1" });
  let invalidated = 0;
  let unknown = 0;
  const scope = createPluginSurfaceScope();
  registerPluginSurface(scope, "plugin_instance_1", () => undefined, () => { invalidated += 1; });
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { unknown += 1; },
  });

  const result = await client.revokeSessionScope();

  assert.equal(result.state, "complete");
  assert.equal(invalidated, 1);
  assert.equal(unknown, 0);
});

test("platform error reader ignores unknown envelope fields but keeps typed details closed", async () => {
  const forwardCompatible = new FakeFetch();
  forwardCompatible.push({
    ok: false,
    future_trace: "trace_1",
    error: {
      code: "PLUGIN_RUNTIME_UNAVAILABLE",
      message: "runtime unavailable",
      details: {},
      future_retry_hint: "later",
    },
  });
  await assert.rejects(
    new PluginPlatformClient({ fetch: forwardCompatible.fetch }).catalog(),
    (error: unknown) => error instanceof PluginPlatformRequestError && error.errorCode === "PLUGIN_RUNTIME_UNAVAILABLE",
  );

  const unsafeDetails = new FakeFetch();
  unsafeDetails.push({
    ok: false,
    error: {
      code: "PLUGIN_MANAGEMENT_REVISION_MISMATCH",
      message: "revision changed",
      details: {
        plugin_instance_id: "plugin_instance_1",
        expected_management_revision: 1,
        actual_management_revision: 2,
        future_authority_input: true,
      },
    },
  });
  await assert.rejects(
    new PluginPlatformClient({ fetch: unsafeDetails.fetch }).catalog(),
    (error: unknown) => error instanceof PluginTransportError,
  );
});

test("concurrent session revokes invalidate each local surface exactly once", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: sessionScopeRevokeResult() });
  fetch.push({ ok: true, data: sessionScopeRevokeResult() });
  const invalidated: string[] = [];
  const scope = createPluginSurfaceScope();
  registerPluginSurface(scope, "plugin_instance_1", () => undefined, () => { invalidated.push("one"); });
  registerPluginSurface(scope, "plugin_instance_2", () => undefined, () => { invalidated.push("two"); });
  const client = new PluginPlatformClient({ fetch: fetch.fetch, surfaceScope: scope });

  await Promise.all([client.revokeSessionScope(), client.revokeSessionScope()]);

  assert.deepEqual(invalidated.sort(), ["one", "two"]);
  assert.equal(fetch.calls.length, 2);
});

test("surface reload limiter caps consecutive automatic reloads", () => {
  let now = 1_000;
  const limiter = new PluginSurfaceReloadLimiter({ now: () => now });

  assert.equal(defaultPluginSurfaceReloadMax, 2);
  assert.equal(defaultPluginSurfaceReloadWindowMs, 30_000);
  assert.deepEqual(limiter.recordCrash(), {
    allowed: true,
    attempt: 1,
    remaining: 1,
    windowStartedAtMs: 1_000,
  });
  now += 1_000;
  assert.deepEqual(limiter.recordCrash(), {
    allowed: true,
    attempt: 2,
    remaining: 0,
    windowStartedAtMs: 1_000,
  });
  assert.deepEqual(limiter.state, {
    reloads: 2,
    remaining: 0,
    windowStartedAtMs: 1_000,
    nextRetryAtMs: 31_000,
  });
  now += 1_000;
  assert.deepEqual(limiter.recordCrash(), {
    allowed: false,
    attempt: 3,
    remaining: 0,
    windowStartedAtMs: 1_000,
    nextRetryAtMs: 31_000,
    reason: "reload_limit_exceeded",
  });
});

test("surface reload limiter resets on healthy load or a new window", () => {
  const limiter = new PluginSurfaceReloadLimiter({ maxReloads: 1, windowMs: 100 });

  assert.deepEqual(limiter.recordCrash(10), {
    allowed: true,
    attempt: 1,
    remaining: 0,
    windowStartedAtMs: 10,
  });
  assert.equal(limiter.recordCrash(99).allowed, false);
  assert.deepEqual(limiter.recordCrash(110), {
    allowed: true,
    attempt: 1,
    remaining: 0,
    windowStartedAtMs: 110,
  });

  limiter.recordHealthyLoad();
  assert.deepEqual(limiter.state, {
    reloads: 0,
    remaining: 1,
    windowStartedAtMs: undefined,
    nextRetryAtMs: undefined,
  });
  assert.deepEqual(limiter.recordCrash(120), {
    allowed: true,
    attempt: 1,
    remaining: 0,
    windowStartedAtMs: 120,
  });

  limiter.reset();
  assert.equal(limiter.state.reloads, 0);
});

test("surface reload limiter supports fail-closed zero cap", () => {
  const limiter = new PluginSurfaceReloadLimiter({ maxReloads: 0, windowMs: 500 });

  assert.deepEqual(limiter.recordCrash(50), {
    allowed: false,
    attempt: 1,
    remaining: 0,
    windowStartedAtMs: 50,
    nextRetryAtMs: 550,
    reason: "reload_limit_exceeded",
  });
  assert.deepEqual(limiter.state, {
    reloads: 0,
    remaining: 0,
    windowStartedAtMs: 50,
    nextRetryAtMs: 550,
  });
});

test("surface reload limiter rejects invalid timing options", () => {
  assert.throws(() => new PluginSurfaceReloadLimiter({ maxReloads: -1 }), /maxReloads/);
  assert.throws(() => new PluginSurfaceReloadLimiter({ maxReloads: 1.5 }), /maxReloads/);
  assert.throws(() => new PluginSurfaceReloadLimiter({ windowMs: 0 }), /windowMs/);
  assert.throws(() => new PluginSurfaceReloadLimiter({ windowMs: Number.POSITIVE_INFINITY }), /windowMs/);
  const limiter = new PluginSurfaceReloadLimiter();
  assert.throws(() => limiter.recordCrash(Number.NaN), /nowMs/);
});

test("platform client forwards per-call abort signals without changing absolute API bases", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: { plugins: [] } });
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", plugin_id: "com.example.plugin", version: "1.0.0", active_fingerprint: "sha256:a", enable_state: "enabled" } });
  const controller = new AbortController();
  const client = new PluginPlatformClient({
    apiBaseURL: "https://host.example/plugin-api/",
    fetch: fetch.fetch,
  });

  await client.catalog({ signal: controller.signal });
  await client.enablePlugin({ plugin_instance_id: "plugin_instance_1", expected_management_revision: 3 }, { signal: controller.signal });

  assert.equal(fetch.calls[0]?.input, "https://host.example/plugin-api/_redevplugin/api/plugins/catalog/query");
  assert.equal(fetch.calls[1]?.input, "https://host.example/plugin-api/_redevplugin/api/plugins/enable");
  assert.equal(fetch.calls[0]?.init.signal, controller.signal);
  assert.equal(fetch.calls[1]?.init.signal, controller.signal);
});

test("platform client sends reads through closed POST query bodies", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: { plugins: [] } });
  fetch.push({ ok: true, data: ["release"] });
  fetch.push({ ok: true, data: { executions: [] } });
  fetch.push({ ok: true, data: { execution_id: "execution_1", plugin_instance_id: "plugin_instance_1", kind: "operation", status: "completed", cursor: 0, cancelable: true, created_at: "2026-06-30T00:00:00Z", updated_at: "2026-06-30T00:00:00Z", terminal_at: "2026-06-30T00:00:00Z" } });
  fetch.push({ ok: true, data: {
    plugin_instance_id: "plugin_instance_1",
    scope: "user",
    schema_version: 1,
    values_revision: 1,
    values: {},
    secret_metadata: [],
  } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const controller = new AbortController();

  await client.catalog();
  await client.features({ signal: controller.signal });
  await client.listExecutions({ plugin_instance_id: "plugin_instance_1", limit: 25 });
  await client.getExecution("execution/1", { signal: controller.signal });
  await client.getSettings("plugin instance/1", "user");

  assert.deepEqual(fetch.calls.map((call) => ({
    input: call.input,
    method: call.init.method,
    contentType: call.init.headers["Content-Type"],
    body: JSON.parse(call.init.body ?? "null"),
  })), [
    {
      input: "/_redevplugin/api/plugins/catalog/query",
      method: "POST",
      contentType: "application/json",
      body: {},
    },
    {
      input: "/_redevplugin/api/plugins/features/query",
      method: "POST",
      contentType: "application/json",
      body: {},
    },
    {
      input: "/_redevplugin/api/plugins/executions/query",
      method: "POST",
      contentType: "application/json",
      body: { plugin_instance_id: "plugin_instance_1", limit: 25 },
    },
    {
      input: "/_redevplugin/api/plugins/executions/execution%2F1/query",
      method: "POST",
      contentType: "application/json",
      body: {},
    },
    {
      input: "/_redevplugin/api/plugins/plugin%20instance%2F1/settings/query",
      method: "POST",
      contentType: "application/json",
      body: { scope: "user" },
    },
  ]);
  assert.equal(fetch.calls[1]?.init.signal, controller.signal);
  assert.equal(fetch.calls[3]?.init.signal, controller.signal);
});

test("pre-aborted platform queries do not dispatch or report mutation outcome", async () => {
  const calls: FetchCall[] = [];
  const fetch: FetchLike = async (input, init) => {
    calls.push({ input, init });
    throw init.signal?.reason ?? new Error("aborted");
  };
  const controller = new AbortController();
  controller.abort("cancel query");
  const client = new PluginPlatformClient({ fetch });

  await assert.rejects(
    client.catalog({ signal: controller.signal }),
    (error) => error instanceof PluginTransportError && error.mutationOutcome === undefined,
  );
  assert.equal(calls.length, 0);
});

test("in-flight platform query abort remains safe and preserves surface scope", async () => {
  const calls: FetchCall[] = [];
  const fetch: FetchLike = (input, init) => new Promise((_resolve, reject) => {
    calls.push({ input, init });
    init.signal?.addEventListener("abort", () => reject(init.signal?.reason), { once: true });
  });
  const scope = createPluginSurfaceScope();
  let disposed = 0;
  let unknownOutcomes = 0;
  const unregister = registerPluginSurface(scope, "plugin_instance_1", () => { disposed += 1; }, () => undefined);
  const client = new PluginPlatformClient({
    fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { unknownOutcomes += 1; },
  });
  const controller = new AbortController();
  const pending = client.catalog({ signal: controller.signal });
  controller.abort("cancel in-flight query");

  await assert.rejects(
    pending,
    (error) => error instanceof PluginTransportError && error.mutationOutcome === undefined,
  );
  assert.equal(calls.length, 1);
  assert.equal(disposed, 0);
  assert.equal(unknownOutcomes, 0);
  unregister();
});

test("external package inspection uses the closed management path and body", async () => {
  const fetch = new FakeFetch();
  const inspection = externalPackageInspectionResult("inspection_1", "plugin_instance_1");
  fetch.push({ ok: true, data: inspection });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const request = {
    intent: {
      action: "update" as const,
      plugin_instance_id: "plugin_instance_1",
      expected_management_revision: 7,
    },
    source: {
      kind: "github_repository" as const,
      url: "https://github.com/example/containers-plugin",
      tag: "v2.0.1",
    },
  };

  const result = await client.inspectExternalPackage(request);

  assert.equal(result.inspection_id, "inspection_1");
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/external-packages/inspect");
  assert.equal(fetch.calls[0]?.init.method, "POST");
  assert.equal(fetch.calls[0]?.init.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), request);
});

test("uploaded external package install inspection sends the Blob as a raw authenticated body", async () => {
  const fetch = new FakeFetch();
  const inspection = externalPackageInspectionResult("inspection_upload_install", "plugin_instance_generated");
  inspection.intent = { action: "install", plugin_instance_id: "plugin_instance_generated" } as any;
  inspection.source_provenance = {
    kind: "package_upload",
    upload_id: "upload_opaque_1",
    package_sha256: inspection.inspected_hashes.package_sha256,
    resolved_at: "2026-07-23T00:00:00Z",
  } as any;
  fetch.push({ ok: true, data: inspection });
  const client = new PluginPlatformClient({ fetch: fetch.fetch, apiBaseURL: "https://redeven.example.test/" });
  const packageBlob = new Blob(["package bytes"], { type: "application/octet-stream" });

  const result = await client.inspectUploadedExternalPackage({ action: "install" }, packageBlob);

  assert.equal(result.source_provenance.kind, "package_upload");
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0]?.input, "https://redeven.example.test/_redevplugin/api/plugins/external-packages/upload/inspect");
  assert.equal(fetch.calls[0]?.init.method, "POST");
  assert.equal(fetch.calls[0]?.init.body, packageBlob);
  assert.equal(fetch.calls[0]?.init.headers["Accept"], "application/json");
  assert.equal(fetch.calls[0]?.init.headers["Content-Type"], "application/vnd.redevplugin.package+zip");
  assert.equal(fetch.calls[0]?.init.headers["X-ReDevPlugin-Expected-Management-Revision"], undefined);
  assert.equal(fetch.calls[0]?.init.credentials, "same-origin");
});

test("uploaded external package update inspection uses the encoded target and exact revision header without surface teardown", async () => {
  const fetch = new FakeFetch();
  const inspection = externalPackageInspectionResult("inspection_upload_update", "plugin instance target");
  inspection.source_provenance = {
    kind: "package_upload",
    upload_id: "upload_opaque_2",
    package_sha256: inspection.inspected_hashes.package_sha256,
    resolved_at: "2026-07-23T00:00:00Z",
  } as any;
  fetch.push({ ok: true, data: inspection });
  const scope = createPluginSurfaceScope();
  let disposed = 0;
  const unregister = registerPluginSurface(scope, "plugin instance target", () => { disposed += 1; }, () => undefined);
  const client = new PluginPlatformClient({ fetch: fetch.fetch, surfaceScope: scope });
  const packageBlob = new Blob(["updated package bytes"]);

  await client.inspectUploadedExternalPackage({
    action: "update",
    plugin_instance_id: "plugin instance target",
    expected_management_revision: 9007199254740991,
    allow_source_change: true,
  }, packageBlob);

  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/plugin%20instance%20target/external-packages/upload/inspect");
  assert.equal(fetch.calls[0]?.init.method, "PUT");
  assert.equal(fetch.calls[0]?.init.body, packageBlob);
  assert.equal(fetch.calls[0]?.init.headers["X-ReDevPlugin-Expected-Management-Revision"], "9007199254740991");
  assert.equal(fetch.calls[0]?.init.headers["X-ReDevPlugin-Allow-Source-Change"], "true");
  assert.equal(disposed, 0);
  unregister();
});

test("uploaded external package inspection rejects aborted dispatch and invalid closed inputs", async () => {
  const fetch = new FakeFetch();
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const packageBlob = new Blob(["package bytes"]);
  const controller = new AbortController();
  controller.abort("cancel upload");

  await assert.rejects(
    client.inspectUploadedExternalPackage({ action: "install" }, packageBlob, { signal: controller.signal }),
    (error: unknown) => error instanceof PluginTransportError && error.mutationOutcome === "not_committed",
  );
  await assert.rejects(
    client.inspectUploadedExternalPackage({ action: "unsupported" } as any, packageBlob),
    (error: unknown) => error instanceof TypeError,
  );
  await assert.rejects(
    client.inspectUploadedExternalPackage({ action: "install", plugin_instance_id: "unexpected" } as any, packageBlob),
    (error: unknown) => error instanceof TypeError,
  );
  await assert.rejects(
    client.inspectUploadedExternalPackage({
      action: "update",
      plugin_instance_id: " plugin_instance_1 ",
      expected_management_revision: 1,
    }, packageBlob),
    (error: unknown) => error instanceof TypeError,
  );
  for (const pluginInstanceId of ["plugin/instance", ".hidden"]) {
    await assert.rejects(
      client.inspectUploadedExternalPackage({
        action: "update",
        plugin_instance_id: pluginInstanceId,
        expected_management_revision: 1,
      }, packageBlob),
      (error: unknown) => error instanceof TypeError,
    );
  }
  for (const expectedManagementRevision of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    await assert.rejects(
      client.inspectUploadedExternalPackage({
        action: "update",
        plugin_instance_id: "plugin_instance_1",
        expected_management_revision: expectedManagementRevision,
      }, packageBlob),
      (error: unknown) => error instanceof TypeError,
    );
  }
  await assert.rejects(
    client.inspectUploadedExternalPackage({ action: "install" }, "not-a-blob" as any),
    (error: unknown) => error instanceof TypeError,
  );
  assert.equal(fetch.calls.length, 0);
});

test("automatic-update preferences preserve live surfaces for successful and uncertain writes", async () => {
  for (const success of [true, false]) {
    const fetch = new FakeFetch();
    fetch.push(success
      ? { ok: true, data: { plugin_instance_id: "plugin_instance_target", automatic_updates: true } }
      : { ok: false, error: { code: "PLUGIN_ADAPTER_FAILURE", message: "Preference persistence outcome is unknown", details: {}, mutation_outcome: "unknown" } }, success ? 200 : 503);
    const scope = createPluginSurfaceScope();
    let disposed = 0;
    let invalidated = 0;
    const unregister = registerPluginSurface(scope, "plugin_instance_target", () => { disposed += 1; }, () => { invalidated += 1; });
    const client = new PluginPlatformClient({ fetch: fetch.fetch, surfaceScope: scope });
    const result = client.setAutomaticUpdates({ plugin_instance_id: "plugin_instance_target", expected_management_revision: 7, enabled: true });
    if (success) await result;
    else await assert.rejects(result, (error: unknown) => error instanceof PluginPlatformRequestError && error.mutationOutcome === "unknown");
    assert.equal(disposed, 0);
    assert.equal(invalidated, 0);
    assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/updates/preferences");
    unregister();
  }
});

test("installing an inspected external package binds the exact package hash and disposes only its plugin scope", async () => {
  const fetch = new FakeFetch();
  const inspection = externalPackageInspectionResult("inspection_install", "plugin_instance_target");
  fetch.push({ ok: true, data: inspection });
  fetch.push({ ok: true, data: {execution:{status:"running",plugin_instance_id:"plugin_instance_target"}, mutation_outcome:"unknown"} });
  const scope = createPluginSurfaceScope();
  let targetDisposed = 0;
  let unrelatedDisposed = 0;
  registerPluginSurface(scope, "plugin_instance_target", () => { targetDisposed += 1; }, () => undefined);
  const unregisterUnrelated = registerPluginSurface(scope, "plugin_instance_unrelated", () => { unrelatedDisposed += 1; }, () => undefined);
  const client = new PluginPlatformClient({ fetch: fetch.fetch, surfaceScope: scope });
  await client.inspectExternalPackage({
    intent: { action: "update", plugin_instance_id: "plugin_instance_target", expected_management_revision: 7 },
    source: { kind: "package_url", url: "https://plugins.example.test/containers-2.0.1.redevplugin" },
  });

  const result = await client.startInspectedInstall({
request_id:"install-test",
    inspection_id: "inspection_install",
    expected_package_sha256: inspection.inspected_hashes.package_sha256,
  });

  assert.equal(result.execution.plugin_instance_id, "plugin_instance_target");
  assert.equal(targetDisposed, 1);
  assert.equal(unrelatedDisposed, 0);
  assert.equal(fetch.calls[1]?.input, "/_redevplugin/api/plugins/external-packages/install-operations");
  assert.deepEqual(JSON.parse(fetch.calls[1]?.init.body ?? ""), {
    request_id:"install-test",
    inspection_id: "inspection_install",
    expected_package_sha256: inspection.inspected_hashes.package_sha256,
  });
  unregisterUnrelated();
});

test("a rejected inspected-package install preserves the target surface", async () => {
  const fetch = new FakeFetch();
  const inspection = externalPackageInspectionResult("inspection_not_committed", "plugin_instance_target");
  fetch.push({ ok: true, data: inspection });
  fetch.push({
    ok: false,
    error: {
      code: "PLUGIN_ADAPTER_FAILURE",
      message: "external package install was rejected before durable mutation",
      details: {},
      mutation_outcome: "not_committed",
    },
  }, 503);
  const scope = createPluginSurfaceScope();
  let disposed = 0;
  const unregister = registerPluginSurface(scope, "plugin_instance_target", () => { disposed += 1; }, () => undefined);
  const unknownTargets: Array<string | undefined> = [];
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: (pluginInstanceId) => unknownTargets.push(pluginInstanceId),
  });
  await client.inspectExternalPackage({
    intent: { action: "update", plugin_instance_id: "plugin_instance_target", expected_management_revision: 7 },
    source: { kind: "package_url", url: "https://plugins.example.test/containers-2.0.1.redevplugin" },
  });

  await assert.rejects(
    client.startInspectedInstall({
request_id:"install-test",
      inspection_id: "inspection_not_committed",
      expected_package_sha256: inspection.inspected_hashes.package_sha256,
    }),
    (error: unknown) => error instanceof PluginPlatformRequestError && error.mutationOutcome === "not_committed",
  );
  assert.equal(disposed, 0);
  assert.deepEqual(unknownTargets, []);
  unregister();
});

test("an unknown inspected-package install disposes the inspected target and notifies the observer", async () => {
  const fetch = new FakeFetch();
  const inspection = externalPackageInspectionResult("inspection_unknown", "plugin_instance_target");
  fetch.push({ ok: true, data: inspection });
  fetch.push({
    ok: false,
    error: {
      code: "PLUGIN_ADAPTER_FAILURE",
      message: "external package install outcome is unknown",
      details: {},
      mutation_outcome: "unknown",
    },
  }, 503);
  const scope = createPluginSurfaceScope();
  let targetDisposed = 0;
  let unrelatedDisposed = 0;
  registerPluginSurface(scope, "plugin_instance_target", () => { targetDisposed += 1; }, () => undefined);
  const unregisterUnrelated = registerPluginSurface(scope, "plugin_instance_unrelated", () => { unrelatedDisposed += 1; }, () => undefined);
  const unknownTargets: Array<string | undefined> = [];
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: (pluginInstanceId) => unknownTargets.push(pluginInstanceId),
  });
  await client.inspectExternalPackage({
    intent: { action: "update", plugin_instance_id: "plugin_instance_target", expected_management_revision: 7 },
    source: { kind: "package_url", url: "https://plugins.example.test/containers-2.0.1.redevplugin" },
  });

  await assert.rejects(
    client.startInspectedInstall({
request_id:"install-test",
      inspection_id: "inspection_unknown",
      expected_package_sha256: inspection.inspected_hashes.package_sha256,
    }),
    (error: unknown) => error instanceof PluginPlatformRequestError && error.mutationOutcome === "unknown",
  );
  assert.equal(targetDisposed, 1);
  assert.equal(unrelatedDisposed, 0);
  assert.deepEqual(unknownTargets, ["plugin_instance_target"]);
  unregisterUnrelated();
});

test("external package client exposes no durable commit or query lifecycle", () => {
  const client = new PluginPlatformClient({ fetch: new FakeFetch().fetch });
  assert.equal("commitExternalPackage" in client, false);
  assert.equal("queryExternalPackageCommit" in client, false);
});


test("release install progress decoder requires explicit failure retryability", () => {
  const event = {
    execution_id: "release_install_1",
    sequence: 4,
    kind: "terminal" as const,
    payload: {
      install_progress: {
        task_id: "release_install_1",
        request_id: "request_1",
        stage: "install",
        status: "failed",
        failure_code: "PLUGIN_INTERNAL_FAILURE",
        failure_stage: "install",
        retryable: true,
      },
    },
  } satisfies PluginEvent;
  assert.deepEqual(decodePluginInstallProgressEvent(event), event.payload.install_progress);
  const nonRetryable = {
    ...event,
    payload: {
      install_progress: {
        ...event.payload.install_progress,
        failure_code: "PLUGIN_RUNTIME_VERSION_MISMATCH",
        retryable: false,
      },
    },
  } satisfies PluginEvent;
  assert.equal(decodePluginInstallProgressEvent(nonRetryable)?.retryable, false);

  const running = {
    execution_id: "release_install_1",
    sequence: 2,
    kind: "progress" as const,
    payload: {
      install_progress: {
        task_id: "release_install_1",
        request_id: "request_1",
        stage: "download" as const,
        status: "running" as const,
        completed: 2,
        total: 4,
      },
    },
  } satisfies PluginEvent;
  assert.deepEqual(decodePluginInstallProgressEvent(running), running.payload.install_progress);

  const missingRetryable = {
    execution_id: "release_install_1",
    sequence: 4,
    kind: "terminal" as const,
    payload: {
      install_progress: {
        task_id: "release_install_1",
        request_id: "request_1",
        stage: "install" as const,
        status: "failed" as const,
        failure_code: "PLUGIN_INTERNAL_FAILURE",
        failure_stage: "install" as const,
      },
    },
  } satisfies PluginEvent;
  assert.equal(decodePluginInstallProgressEvent(missingRetryable), undefined);

  assert.equal(decodePluginInstallProgressEvent({
    ...event,
    execution_id: "different_execution",
  }), undefined);
  assert.equal(decodePluginInstallProgressEvent({
    ...running,
    payload: {
      install_progress: {
        ...running.payload.install_progress,
        completed: 5,
      },
    },
  }), undefined);
  assert.equal(decodePluginInstallProgressEvent({
    ...event,
    payload: {
      install_progress: {
        ...event.payload.install_progress,
        failure_stage: "verify",
      },
    },
  }), undefined);
  assert.equal(decodePluginInstallProgressEvent({
    execution_id: "ordinary_operation",
    sequence: 1,
    kind: "progress",
    payload: { step: 1 },
  }), undefined);
});

test("release install execution listing uses the closed platform filter", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: { executions: [], next_cursor: 0 } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  await client.listPluginInstallExecutions({ plugin_instance_id: "plugin_1", cursor: 20, limit: 50 });

  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), {
    plugin_instance_id: "plugin_1",
    cursor: 20,
    limit: 50,
    operation_scope: "plugin_install",
  });
});

test("platform client reads and patches plugin settings through host API", async () => {
  const fetch = new FakeFetch();
  fetch.push({
    ok: true,
    data: {
      plugin_instance_id: "plugin_instance_1",
      scope: "user",
      schema_version: 1,
      fields: [{ key: "default_engine", type: "select", label: "Default engine", scope: "user", options: ["docker", "podman"] }],
      values_revision: 7,
    },
  });
  fetch.push({
    ok: true,
    data: {
      plugin_instance_id: "plugin_instance_1",
      scope: "environment",
      schema_version: 1,
      values_revision: 4,
      values: { default_engine: "docker" },
      secret_metadata: [],
    },
  });
  fetch.push({
    ok: true,
    data: {
      plugin_instance_id: "plugin_instance_1",
      scope: "user",
      schema_version: 1,
      values_revision: 8,
      values: { default_engine: "podman" },
      secret_metadata: [{ key: "registry_token", secret_ref: "registry_token", scope: "user", bound: true, updated_at: "2026-06-30T00:00:00Z" }],
    },
  });
  const client = new PluginPlatformClient({
    apiBaseURL: "https://host.example/",
    fetch: fetch.fetch,
  });

  const schema = await client.getSettingsSchema("plugin instance/1", "user");
  const snapshot = await client.getSettings("plugin instance/1", "environment");
  const patched = await client.patchSettings("plugin instance/1", {
    scope: "user",
    expected_values_revision: 7,
    set: { default_engine: "podman" },
    remove: ["unused_setting"],
  });

  assert.equal(schema.fields[0]?.key, "default_engine");
  assert.equal(snapshot.scope, "environment");
  assert.equal(patched.values.default_engine, "podman");
  assert.equal(fetch.calls[0]?.input, "https://host.example/_redevplugin/api/plugins/plugin%20instance%2F1/settings/schema/query");
  assert.equal(fetch.calls[0]?.init.method, "POST");
  assert.equal(fetch.calls[0]?.init.headers["Accept"], "application/json");
  assert.equal(fetch.calls[0]?.init.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), { scope: "user" });
  assert.equal(fetch.calls[0]?.init.headers["X-ReDevPlugin-Owner-Session-Hash"], undefined);
  assert.equal(fetch.calls[1]?.input, "https://host.example/_redevplugin/api/plugins/plugin%20instance%2F1/settings/query");
  assert.equal(fetch.calls[1]?.init.method, "POST");
  assert.deepEqual(JSON.parse(fetch.calls[1]?.init.body ?? ""), { scope: "environment" });
  assert.equal(fetch.calls[2]?.input, "https://host.example/_redevplugin/api/plugins/plugin%20instance%2F1/settings");
  assert.equal(fetch.calls[2]?.init.method, "PATCH");
  assert.equal(fetch.calls[2]?.init.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(fetch.calls[2]?.init.body ?? ""), {
    scope: "user",
    expected_values_revision: 7,
    set: { default_engine: "podman" },
    remove: ["unused_setting"],
  });
});

test("platform client manages plugin lifecycle routes", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", plugin_id: "com.example.plugin", version: "1.0.0", active_fingerprint: "sha256:a", enable_state: "enabled" } });
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", plugin_id: "com.example.plugin", version: "2.0.0", active_fingerprint: "sha256:b", enable_state: "enabled" } });
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", plugin_id: "com.example.plugin", version: "1.0.0", active_fingerprint: "sha256:a", enable_state: "enabled" } });
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", plugin_id: "com.example.plugin", version: "1.0.0", active_fingerprint: "sha256:a", enable_state: "enabled" } });
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", plugin_id: "com.example.plugin", version: "1.0.0", active_fingerprint: "sha256:a", enable_state: "disabled_by_user", disabled_reason: "admin" } });
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", plugin_id: "com.example.plugin", version: "1.0.0", active_fingerprint: "sha256:a", enable_state: "disabled_by_user" } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const localImportClient = new PluginLocalImportClient({ fetch: fetch.fetch });
  const uploadController = new AbortController();

  assert.equal("importLocalPackage" in client, false);
  assert.equal("updateLocalPackage" in client, false);

	const installed = await localImportClient.importLocalPackage("plugin_instance_1", new Blob(["pkg"]), {
		signal: uploadController.signal,
  });
  const updated = await localImportClient.updateLocalPackage("plugin_instance_1", 1, new Blob(["pkg2"]));
  const downgraded = await client.downgradePlugin({ plugin_instance_id: "plugin_instance_1", version: "1.0.0", expected_management_revision: 2 });
  const enabled = await client.enablePlugin({ plugin_instance_id: "plugin_instance_1", expected_management_revision: 3 });
  const disabled = await client.disablePlugin({ plugin_instance_id: "plugin_instance_1", expected_management_revision: 4, reason: "admin" });
  const uninstalled = await client.uninstallPlugin({ plugin_instance_id: "plugin_instance_1", expected_management_revision: 5, delete_data: true });

  assert.equal(installed.enable_state, "enabled");
  assert.equal(updated.version, "2.0.0");
  assert.equal(downgraded.version, "1.0.0");
  assert.equal(enabled.enable_state, "enabled");
  assert.equal(disabled.disabled_reason, "admin");
  assert.equal(uninstalled.enable_state, "disabled_by_user");
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/plugin_instance_1/local-import");
  assert.equal(fetch.calls[0]?.init.body instanceof Blob, true);
  assert.equal(fetch.calls[0]?.init.signal, uploadController.signal);
  assert.equal(fetch.calls[0]?.init.headers["Content-Type"], "application/vnd.redevplugin.package+zip");
  assert.equal(fetch.calls[0]?.init.headers["X-ReDevPlugin-Expected-Management-Revision"], undefined);
  assert.equal(fetch.calls[1]?.input, "/_redevplugin/api/plugins/plugin_instance_1/local-import");
  assert.equal(fetch.calls[1]?.init.body instanceof Blob, true);
  assert.equal(fetch.calls[1]?.init.headers["X-ReDevPlugin-Expected-Management-Revision"], "1");
  assert.equal(fetch.calls[2]?.input, "/_redevplugin/api/plugins/downgrade");
  assert.deepEqual(JSON.parse(fetch.calls[2]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_1", version: "1.0.0", expected_management_revision: 2 });
  assert.equal(fetch.calls[3]?.input, "/_redevplugin/api/plugins/enable");
  assert.deepEqual(JSON.parse(fetch.calls[3]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_1", expected_management_revision: 3 });
  assert.equal(fetch.calls[4]?.input, "/_redevplugin/api/plugins/disable");
  assert.deepEqual(JSON.parse(fetch.calls[4]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_1", expected_management_revision: 4, reason: "admin" });
  assert.equal(fetch.calls[5]?.input, "/_redevplugin/api/plugins/uninstall");
  assert.deepEqual(JSON.parse(fetch.calls[5]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_1", expected_management_revision: 5, delete_data: true });
});

test("local import update canonicalizes identity for transport and teardown", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", plugin_id: "com.example.plugin", version: "2.0.0", active_fingerprint: "sha256:b", enable_state: "enabled" } });
  const scope = createPluginSurfaceScope();
  let disposed = 0;
  registerPluginSurface(scope, "plugin_instance_1", () => { disposed += 1; }, () => undefined);
  const client = new PluginLocalImportClient({ fetch: fetch.fetch, surfaceScope: scope });

  await client.updateLocalPackage("  plugin_instance_1  ", 7, new Blob(["pkg"]));

  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/plugin_instance_1/local-import");
  assert.equal(fetch.calls[0]?.init.headers["X-ReDevPlugin-Expected-Management-Revision"], "7");
  assert.equal(disposed, 1);
  await assert.rejects(
    client.updateLocalPackage("   ", 7, new Blob(["pkg"])),
    (error: unknown) => error instanceof TypeError && error.message === "pluginInstanceId is required",
  );
  await assert.rejects(
    client.updateLocalPackage("plugin_instance_1", 0, new Blob(["pkg"])),
    (error: unknown) => error instanceof TypeError && error.message === "expectedManagementRevision must be a positive safe integer",
  );
  await assert.rejects(
    client.updateLocalPackage("plugin_instance_1", Number.MAX_SAFE_INTEGER + 1, new Blob(["pkg"])),
    (error: unknown) => error instanceof TypeError && error.message === "expectedManagementRevision must be a positive safe integer",
  );
  assert.equal(fetch.calls.length, 1);

  const unknownScope = createPluginSurfaceScope();
  let unknownDisposed = 0;
  let unknownPluginInstanceId: string | undefined;
  registerPluginSurface(unknownScope, "plugin_instance_1", () => { unknownDisposed += 1; }, () => undefined);
  const failingClient = new PluginLocalImportClient({
    fetch: async () => { throw new Error("private network failure"); },
    surfaceScope: unknownScope,
    onMutationOutcomeUnknown: (pluginInstanceId) => { unknownPluginInstanceId = pluginInstanceId; },
  });

  await assert.rejects(
    failingClient.updateLocalPackage("  plugin_instance_1  ", 8, new Blob(["pkg"])),
    (error: unknown) => error instanceof PluginTransportError,
  );
  assert.equal(unknownDisposed, 1);
  assert.equal(unknownPluginInstanceId, "plugin_instance_1");
});

test("pre-aborted platform mutations remain not committed without surface teardown", async () => {
  const fetch = new FakeFetch();
  const scope = createPluginSurfaceScope();
  let disposed = 0;
  const unregister = registerPluginSurface(scope, "plugin_instance_1", () => { disposed += 1; }, () => undefined);
  const unknown: Array<string | undefined> = [];
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: (pluginInstanceId) => unknown.push(pluginInstanceId),
  });
  const controller = new AbortController();
  controller.abort("cancelled before dispatch");

  await assert.rejects(
    client.disablePlugin({
      plugin_instance_id: "plugin_instance_1",
      expected_management_revision: 7,
    }, { signal: controller.signal }),
    (error: unknown) => error instanceof PluginTransportError && error.mutationOutcome === "not_committed",
  );

  assert.equal(fetch.calls.length, 0);
  assert.equal(disposed, 0);
  assert.deepEqual(unknown, []);
  unregister();
});

test("synchronous mutation fetch failures remain not committed", async () => {
  let fetchCalls = 0;
  const fetch = (() => {
    fetchCalls += 1;
    throw new Error("synchronous fetch rejection");
  }) as FetchLike;
  const scope = createPluginSurfaceScope();
  let disposed = 0;
  const unregister = registerPluginSurface(scope, "plugin_instance_1", () => { disposed += 1; }, () => undefined);
  let notified = false;
  const client = new PluginPlatformClient({
    fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { notified = true; },
  });

  await assert.rejects(
    client.disablePlugin({
      plugin_instance_id: "plugin_instance_1",
      expected_management_revision: 7,
    }),
    (error: unknown) => error instanceof PluginTransportError && error.mutationOutcome === "not_committed",
  );

  assert.equal(fetchCalls, 1);
  assert.equal(disposed, 0);
  assert.equal(notified, false);
  unregister();
});

test("mutation serialization failures remain not committed", async () => {
  const fetch = new FakeFetch();
  const scope = createPluginSurfaceScope();
  let disposed = 0;
  const unregister = registerPluginSurface(scope, "plugin_instance_1", () => { disposed += 1; }, () => undefined);
  let notified = false;
  const client = new PluginPlatformClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { notified = true; },
  });
  const request: Record<string, unknown> = {
    plugin_instance_id: "plugin_instance_1",
    expected_management_revision: 7,
  };
  request.circular = request;

  await assert.rejects(
    client.disablePlugin(request as Parameters<PluginPlatformClient["disablePlugin"]>[0]),
    (error: unknown) => error instanceof PluginTransportError && error.mutationOutcome === "not_committed",
  );

  assert.equal(fetch.calls.length, 0);
  assert.equal(disposed, 0);
  assert.equal(notified, false);
  unregister();
});

test("pre-aborted local updates remain not committed without surface teardown", async () => {
  const fetch = new FakeFetch();
  const scope = createPluginSurfaceScope();
  let disposed = 0;
  const unregister = registerPluginSurface(scope, "plugin_instance_1", () => { disposed += 1; }, () => undefined);
  let notified = false;
  const client = new PluginLocalImportClient({
    fetch: fetch.fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { notified = true; },
  });
  const controller = new AbortController();
  controller.abort("cancelled before upload");

  await assert.rejects(
    client.updateLocalPackage("plugin_instance_1", 7, new Blob(["pkg"]), { signal: controller.signal }),
    (error: unknown) => error instanceof PluginTransportError && error.mutationOutcome === "not_committed",
  );

  assert.equal(fetch.calls.length, 0);
  assert.equal(disposed, 0);
  assert.equal(notified, false);
  unregister();
});

test("post-dispatch local abort preserves unknown outcome through cleanup failures", async () => {
  let fetchCalls = 0;
  const fetch: FetchLike = (_input, init) => {
    fetchCalls += 1;
    return new Promise<FetchResponseLike>((_resolve, reject) => {
      const signal = init.signal;
      if (!signal) throw new TypeError("test mutation requires an abort signal");
      if (signal.aborted) {
        reject(signal.reason);
        return;
      }
      signal.addEventListener("abort", () => reject(signal.reason), { once: true });
    });
  };
  const cleanupFailure = new Error("surface cleanup failed");
  const observerFailure = new Error("unknown outcome observer failed");
  const scope = createPluginSurfaceScope();
  let disposed = 0;
  registerPluginSurface(scope, "plugin_instance_1", () => {
    disposed += 1;
    throw cleanupFailure;
  }, () => undefined);
  let observedPluginInstanceId: string | undefined;
  const client = new PluginLocalImportClient({
    fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: (pluginInstanceId) => {
      observedPluginInstanceId = pluginInstanceId;
      throw observerFailure;
    },
  });
  const controller = new AbortController();

  const update = client.updateLocalPackage("plugin_instance_1", 7, new Blob(["pkg"]), { signal: controller.signal });
  assert.equal(fetchCalls, 1);
  controller.abort("cancelled after dispatch");

  await assert.rejects(
    update,
    (error: unknown) => error instanceof PluginMutationLifecycleError &&
      error.mutationOutcome === "unknown" &&
      error.errors.length === 3 &&
      error.errors[0] instanceof PluginTransportError &&
      error.errors[0].mutationOutcome === "unknown" &&
      error.errors.includes(cleanupFailure) &&
      error.errors.includes(observerFailure),
  );
  assert.equal(disposed, 1);
  assert.equal(observedPluginInstanceId, "plugin_instance_1");
});

test("platform cleanup failures preserve the original unknown mutation outcome", async () => {
  const fetch: FetchLike = async () => {
    await Promise.resolve();
    throw new Error("connection closed after dispatch");
  };
  const cleanupFailure = new Error("surface cleanup failed");
  const observerFailure = new Error("unknown outcome observer failed");
  const scope = createPluginSurfaceScope();
  registerPluginSurface(scope, "plugin_instance_1", () => { throw cleanupFailure; }, () => undefined);
  const client = new PluginPlatformClient({
    fetch,
    surfaceScope: scope,
    onMutationOutcomeUnknown: () => { throw observerFailure; },
  });

  await assert.rejects(
    client.disablePlugin({
      plugin_instance_id: "plugin_instance_1",
      expected_management_revision: 7,
    }),
    (error: unknown) => error instanceof PluginMutationLifecycleError &&
      error.mutationOutcome === "unknown" &&
      error.errors.length === 3 &&
      error.errors[0] instanceof PluginTransportError &&
      error.errors[0].mutationOutcome === "unknown" &&
      error.errors.includes(cleanupFailure) &&
      error.errors.includes(observerFailure),
  );
});

test("platform client starts an exact inspected installation", async () => {
 const fetch = new FakeFetch();
 fetch.push({ok:true,data:{request_id:"install-1",inspection_id:"inspection-1",package_sha256:"sha256:"+"a".repeat(64)}});
 const client = new PluginPlatformClient({fetch:fetch.fetch});
 const request = {request_id:"install-1",inspection_id:"inspection-1",expected_package_sha256:"sha256:"+"a".repeat(64)};
 await client.startInspectedInstall(request);
 assert.equal(fetch.calls[0]?.input,"/_redevplugin/api/plugins/external-packages/install-operations");
 assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""),request);
});

test("platform client manages runtime lifecycle routes", async () => {
  const fetch = new FakeFetch();
  const artifactIdentity: PluginRuntimeHealth["artifact_identity"] = {
    platform_version: "3.0.5",
    target: "linux/arm64",
    binary_sha256: "a".repeat(64),
  };
  const runtimeHealth = {
    ready: true,
    artifact_identity: artifactIdentity,
    shards: [{
      runtime_shard_id: "runtime_shard_00",
      runtime_instance_id: "runtime_1",
      runtime_generation_id: "gen_1",
      artifact_identity: artifactIdentity,
      ready: true,
      active_invocations: 0,
      queued_invocations: 0,
      limits: { worker_count: 8, queue_capacity: 32, per_plugin_concurrency: 4, module_cache_entries: 64, module_cache_source_bytes: 134217728 },
      module_cache: { hits: 0, misses: 0, compiles: 0, entries: 0, source_bytes: 0 },
    }],
  } satisfies PluginRuntimeHealth;
  fetch.push({ ok: true, data: runtimeHealth });
  fetch.push({ ok: true, data: runtimeHealth });
  const recoveryIdentity = { active_fingerprint: "sha256:" + "a".repeat(64), installed_at: "2026-11-01T00:00:00Z", management_revision: 1 };
  fetch.push({ ok: true, data: { revision: 1, complete: false, results: [
    { ...recoveryIdentity, plugin_instance_id: "plugin_instance_1", status: "ready" },
    { ...recoveryIdentity, plugin_instance_id: "plugin_instance_2", status: "failed", reason: "recovery_timeout", action: "retry" },
  ] } });
  fetch.push({ ok: true, data: { ...recoveryIdentity, plugin_instance_id: "plugin_instance_2", status: "ready" } });
  fetch.push({ ok: true, data: { stopped: true } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  const started = await client.startRuntime({ target: { os: "linux", arch: "arm64" } });
  const health = await client.runtimeHealth();
  const recovered = await client.recoverEnabled();
  const retried = await client.retryRecovery("plugin_instance_2");
  const stopped = await client.stopRuntime();

  assert.equal(started.ready, true);
  assert.equal(health.shards[0]?.runtime_generation_id, "gen_1");
  assert.equal(recovered.revision, 1);
  assert.equal(recovered.complete, false);
  assert.equal(recovered.results[0]?.status, "ready");
  assert.deepEqual(recovered.results[1], { ...recoveryIdentity, plugin_instance_id: "plugin_instance_2", status: "failed", reason: "recovery_timeout", action: "retry" });
  assert.equal(retried.status, "ready");
  assert.equal(stopped.stopped, true);
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/runtime/start");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), { target: { os: "linux", arch: "arm64" } });
  assert.equal(fetch.calls[1]?.input, "/_redevplugin/api/plugins/runtime/health/query");
  assert.equal(fetch.calls[1]?.init.method, "POST");
  assert.deepEqual(JSON.parse(fetch.calls[1]?.init.body ?? ""), {});
  assert.equal(fetch.calls[2]?.input, "/_redevplugin/api/plugins/runtime/recover-enabled");
  assert.deepEqual(JSON.parse(fetch.calls[2]?.init.body ?? ""), {});
  assert.equal(fetch.calls[3]?.input, "/_redevplugin/api/plugins/runtime/recover/retry");
  assert.deepEqual(JSON.parse(fetch.calls[3]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_2" });
  assert.equal(fetch.calls[4]?.input, "/_redevplugin/api/plugins/runtime/stop");
  assert.deepEqual(JSON.parse(fetch.calls[4]?.init.body ?? ""), {});
});

test("platform client covers operation and data lifecycle routes", async () => {
  const fetch = new FakeFetch();
  fetch.push({
    ok: true,
    data: {
      executions: [{
        execution_id: "execution_1",
        plugin_instance_id: "plugin_instance_1",
        kind: "operation",
        status: "running",
        cursor: 0,
        cancelable: true,
        created_at: "2026-06-30T00:00:00Z",
        updated_at: "2026-06-30T00:00:00Z",
      }],
      next_cursor: 25,
    },
  });
  fetch.push({
    ok: true,
    data: {
      execution_id: "execution_1",
      plugin_instance_id: "plugin_instance_1",
      kind: "operation",
      status: "cancel_requested",
      cursor: 0,
      cancelable: true,
      created_at: "2026-06-30T00:00:00Z",
      updated_at: "2026-06-30T00:00:02Z",
    },
  });
  fetch.push({ ok: true, data: { bundle_ref: "bundle_ref_1" } });
  fetch.push({ ok: true, data: { deleted: true } });
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", plugin_id: "com.example.plugin", version: "1.0.0", active_fingerprint: "sha256:a", enable_state: "disabled_by_user" } });
  fetch.push({ ok: true, data: { retained_data: [{ plugin_instance_id: "plugin_instance_1", generation_id: "generation_1", state: "retained", revision: 3, shape_hash: "a".repeat(64) }] } });
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", generation_id: "generation_1", state: "retained", revision: 3, shape_hash: "a".repeat(64) } });
  fetch.push({ ok: true, data: { deleted: [{ plugin_instance_id: "plugin_instance_3", generation_id: "generation_3", state: "retained", revision: 4, shape_hash: "b".repeat(64) }] } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  const executions = await client.listExecutions({ plugin_instance_id: "plugin_instance_1", cursor: 0, limit: 25 });
  const canceled = await client.cancelExecution("execution_1", "user canceled");
  const exported = await client.exportData({ plugin_instance_id: "plugin_instance_1" });
  const exportDeletion = await client.deleteDataExport({ plugin_instance_id: "plugin_instance_1", bundle_ref: exported.bundle_ref });
  const imported = await client.importData({
    plugin_instance_id: "plugin_instance_1",
    bundle_ref: exported.bundle_ref,
    expected_management_revision: 7,
  });
  const retained = await client.listRetainedData({ plugin_instance_id: "plugin_instance_1", target_plugin_instance_id: "plugin_instance_2" });
  const deleted = await client.deleteRetainedData({ plugin_instance_id: "plugin_instance_1", expected_binding_revision: 3 });
  const cleanup = await client.cleanupExpiredRetainedData({});

  assert.equal(executions.executions?.[0]?.status, "running");
  assert.equal(executions.executions?.[0]?.execution_id, "execution_1");
  assert.equal(executions.next_cursor, 25);
  assert.equal(canceled.status, "cancel_requested");
  assert.equal(exported.bundle_ref, "bundle_ref_1");
  assert.equal(exportDeletion.deleted, true);
  assert.equal(imported.plugin_instance_id, "plugin_instance_1");
  assert.equal(retained.retained_data[0]?.generation_id, "generation_1");
  assert.equal(deleted.revision, 3);
  assert.equal(cleanup.deleted[0]?.generation_id, "generation_3");
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/executions/query");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_1", cursor: 0, limit: 25 });
  assert.equal(fetch.calls[1]?.input, "/_redevplugin/api/plugins/executions/execution_1/cancel");
  assert.deepEqual(JSON.parse(fetch.calls[1]?.init.body ?? ""), { reason: "user canceled" });
  assert.equal(fetch.calls[2]?.input, "/_redevplugin/api/plugins/data/export");
  assert.deepEqual(JSON.parse(fetch.calls[2]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_1" });
  assert.equal(fetch.calls[3]?.input, "/_redevplugin/api/plugins/data/export/delete");
  assert.deepEqual(JSON.parse(fetch.calls[3]?.init.body ?? ""), {
    plugin_instance_id: "plugin_instance_1",
    bundle_ref: "bundle_ref_1",
  });
  assert.equal(fetch.calls[4]?.input, "/_redevplugin/api/plugins/data/import");
  assert.deepEqual(JSON.parse(fetch.calls[4]?.init.body ?? ""), {
    plugin_instance_id: "plugin_instance_1",
    bundle_ref: "bundle_ref_1",
    expected_management_revision: 7,
  });
  assert.equal(fetch.calls[5]?.input, "/_redevplugin/api/plugins/retained-data/query");
  assert.deepEqual(JSON.parse(fetch.calls[5]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_1", target_plugin_instance_id: "plugin_instance_2" });
  assert.equal(fetch.calls[6]?.input, "/_redevplugin/api/plugins/retained-data/delete");
  assert.deepEqual(JSON.parse(fetch.calls[6]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_1", expected_binding_revision: 3 });
  assert.equal(fetch.calls[7]?.input, "/_redevplugin/api/plugins/retained-data/cleanup-expired");
  assert.deepEqual(JSON.parse(fetch.calls[7]?.init.body ?? ""), {});
});

test("platform client lists and invokes host-mediated intents", async () => {
  const fetch = new FakeFetch();
  fetch.push({
    ok: true,
    data: {
      intents: [{
        plugin_id: "com.example.intent",
        plugin_instance_id: "plugin_instance_1",
        publisher_id: "example",
        display_name: "Intent plugin",
        version: "1.0.0",
        active_fingerprint: "sha256:intent",
        intent_id: "example.echo",
        method: "echo.ping",
        effect: "read",
        execution: "sync",
        payload_schema: { type: "object" },
      }],
    },
  });
  fetch.push({ ok: true, data: { data: { ok: true } } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  const listed = await client.listIntents({ intent_id: "example.echo", plugin_instance_id: "plugin_instance_1" });
  const result = await client.invokeIntent<{ ok: boolean }>({
    plugin_instance_id: "plugin_instance_1",
    intent_id: "example.echo",
    params: { message: "hello" },
  });

  assert.equal(listed.intents?.[0]?.method, "echo.ping");
  assert.equal(result.data?.ok, true);
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/intents/query");
  assert.equal(fetch.calls[0]?.init.method, "POST");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), { intent_id: "example.echo", plugin_instance_id: "plugin_instance_1" });
  assert.equal(fetch.calls[0]?.init.headers["X-ReDevPlugin-Owner-Session-Hash"], undefined);
  assert.equal(fetch.calls[1]?.input, "/_redevplugin/api/plugins/intents/invoke");
  assert.equal(fetch.calls[1]?.init.method, "POST");
  assert.deepEqual(JSON.parse(fetch.calls[1]?.init.body ?? ""), {
    plugin_instance_id: "plugin_instance_1",
    intent_id: "example.echo",
    params: { message: "hello" },
  });
});

test("platform client maps dangerous intent confirmation requirement", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: false, error: { code: "PLUGIN_CONFIRMATION_REQUIRED", message: "plugin method confirmation required", details: {}, mutation_outcome: "not_committed" } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  await assert.rejects(
    client.invokeIntent({ plugin_instance_id: "plugin_instance_1", intent_id: "example.danger", params: { target: "db" } }),
    (err) => err instanceof PluginPlatformRequestError && err.errorCode === "PLUGIN_CONFIRMATION_REQUIRED" && err.message === "plugin method confirmation required",
  );
});

test("platform client exposes closed plugin data revision conflicts", async () => {
  const binding = new FakeFetch();
  binding.push({
    ok: false,
    error: {
      code: "PLUGIN_BINDING_REVISION_MISMATCH",
      message: "plugin data binding revision changed",
      details: {
        plugin_instance_id: "plugin_instance_1",
        expected_binding_revision: 3,
        actual_binding_revision: 4,
      },
      mutation_outcome: "not_committed",
    },
  }, 409);

  await assert.rejects(
    new PluginPlatformClient({ fetch: binding.fetch }).deleteRetainedData({ plugin_instance_id: "plugin_instance_1", expected_binding_revision: 3 }),
    (err) => err instanceof PluginPlatformRequestError &&
      err.errorCode === "PLUGIN_BINDING_REVISION_MISMATCH" &&
      err.details.actual_binding_revision === 4,
  );

  const settings = new FakeFetch();
  settings.push({
    ok: false,
    error: {
      code: "PLUGIN_VALUES_REVISION_MISMATCH",
      message: "plugin settings values revision changed",
      details: {
        plugin_instance_id: "plugin_instance_1",
        expected_values_revision: 7,
        actual_values_revision: 8,
      },
      mutation_outcome: "not_committed",
    },
  }, 409);
  await assert.rejects(
    new PluginPlatformClient({ fetch: settings.fetch }).patchSettings("plugin_instance_1", { scope: "environment", expected_values_revision: 7, set: { engine: "podman" } }),
    (err) => err instanceof PluginPlatformRequestError &&
      err.errorCode === "PLUGIN_VALUES_REVISION_MISMATCH" &&
      err.details.actual_values_revision === 8,
  );
});

test("GitHub throttling has a closed bounded retry hint and does not replay requests", async () => {
  const source = { kind: "github_repository" as const, url: "https://github.com/example/apps" };
  const code = "PLUGIN_RELEASE_GITHUB_RATE_LIMITED";
  const fetch = new FakeFetch();
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  for (const seconds of [1, 86400]) {
    const error = { code, message: "Rate limited", details: { retry_after_seconds: seconds } };
    fetch.push({ ok: false, error }, 429);
    await assert.rejects(client.previewExternalPackage({ source }), (failure) => failure instanceof PluginPlatformRequestError &&
      failure.errorCode === code && failure.details.retry_after_seconds === seconds && failure.mutationOutcome === undefined);
    fetch.push({ ok: false, error: { ...error, mutation_outcome: "not_committed" } }, 429);
    await assert.rejects(client.inspectExternalPackage({ source, intent: { action: "install" } }), (failure) => failure instanceof PluginPlatformRequestError &&
      failure.errorCode === code && failure.details.retry_after_seconds === seconds && failure.mutationOutcome === "not_committed");
  }
  assert.equal(fetch.calls.length, 4);
  for (const details of [{}, { retry_after_seconds: 0 }, { retry_after_seconds: 1.1 }, { retry_after_seconds: 86401 },
    { retry_after_seconds: "8" }, { retry_after_seconds: 12, url: "secret" }]) {
    fetch.push({ ok: false, error: { code, message: "Invalid", details } }, 429);
    await assert.rejects(client.previewExternalPackage({ source }), (failure) => failure instanceof PluginTransportError);
  }
});

test("platform client exposes host error details separately from data", async () => {
  const fetch = new FakeFetch();
  fetch.push({
    ok: false,
    error: {
      code: "PLUGIN_JSON_LIMIT_EXCEEDED",
      message: "JSON payload exceeds the maximum allowed depth",
      details: { reason: "json_depth" },
      mutation_outcome: "not_committed",
    },
  });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  await assert.rejects(
    client.enablePlugin({ plugin_instance_id: "plugin_instance_1", expected_management_revision: 1 }),
    (err) => err instanceof PluginPlatformRequestError &&
      err.errorCode === "PLUGIN_JSON_LIMIT_EXCEEDED" &&
      (err.details as { reason?: string }).reason === "json_depth",
  );
});

test("platform client rejects unknown error codes and mismatched closed details", async () => {
  const unknownCode = new FakeFetch();
  unknownCode.push({ ok: false, error: { code: "PLUGIN_UNKNOWN", message: "unknown", details: {} } });
  await assert.rejects(
    new PluginPlatformClient({ fetch: unknownCode.fetch }).catalog(),
    (err) => err instanceof PluginTransportError,
  );

  const mismatchedDetails = new FakeFetch();
  mismatchedDetails.push({
    ok: false,
    error: {
      code: "PLUGIN_MANAGEMENT_REVISION_MISMATCH",
      message: "revision changed",
      details: {
        plugin_instance_id: "plugin_instance_1",
        expected_management_revision: 1,
        actual_management_revision: 2,
        unexpected: true,
      },
    },
  });
  await assert.rejects(
    new PluginPlatformClient({ fetch: mismatchedDetails.fetch }).catalog(),
    (err) => err instanceof PluginTransportError,
  );

  const genericWithTypedDetails = new FakeFetch();
  genericWithTypedDetails.push({
    ok: false,
    error: {
      code: "PLUGIN_RUNTIME_UNAVAILABLE",
      message: "runtime unavailable",
      details: { plugin_instance_id: "plugin_instance_1" },
    },
  });
  await assert.rejects(
    new PluginPlatformClient({ fetch: genericWithTypedDetails.fetch }).catalog(),
    (err) => err instanceof PluginTransportError,
  );

  const malformedRevisionDetails = new FakeFetch();
  malformedRevisionDetails.push({
    ok: false,
    error: {
      code: "PLUGIN_VALUES_REVISION_MISMATCH",
      message: "settings changed",
      details: {
        plugin_instance_id: "plugin_instance_1",
        expected_values_revision: 1,
      },
    },
  });
  await assert.rejects(
    new PluginPlatformClient({ fetch: malformedRevisionDetails.fetch }).catalog(),
    (err) => err instanceof PluginTransportError,
  );

  const successWithErrorStatus = new FakeFetch();
  successWithErrorStatus.push({ ok: true, data: { plugins: [] } }, 500);
  await assert.rejects(
    new PluginPlatformClient({ fetch: successWithErrorStatus.fetch }).catalog(),
    (err) => err instanceof PluginTransportError,
  );

  const errorWithSuccessStatus = new FakeFetch();
  errorWithSuccessStatus.push({ ok: false, error: { code: "PLUGIN_RUNTIME_UNAVAILABLE", message: "unavailable", details: {} } }, 200);
  await assert.rejects(
    new PluginPlatformClient({ fetch: errorWithSuccessStatus.fetch }).catalog(),
    (err) => err instanceof PluginTransportError,
  );
});

test("platform client manages permissions and secret refs without exposing local contracts", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: { permissions: [{ plugin_instance_id: "plugin_instance_1", permission_id: "network.http", effect: "grant", granted_at: "2026-07-17T00:00:00Z" }] } });
  fetch.push({ ok: true, data: { permission: { plugin_instance_id: "plugin_instance_1", permission_id: "network.http", effect: "grant", granted_at: "2026-07-17T00:00:00Z" }, revisions: { policy_revision: 2, management_revision: 2, revoke_epoch: 0 } } });
  fetch.push({ ok: true, data: { permission: { plugin_instance_id: "plugin_instance_1", permission_id: "network.http", effect: "deny", granted_at: "2026-07-17T00:00:00Z" }, revisions: { policy_revision: 3, management_revision: 2, revoke_epoch: 1 } } });
  fetch.push({ ok: true, data: { bound: true } });
  fetch.push({ ok: true, data: { tested: true } });
  fetch.push({ ok: true, data: { deleted: true } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  const grants = await client.listPermissions({ plugin_instance_id: "plugin_instance_1", active_only: true });
  const grant = await client.grantPermission({
    plugin_instance_id: "plugin_instance_1",
    permission_id: "network.http",
    expected_policy_revision: 1,
    expected_management_revision: 2,
    expected_revoke_epoch: 0,
  });
  const revoke = await client.revokePermission({
    plugin_instance_id: "plugin_instance_1",
    permission_id: "network.http",
    expected_policy_revision: 2,
    expected_management_revision: 2,
    expected_revoke_epoch: 1,
    reason: "rotation",
  });
  const bound = await client.bindSecret({ plugin_instance_id: "plugin_instance_1", secret_ref: "api_token", scope: "user" });
  const tested = await client.testSecret({ plugin_instance_id: "plugin_instance_1", secret_ref: "api_token", scope: "user" });
  const deleted = await client.deleteSecret({ plugin_instance_id: "plugin_instance_1", secret_ref: "api_token", scope: "user" });

  assert.equal(grants.permissions[0]?.permission_id, "network.http");
  assert.equal(grant.permission.permission_id, "network.http");
  assert.equal(grant.revisions.policy_revision, 2);
  assert.equal(revoke.permission.effect, "deny");
  assert.equal(revoke.revisions.revoke_epoch, 1);
  assert.equal(bound.bound, true);
  assert.equal(tested.tested, true);
  assert.equal(deleted.deleted, true);
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/permissions/query");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_1", active_only: true });
  assert.equal(fetch.calls[1]?.input, "/_redevplugin/api/plugins/permissions/grant");
  assert.deepEqual(JSON.parse(fetch.calls[1]?.init.body ?? ""), {
    plugin_instance_id: "plugin_instance_1",
    permission_id: "network.http",
    expected_policy_revision: 1,
    expected_management_revision: 2,
    expected_revoke_epoch: 0,
  });
  assert.equal(fetch.calls[2]?.input, "/_redevplugin/api/plugins/permissions/revoke");
  assert.deepEqual(JSON.parse(fetch.calls[2]?.init.body ?? ""), {
    plugin_instance_id: "plugin_instance_1",
    permission_id: "network.http",
    expected_policy_revision: 2,
    expected_management_revision: 2,
    expected_revoke_epoch: 1,
    reason: "rotation",
  });
  assert.equal(fetch.calls[3]?.input, "/_redevplugin/api/plugins/secrets/bind");
  assert.equal(fetch.calls[4]?.input, "/_redevplugin/api/plugins/secrets/test");
  assert.equal(fetch.calls[5]?.input, "/_redevplugin/api/plugins/secrets/delete");
});

test("platform client reads active verified capability permission requirements", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: {
    plugin_instance_id: "plugin_instance_1",
    plugin_version: "1.2.3",
    active_fingerprint: `sha256:${"a".repeat(64)}`,
    management_revision: 7,
    contracts: [{
      contract_id: "example.containers.v1",
      contract_version: "1.0.0",
      contract_sha256: "b".repeat(64),
      capability_id: "example.containers",
      capability_version: "1.0.0",
      methods: [{ method: "containers.status", required_permissions: ["containers.read"] }],
    }],
    required_permissions: ["containers.read"],
  } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const result = await client.getPermissionRequirements({ plugin_instance_id: "plugin_instance_1" });
  assert.equal(result.contracts[0]?.methods[0]?.required_permissions[0], "containers.read");
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/permissions/requirements/query");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), { plugin_instance_id: "plugin_instance_1" });
});

test("platform client preserves the secret test mutation outcome", async () => {
  const fetch = new FakeFetch();
  fetch.push({
    ok: false,
    error: {
      code: "PLUGIN_PERMISSION_DENIED",
      message: "secret operation failed",
      details: {},
      mutation_outcome: "unknown",
    },
  }, 403);
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  await assert.rejects(
    client.testSecret({ plugin_instance_id: "plugin_instance_1", secret_ref: "api_token", scope: "user" }),
    (err) => err instanceof PluginPlatformRequestError &&
      err.errorCode === "PLUGIN_PERMISSION_DENIED" &&
      err.mutationOutcome === "unknown",
  );
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/secrets/test");
  assert.equal(fetch.calls[0]?.init.method, "POST");
  assert.equal(fetch.calls[0]?.init.headers["Content-Type"], "application/json");
});

test("platform client manages security policies through the current REST contract", async () => {
  const policy = {
    plugin_instance_id: "plugin_instance_1",
    allowed_permissions: ["network.http"],
    denied_methods: ["container.delete"],
    policy_revision: 3,
    management_revision: 5,
    revoke_epoch: 2,
    updated_at: "2026-07-17T00:00:00Z",
  };
  const updatedPolicy = { ...policy, policy_revision: 4, revoke_epoch: 3, updated_at: "2026-07-17T00:01:00Z" };
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: { security_policies: [policy] } });
  fetch.push({ ok: true, data: policy });
  fetch.push({ ok: true, data: updatedPolicy });
  fetch.push({ ok: true, data: { plugin_instance_id: "plugin_instance_1", deleted: true, policy_revision: 5, management_revision: 5, revoke_epoch: 4 } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const putRequest = {
    expected_policy_revision: 3,
    expected_management_revision: 5,
    expected_revoke_epoch: 2,
    allowed_permissions: ["network.http"],
    denied_methods: ["container.delete"],
  };
  const deleteRequest = {
    expected_policy_revision: 4,
    expected_management_revision: 5,
    expected_revoke_epoch: 3,
  };

  const listed = await client.listSecurityPolicies();
  const read = await client.getSecurityPolicy("plugin_instance_1");
  const updated = await client.putSecurityPolicy("plugin_instance_1", putRequest);
  const deleted = await client.deleteSecurityPolicy("plugin_instance_1", deleteRequest);

  assert.equal(listed.security_policies[0]?.plugin_instance_id, "plugin_instance_1");
  assert.equal(read.denied_methods?.[0], "container.delete");
  assert.equal(updated.allowed_permissions?.[0], "network.http");
  assert.equal(updated.policy_revision, 4);
  assert.equal(deleted.deleted, true);
  assert.equal(deleted.revoke_epoch, 4);
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/security-policies/query");
  assert.equal(fetch.calls[0]?.init.method, "POST");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), {});
  assert.equal(fetch.calls[1]?.input, "/_redevplugin/api/plugins/security-policies/plugin_instance_1/query");
  assert.equal(fetch.calls[1]?.init.method, "POST");
  assert.deepEqual(JSON.parse(fetch.calls[1]?.init.body ?? ""), {});
  assert.equal(fetch.calls[2]?.input, "/_redevplugin/api/plugins/security-policies/plugin_instance_1");
  assert.equal(fetch.calls[2]?.init.method, "PUT");
  assert.deepEqual(JSON.parse(fetch.calls[2]?.init.body ?? ""), putRequest);
  assert.equal(fetch.calls[3]?.input, "/_redevplugin/api/plugins/security-policies/plugin_instance_1");
  assert.equal(fetch.calls[3]?.init.method, "DELETE");
  assert.deepEqual(JSON.parse(fetch.calls[3]?.init.body ?? ""), deleteRequest);
});

test("platform client exposes closed authorization revision conflict details", async () => {
  const fetch = new FakeFetch();
  fetch.push({
    ok: false,
    error: {
      code: "PLUGIN_AUTHORIZATION_REVISION_MISMATCH",
      message: "authorization revisions changed",
      details: {
        plugin_instance_id: "plugin_instance_1",
        expected_policy_revision: 3,
        actual_policy_revision: 4,
        expected_management_revision: 5,
        actual_management_revision: 5,
        expected_revoke_epoch: 2,
        actual_revoke_epoch: 3,
      },
      mutation_outcome: "not_committed",
    },
  }, 409);
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  await assert.rejects(
    client.deleteSecurityPolicy("plugin_instance_1", {
      expected_policy_revision: 3,
      expected_management_revision: 5,
      expected_revoke_epoch: 2,
    }),
    (err) => err instanceof PluginPlatformRequestError &&
      err.errorCode === "PLUGIN_AUTHORIZATION_REVISION_MISMATCH" &&
      err.mutationOutcome === "not_committed" &&
      err.details.actual_policy_revision === 4 &&
      err.details.actual_revoke_epoch === 3,
  );
});

test("platform client reads owner-scoped diagnostic events", async () => {
  const fetch = new FakeFetch();
  fetch.push({
    ok: true,
    data: {
      diagnostic_events: [{
        type: "plugin.http.operation_failed",
        severity: "warning",
        message: "plugin HTTP operation failed",
        plugin_id: "com.example.intent",
        plugin_instance_id: "plugin_instance_1",
        surface_instance_id: "surface_1",
        correlation_id: "correlation_1",
        mutation_outcome: "unknown",
        occurred_at: "2026-06-30T00:00:01Z",
        details: { operation: "runtime.start", code: "PLUGIN_RUNTIME_UNAVAILABLE" },
      }],
    },
  });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  const diagnostics = await client.listDiagnosticEvents({ plugin_id: "com.example.intent", severity: "warning", limit: 10 });

  assert.equal(diagnostics.diagnostic_events?.[0]?.correlation_id, "correlation_1");
  assert.equal(diagnostics.diagnostic_events?.[0]?.mutation_outcome, "unknown");
  assert.equal(diagnostics.diagnostic_events?.[0]?.details?.operation, "runtime.start");
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/diagnostics/query");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), { plugin_id: "com.example.intent", severity: "warning", limit: 10 });
});

test("platform client maps management envelope errors", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: false, error: { code: "PLUGIN_INVALID_REQUEST", message: "plugin settings are not declared", details: {} } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });

  await assert.rejects(
    client.getSettings("plugin_instance_missing", "user"),
    (err) => err instanceof PluginPlatformRequestError && err.errorCode === "PLUGIN_INVALID_REQUEST" && err.message === "plugin settings are not declared",
  );
});

test("retained recovery uses one mutation followed by explicit read-only reconciliation", async () => {
  const fetch = new FakeFetch();
  const source = { plugin_instance_id: "source", generation_id: "old", state: "retained" as const, revision: 2, shape_hash: "a".repeat(64), retained_at: "2026-10-30T00:00:00Z" };
  const target = { plugin_instance_id: "target", generation_id: "new", state: "active" as const, revision: 1, shape_hash: "a".repeat(64) };
  const inspection = { plan: { source, target, target_management_revision: 2, target_active_fingerprint: "sha256:target", retained_at: "2026-10-30T00:01:00Z" }, plan_hash: "b".repeat(64) };
  const result = { active: { ...target, generation_id: "old", revision: 2 }, retained: { ...source, generation_id: "new", revision: 3 }, management_revision: 3 };
  fetch.push({ ok: true, data: inspection });
  fetch.push({ ok: true, data: result });
  fetch.push({ ok: true, data: { state: "applied", result } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const plan = await client.inspectRetainedRecovery({ source_plugin_instance_id: "source", target_plugin_instance_id: "target" });
  assert.deepEqual(await client.commitRetainedRecovery(plan), result);
  assert.equal((await client.getRetainedRecoveryStatus(plan)).state, "applied");
  assert.deepEqual(fetch.calls.map(call => call.input), ["inspect", "commit", "status"].map(action => "/_redevplugin/api/plugins/retained-data/recovery/" + action));
  assert.deepEqual(JSON.parse(fetch.calls[1]?.init.body ?? ""), inspection);
  assert.deepEqual(JSON.parse(fetch.calls[2]?.init.body ?? ""), inspection);
});

test("unknown retained recovery invalidates only its target and never repeats commit", async () => {
  const scope = createPluginSurfaceScope();
  let targetDisposed = 0;
  let siblingDisposed = 0;
  const unregisterTarget = registerPluginSurface(scope, "target", () => { targetDisposed += 1; }, () => undefined);
  const unregisterSibling = registerPluginSurface(scope, "sibling", () => { siblingDisposed += 1; }, () => undefined);
  const unknown: Array<string | undefined> = [];
  const calls: string[] = [];
  const query = new FakeFetch();
  query.push({ ok: true, data: { state: "pending" } });
  const client = new PluginPlatformClient({
    surfaceScope: scope,
    onMutationOutcomeUnknown: (id) => unknown.push(id),
    fetch: async (input, init) => {
      calls.push(String(input));
      if (String(input).endsWith("/commit")) throw new Error("response lost");
      return query.fetch(input, init);
    },
  });
  const request = {
    plan: {
      source: { plugin_instance_id: "source", generation_id: "old", state: "retained" as const, revision: 2, shape_hash: "a".repeat(64), retained_at: "2026-10-30T00:00:00Z" },
      target: { plugin_instance_id: "target", generation_id: "new", state: "active" as const, revision: 1, shape_hash: "a".repeat(64) },
      target_management_revision: 2, target_active_fingerprint: "sha256:target", retained_at: "2026-10-30T00:01:00Z",
    },
    plan_hash: "b".repeat(64),
  };
  await assert.rejects(client.commitRetainedRecovery(request), (error: unknown) => error instanceof PluginTransportError && error.mutationOutcome === "unknown");
  assert.equal(targetDisposed, 1);
  assert.equal(siblingDisposed, 0);
  assert.deepEqual(unknown, ["target"]);
  assert.equal((await client.getRetainedRecoveryStatus(request)).state, "pending");
  assert.deepEqual(calls, ["commit", "status"].map(action => "/_redevplugin/api/plugins/retained-data/recovery/" + action));
  unregisterTarget();
  unregisterSibling();
});


test("recovery observations bind the exact installation and management revision", () => {
  const identity = { plugin_instance_id: "plugin_instance_1", active_fingerprint: "sha256:" + "a".repeat(64), installed_at: "2026-11-01T00:00:00Z", management_revision: 1 };
  const observation = { ...identity, status: "failed" as const, reason: "unknown" as const, action: "retry" as const };
  const current = { ...identity, enable_state: "enabled" as const };
  assert.equal(isPluginRecoveryCurrent(observation, current), true);
  for (const change of [
    { plugin_instance_id: "another_instance" },
    { active_fingerprint: "sha256:" + "b".repeat(64) },
    { installed_at: "2026-11-01T00:00:01Z" },
    { management_revision: 2 },
    { enable_state: "disabled_by_user" as const },
    { deleted_at: "2026-11-01T00:00:01Z" },
  ]) assert.equal(isPluginRecoveryCurrent(observation, { ...current, ...change }), false);
});

test("inspected installs retain a stable request and query through POST", async () => {
  const fetch = new FakeFetch();
  const operation = { request_id: "create-install", inspection_id: "inspection-1", package_sha256: `sha256:${"a".repeat(64)}`, app_id: "dev.example.created", version: "1.0.0", mutation_outcome: "unknown", execution: { execution_id: "inspected-install-1", status: "running" } };
  fetch.push({ ok: true, data: operation });
  fetch.push({ ok: true, data: operation });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const request = { request_id: operation.request_id, inspection_id: operation.inspection_id, expected_package_sha256: operation.package_sha256, approved_permissions: ["agent.conversation.read", "agent.conversation.manage"] };
  assert.deepEqual(await client.startInspectedInstall(request), operation);
  assert.deepEqual(await client.getInspectedInstall(request.request_id), operation);
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/external-packages/install-operations");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), request);
  assert.equal(fetch.calls[1]?.init.method, "POST");
  assert.deepEqual(JSON.parse(fetch.calls[1]?.init.body ?? ""), { request_id: request.request_id });
});

test("remote previews and transfer progress do not dispatch a package inspection", async () => {
  const fetch = new FakeFetch();
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const source = { kind: "package_url" as const, url: "https://plugins.example.test/test.redevplugin" };
  const transfer = { transfer_id: "transfer_0123456789abcdef" };
  fetch.push({ ok: true, data: { kind: "package_url" } });
  assert.deepEqual(await client.previewExternalPackage({ source }), { kind: "package_url" });
  fetch.push({ ok: true, data: { stage: "downloading", received_bytes: 123 } });
  assert.deepEqual(await client.getPackageTransferProgress(transfer), { stage: "downloading", received_bytes: 123 });
  fetch.push({ ok: true, data: { stage: "inactive", received_bytes: 0 } });
  await client.cancelPackageTransfer(transfer);
  assert.deepEqual(fetch.calls.map((call) => call.input), [
    "/_redevplugin/api/plugins/external-packages/preview/query",
    "/_redevplugin/api/plugins/external-packages/transfer/query",
    "/_redevplugin/api/plugins/external-packages/transfer/cancel",
  ]);
});

test("repository discovery uses the shared query contract", async () => {
  const fetch = new FakeFetch();
  fetch.push({ ok: true, data: [{ app_id: "example.app", path: ".", manifest: "manifest.json", release: { tag_template: "app-v{version}", package_asset_template: "app.redevplugin" } }] });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const result = await client.listRepositoryApps({ url: "https://github.com/example/plugins", host: "redeven" });
  assert.equal(result[0]?.app_id, "example.app");
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/apps/repository/query");
  assert.deepEqual(JSON.parse(String(fetch.calls[0]?.init.body)), { url: "https://github.com/example/plugins", host: "redeven" });
});


test("installation receipt lists preserve identity for restart recovery", async () => {
  const fetch = new FakeFetch();
  const receipt = { request_id: "saved-request", inspection_id: "old-inspection", app_id: "example.app", version: "1.0.0", package_sha256: `sha256:${"a".repeat(64)}`, mutation_outcome: "unknown", execution: { execution_id: "operation-1", plugin_instance_id: "new-instance", kind: "operation", status: "failed", cursor: 1, cancelable: false, created_at: "2026-11-05T00:00:00Z", updated_at: "2026-11-05T00:00:00Z" } };
  fetch.push({ ok: true, data: { operations: [receipt], next_cursor: 4 } });
  const client = new PluginPlatformClient({ fetch: fetch.fetch });
  const result = await client.listInspectedInstalls({ cursor: 2, limit: 1 });
  assert.deepEqual(result, { operations: [receipt], next_cursor: 4 });
  assert.equal(fetch.calls[0]?.input, "/_redevplugin/api/plugins/external-packages/install-operations/list");
  assert.deepEqual(JSON.parse(fetch.calls[0]?.init.body ?? ""), { cursor: 2, limit: 1 });
});
