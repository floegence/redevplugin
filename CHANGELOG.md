# Changelog

## v3.49.0

- Preserve GitHub API throttling, source, network and timeout failures across release discovery, download verification and installation. Only the fixed GitHub API can report `PLUGIN_RELEASE_GITHUB_RATE_LIMITED` (HTTP 429). A plain 403 is not evidence of throttling.
- Expose a validated `details.retry_after_seconds` (1–86400) for throttled requests. Respect Retry-After and exhausted-quota reset times, using a one-minute pause without a usable hint. No headers, URLs or upstream messages are forwarded. Retry checks explicitly, never replay an installation or update commit.
- Return `PLUGIN_RELEASE_SOURCE_INVALID` for invalid or inaccessible sources and retain a distinct missing-resource code. These are not connectivity or package-integrity failures.
- Honor GitHub's cooldown across discovery and inspection on the affected client. Repeated checks report the remaining wait without sending requests, queuing work or sharing state across clients.

## v3.48.0

- Use a single manifest v10 contract for packages, installed records and version history. Pre-release state with other package formats must be reconciled offline before opening it. No legacy reader or in-place package rewriting is included.
- Share package admission across inventory, startup, prewarming and execution. Report actionable recovery reasons separately from the user's enabled preference.
- Expose `action_state.can_check_for_update` from the original source resolver. File uploads require a new candidate, not an online check. The inspected update and commit path is unchanged.

## v3.47.1

- Give the release package build an isolated Cargo cache required by canonical scaffold WASM verification.
- Require Go 1.27.5 and update `golang.org/x/net` to v0.64.0 with its pinned dependencies to address GO-2026-7038, GO-2026-7049, GO-2026-7051, and GO-2026-7052.
- Run the macOS native Web smoke harness with the in-process GPU path and poll browser state independently of animation frames.
- Keep CodeQL JVM temporary state inside the external test run while preserving caller-provided JVM options.

## v3.47.0

- Make manifest v10 with `app.app_id`, author source v2 with `app.slug`, and repository-index v2 with `apps[]` the sole current author and package identity contracts. Older admission formats are rejected.
- Preserve the bounded v9 stored-manifest reader only for read-only inventory of retained historical packages. It never changes signed bytes or authorizes installation or execution.
- Expose App identity and presentation names from author CLI, package inspection, and discovery projections. Keep runtime and platform-internal plugin identifiers unchanged.
- Upgrade the canonical platform artifact version to 3.47.0.

## v3.46.0

- A host can transfer a standalone schedule ledger into its own database schema with `schedule.HandoffLedger`. One transaction delivers every plan and dispatch receipt under its retained identity, including unresolved submissions.
- The runtime uses Wasmtime 50.0.4. The runtime and Worker SDK require serde_json 1.0.157 or later in the 1.x series.

## v3.45.0

- Hosts may bind a persistent environment ID to an existing plugin storage partition with `host.BindEnvironmentStorage`. Control schema 9 preserves package, grant and private-data identities. Conflicting partition ownership requires operator reconciliation.

## v3.44.0

- Author environments can use host-provided development resources without installation grants. The host chooses their permission ceiling and supplies isolated adapters. Opening an ordinary Host still requires installation grants. A rejected gateway lease now retires the surface without replaying the call.

## v3.43.0

- Authors rebuilding source that imported `createFlowerClient` should use
  `createAgentClient(bridge, { capabilityBinding }).openAgent(role)` instead.
  This removes a host-branded SDK export. The bridge contract, packaged roles,
  installed plugin bundles, grants and saved conversations are unchanged.

## v3.42.0

- Resume interrupted remote package downloads during the same transfer with bounded reconnects. A validated byte range continues the original file, a full response starts fresh, and an invalid range never reaches package inspection. Cancellation and process exit discard partial downloads.

## v3.41.0

- Add metadata-only package previews, session-scoped download progress and cancellation. Checking a source does not require downloading its package.
- Stream remote packages and bulk assets into file-backed storage without a fixed 256 MiB download ceiling. Downloads respect available disk space, explicit storage quotas and idle timeouts; inspection approval starts after verification.

## v3.40.1

- Validate pinned capability result responses with disjoint closed object variants during host dispatch, including private and shared original-send results.

## v3.40.0

- Add typed conversation history, public windows, per-send results, cancellation and model selection. Independent history grants let clients use an authorized host conversation without changing its identity or defaults.
- Public history and windows expose tool status without disclosing arguments, output, or private reasoning.
- Update the worker runtime to Wasmtime 50.0.2 for its security fixes.
- Recheck the content digest of hashed plugin data snapshots before publication, including on filesystems where consecutive writes share a modification time.
- Finish an acknowledged session teardown on preview shutdown or restart using its original session identity.

## v3.38.1

- Explain how to choose Agent conversation lifetimes and diagnose plugin failures using the generated project, public SDK and host observations. The author guides no longer prescribe a particular application workflow.

## v3.38.0

- Add window-scoped temporary Agent conversations, explicit close and bounded event reads without a durable subscription payload. Existing saved conversations and immutable contract pins remain supported.
- Expose the authenticated Web surface lifetime to capability adapters independently of each invocation's deadline.

## v3.37.0

- Open a packaged Agent role by ID, with optional explicit adoption of its existing object key. The 1.2 conversation contract retains the exact 1.0 and 1.1 pins for existing plugins.
- Add typed temporary text replies to bound Agents. Opening a role does not start a conversation or grant permissions.
- Include the latest scoped method rejection and validated business error code in preview inspection without recording request or response content.

## v3.36.0

- Separate time spent in trusted method confirmation from bridge transport timeouts. The prepared confirmation still expires and cancellation never replays the call.
- Expose `agent.reviewConfiguration()` for explicit saved and dismissed results. Other denials, lost responses and transport failures remain errors; existing `configure()` retains its strict completion contract.

## v3.35.0

- Expose verified grantable permissions in installation review and accept explicit exact-package consent in the durable installation request.
- Commit reviewed permissions atomically with package and data identity, reject changed request choices and resource ceilings, and recheck current management authority.
- Preserve existing grants, revocations and security policy across manual and automatic package updates, including data conversion.
- Migrate control schema 7 to 8 without rewriting historical receipts or grants; older writers cannot ignore newly recorded consent.
- Teach authors to use trusted installation permission review, keep model/application configuration separate, and qualify opening the installed instance.

## v3.34.0

- Expose exact missing surface-startup grants in the canonical action projection and SDK, with policy restrictions taking precedence over consent requests.
- Classify surface-open permission, policy, disabled, declaration, package and unexpected failures accurately instead of reporting every failure as permission denial.
- Document independent local rendering, scoped startup requirements and exact-instance first-use permission recovery in version-bound author guides.
- Keep developer-preview confirmation clicks out of the underlying plugin frame while preserving its unsaved content on cancellation.
- Remove the unpatched Picomatch dependency from repository lint tooling; retain all 24 existing lint rules and scoped allowances through Oxlint and behavioral contract fixtures.

## v3.33.0

- Publish version-bound author guides with contract-derived Agent method declarations, permission requirements and trusted configuration semantics.
- Add read-only Host capability and author preview inspection that separates undeclared methods, missing grants, policy denials and unavailable adapters without executing plugin work or changing state.

## v3.32.1

- Keep the arrow cursor throughout visual inspection, including buttons, inputs and interactive canvases; restore application cursors on Escape, host disable, hidden, disposal or failure without rewriting application styles.

## v3.32.0

- Add opt-in visual selection on the authenticated surface channel: bounded DOM hover/click hints, DOM-free dragged regions, mode revision validation, and input interception with Escape cancellation. Hosts retain screenshot and comment presentation ownership.

## v3.31.1

- Finish running finite CSS transitions and entrance animations at the first-presentation boundary, so initial theme changes cannot reveal white controls or transparent content.
- Acknowledge the exact accepted document/context before retiring initialization settlement; preserve infinite, paused, script-controlled and subsequent interaction animations.
- Cover implicit and explicit SDKs, SDK-free documents, delayed pseudo-elements, current-context acceptance and post-reveal motion with real-browser regression tests.

## v3.31.0

- Expose current-authority process byte streams for trusted capability adapters, with independent process grants, bounded leases, exact source ownership and automatic cleanup.
- Route trusted capability HTTP requests through declared connectors, current connection grants and host-owned credential injection; retain source expiry and close idle streams on authority loss.
- Let Agent component profiles explicitly select an installed network connector without granting it.
- Publish conversation contract 1.1.0 and retain the exact 1.0.0 artifact for existing installed clients through `SupportedContracts`.
- Admit host-initiated calls to exact installed capability methods through current session, contract, policy and execution checks without synthesizing browser authority.
- Extend host-authorized file export to ordinary document, archive and binary media, preserving transferred-byte limits and explicit destination approval.
- Verify process and HTTP expiry, cancellation, Host shutdown, missing grants, exact targets, redirects, duplicate leases and document exports.

## v3.30.0

- Publish scoped Agent conversation binding, lifecycle, public observation and generated author SDK contracts without introducing another Agent runtime.
- Serve immutable official capability views inside admitted plugin origins with isolated styles and existing bridge authority.
- Allow trusted capability adapters to invoke native plugin methods through the existing permission, confirmation, target and execution pipeline.
- Qualify view mounting, exact receiver dispatch, request uncertainty, revision conflicts, confirmation replay and revocation through contract, SDK and real-browser tests.

## v3.29.0

- Add explicit application first-presentation commitment without blocking authorized bridge initialization; `surface.presentation.v1` lets older Hosts reject incompatible packages before installation.
- Bind first reveal to the latest applied context revision and allow slot context updates throughout opening.
- Restore Memos data and drafts before reveal, present a stable Weather loading structure, and draw the game before its first reveal.
- Adopt the same first-presentation contract in generated templates while preserving ordinary document compatibility, cancellation, and isolated surface authority.

## v3.28.1

- Enable user-activated pointer lock for native Web applications while preserving independent origins and existing sandbox restrictions.
- Release lock on hidden, blur, close and disposal; require another user activation after returning.
- Expose host input-ownership control and private, generation-bound lock observations for localized Escape guidance.

## v3.28.0

- Extend primary plugin categories with games, lifestyle, health, education, finance, and media.
- Keep source, package, inspection, and installed presentation contracts aligned across Go and TypeScript.
- Preserve existing categories and the omitted-category default without rewriting canonical package evidence.

## v3.27.0

- Require Go 1.27.4 to resolve GO-2026-6859 in the HTTP server.

- Add bounded concurrent host schedule claims with capacity shared by active and unknown dispatches, FIFO queues, and explicit skip-at-capacity behavior.
- Atomically migrate the verified schedule schema 1 to schema 2 while preserving all plans and admission receipts; completion cadence remains a single chain.
- Preserve plugin intervals, Agent execution ownership, runtime wire and capability permissions.

## v3.26.1

- Accept private storage list responses containing the broker's plugin and store identities while validating every required usage counter.
- Qualify empty and populated KV lists through the real browser SDK and HTTP storage broker, including discovery from an independent Surface.
- Preserve storage data, runtime wire contracts and permission checks.

## v3.26.0

- Add author-selected primary plugin categories to package manifests, inspection, installed inventory, and localized presentation contracts.
- Publish one fixed category vocabulary; omitted values mean other, while explicit invalid values fail validation.
- Preserve canonical bytes and presentation digests for packages without categories; keep runtime and durable schemas unchanged.

## v3.25.2

- Export validated external-package installation action, verified source kind and durable completion time in host audit evidence.
- Add bounded, ordered access to retained audit events through the host-only Go API; hosts never inspect platform database layouts.
- Keep plugin permissions, runtime wire and durable schemas unchanged.

## v3.25.1

- Select immutable local author revisions independently of package release SemVer,
  including earlier builds and multiple edits with the same version.
- Restore exact retained preview package/data generations through the existing
  lifecycle, preserving source files, owner binding, revocation and restart recovery.
- Keep external installation/update version rules, plugin API, internal wire and
  durable schemas unchanged.

## v3.25.0

- Add host-neutral durable schedules with owner-bound revisions, stable dispatch
  identities, bounded overlap, local daily calendars and unknown-effect recovery.
- Publish the Agent work capability and generated plugin client through the
  existing permission and capability bridge; hosts retain Agent runtime ownership.
- Preserve plugin interval, control, author and application data lineages. The new
  schedule store initializes atomically and rejects unknown or drifted schemas.

## v3.24.1

- Validate complete author initialization inputs before reserving a managed draft.
  Rejected slugs, names and templates leave no durable claim or partial source,
  so a corrected request works immediately and after restart.
- Reuse the same template preparation for standalone and managed initialization;
  preserve existing crash recovery, owner binding and all durable schemas.

## v3.24.0

- Keep author manifests and repository indexes slug-only. Compile repository-derived
  publication identity before bindings, build and hashing without changing source.
- Add offline local source compilation and `build --release`; remove the source-mutating
  repository identity command. Templates, source schemas and SDK selections share the
  same compiler and independently observed GitHub repository binding.

## v3.23.2

- Keep cold Web surfaces concealed until the replacement document finishes parsing and loading its original module graph. Subscribe before document replacement instead of trusting the previous document's ready state.
- Deliver the initial host appearance and locale context to a claimed SDK bridge before revealing its document, preserving context-driven application mounting without timers, animation frames or visible geometry requirements.
- Qualify delayed modules and delayed bridge context alongside hidden, offscreen, zero-size, blocked-animation-frame and SDK-free applications. Plugin API, internal wire and durable schemas remain unchanged.

## v3.23.1

- Open persistent author-state and managed-workspace directory locks with atomic close-on-exec semantics. Long-lived terminal and service children no longer keep a stopped host's author store locked.
- Verify exclusive ownership while the host is alive and successful reopening after the owner closes while an executed child remains alive on Darwin and Linux.
- Preserve author databases, package data, session authority and all existing schemas; plugin API and internal wire remain unchanged.

## v3.23.0

- Start author templates with an unboxed content surface, compact typography, distinct primary and secondary actions, responsive spacing and touch-sized controls. Apply host light/dark context consistently across all five templates.
- Add explicit trusted-parent context-menu observation for authoring and review surfaces through the existing dedicated-origin, source-bound MessageChannel. Ordinary surfaces preserve their native menus.
- Bind observations to the current frame generation, opaque surface handle, monotonic sequence and bounded event budget; reject stale, malformed and unsolicited messages. Provide normalized click/element geometry and bounded visual target hints without exporting form values or HTML.
- Keep visual text and selectors untrusted and non-authoritative. Hosts own comment presentation, artifact binding, stale-comment review and agent orchestration; no new runtime execution or permission path is introduced.
- Qualify opt-in menus, real and synthetic browser gestures, input-value exclusion and independent surface cleanup in the native Web acceptance harness. Plugin API, internal wire and durable schemas remain unchanged.

## v3.22.0

- Reject foreign repository namespaces in GitHub index choices and before package downloads.
- Generate GitHub plugin identity from the observed numeric repository ID and an
  author-selected slug through `redevplugin repository identity`. Authors do not
  register publishers or manage signing keys.
- Reject GitHub installs and updates whose publisher or plugin identity does not
  belong to the resolved repository, independently of market or index claims.
  Local, uploaded and direct-URL packages retain their actual source provenance.
- Publish matching Go/TypeScript identity helpers, schema and shared fixtures;
  preserve explicit index replacement when generated identity changes.

## v3.20.0

- Wake the exact Surface receiver when an invocation is canceled instead of delaying application notification until the idle claim timer; preserve claimed-call unknown outcomes and existing execution authority.
- Retain source-bound browser baselines for local and delayed method calls, private-resource roundtrips, real cancellation, and independent Surface cleanup, with explicitly scoped heap and DOM observations.
- Keep mobile example details at a stable height so late content updates cannot move the close target during a pointer gesture. Retain concise, viewport-specific browser failure evidence and classify mixed browser/network failures as check failures.
- Add bounded, cancellable waiting for the shared local gate without interrupting its owner or weakening the complete stage plan and evidence checks.
- Compare captured source against the package's exact verified canonical manifest, preserving empty or omitted optional declarations and authored array order while rejecting stale output.
- Keep the default Web application free of unused Host methods and intents, so an ordinary browser-only plugin does not start a Surface method receiver or issue its polling requests. Resource-oriented templates retain their declared actions, and the author preview hides action and resource tools when the package declares none.
- Stop method delivery polling after the final registration is removed and claimed calls settle; resume it when the application registers a method again.
- Streamline the first preview workflow to initialization, dependency installation, and `dev`; keep doctor and check as explicit troubleshooting and pre-publication commands.
- Share author toolchain and dependency readiness checks with `dev`, reporting actionable failures before a development environment is opened.
- Preserve action selection and JSON/scalar drafts across preview refresh, keep pending actions single-flight, and require explicit review of uncertain results without replay. Honor absent confirmation policy and method request schemas.
- Resolve project-relative build tools from the author project rather than the CLI working directory. Cover committed writes with lost responses in browser acceptance.
- Qualify two plain Surfaces at startup, idle, local interaction, and after sibling closure, with separate control and method traffic observations.
- Add an executable host-neutral embedding reference for authenticated inventory, installation, Surface lifecycle, and restart reconciliation; qualify a real independent browser host with packed or published SDK artifacts.

## v3.19.0

- Expose owner-scoped paginated inspected-install receipts so reload and restart recovery retains plugin identity and mutation outcome before installation completes.
- Recheck GitHub package source identity after downloading without requiring immutable Releases, and retry expired failed inspection cleanup.
- Open plugin distribution: ordinary packages and repository indexes replace plugin signatures, publisher trust registries, release references, and developer-mode admission. Platform release manifests, product runtime identity, sandbox authorization, and runtime lease signatures remain unchanged.
- Select each indexed plugin's highest stable namespaced release; support multiple plugins per repository and identical asset names in separate releases. Atomically upsert index entries without dropping sibling projects.
- Route package URLs, GitHub repositories, uploads, and generated artifacts through the same exact inspected-install Execution, with durable user/environment-bound request recovery and progress. Remove the duplicate synchronous HTTP installation and signed-release installation APIs.
- Add repository-plugin selection, original-source update inspection, and persisted automatic-update preferences. Automatic updates require a higher version and unchanged capabilities, never grant permissions, and cannot adopt another source. Explicit updates retain immutable version content and require consent for source changes.
- Publish package inspection and icon evidence from the canonical parser for marketplace ingestion. Official/community classifications carry no installation authority.
- Migrate control schema 6 to 7 transactionally, preserving package identity, assets, data, grants, and execution receipts while removing retired trust metadata. Existing signer-derived update eligibility does not become user consent.
- Preserve shared content-addressed assets when a second installation fails; report committed installation with failed postcommit work without replaying the effect.
- Keep rejected inspections uncommittable even when staging cleanup fails. Save update preferences without interrupting live Surfaces, and preserve the latest preference when committing a previously reviewed package.

## v3.17.0

- Persist failed author build stages and bounded command output independently of successful artifacts; mark interrupted attempts on restart.
- Expose owner-scoped inspected-install absence through a public Go error so hosts can safely recover an interrupted start without importing internal storage.

- Extract the CLI author templates, persistent development state and preview coordinator into the embeddable `pkg/authoring` library.
- Add owner-bound managed workspaces, immutable retained package artifacts, explicit build/capture, isolated preview Hosts and exact preview selection recovery.
- Route author Web Surfaces through the normal dedicated-origin sandbox, HTTP guard and Surface SDK; do not introduce an alternate renderer or implicit permission grants.
- Add durable inspected-package installation requests and generated HTTP/TypeScript clients with exact request replay, concurrent inspection claims and restart outcome reconciliation.
- Migrate control schemas 1–5 transactionally to schema 6 without changing installed data. Introduce the separately selected author-store schema 1 with initialization and deletion recovery.
- Deprecate the candidate DTO prototype in favor of platform-owned artifact references while retaining its public source and schema compatibility. Plugin API and internal wire remain unchanged.

## v3.16.0

- Define the host-neutral repository index, release templates and per-plugin policy digest; provide validation and author CLI commands without granting discovery entries installation trust.
- Include the fixes and qualification changes described in v3.15.2.

## v3.15.2

- Isolate the runaway Worker fuel-exhaustion test with an explicit small fuel budget and a typed budget-failure assertion while retaining its independent two-second deadline. Production fuel, deadline, cancellation and revocation policies are unchanged.
- Include the synchronized TCP and UDP closure fix from v3.15.1. That immutable tag did not complete release qualification because the prior test could reach its deadline before exhausting fuel on a loaded runner; it is not a host-consumable platform release.

## v3.15.1

- Give TCP and UDP cancellation, deadline expiry, explicit closure and revocation one synchronized socket-close owner; wait for the original close and preserve its actual outcome.
- Prevent already-closed socket errors from falsely turning successful plugin disable into an unknown mutation result; retain genuine close failures and existing quotas, grant checks and half-close behavior.
- Cover repeated and concurrent closure, asynchronous cancellation, TCP and UDP, and failed underlying close outcomes. Plugin API, internal wire and durable schema remain unchanged.

## v3.15.0

- Reuse bounded, exact-canonical manifest parses while reading current authorization state on every request; project record-only queries without loading unused grants and policy.
- Replace the Worker interpreter with Wasmtime 50.0.1, retaining validated module caching, prewarm, single-flight compilation and fresh per-invocation memory.
- Bound computation with engine-specific fuel derived from remaining signed lease time, a hard fuel ceiling, memory/table limits and independently checked deadlines; interrupt CPU execution on cancellation and revalidate revocation authority.
- Distinguish computation-budget, memory-limit and deadline failures across runtime, Go, HTTP and TypeScript contracts; preserve unknown mutation outcomes.
- Pin platform builds and generated Worker projects to Rust 1.98.0, and include a reproducible JSON/CPU workload matrix in canonical acceptance fixtures.
- Qualify macOS hardened runtime execution and document the runtime-only executable-memory entitlement required by the engine; host products retain signing and notarization ownership.
- Initialize the Memos schema in one existing atomic transaction and document bounded batches, pages and streams for authors.
- Correct performance fixtures to use public Host-owned state and exclude client admission queues from invocation timing. Plugin API, internal wire and durable schema versions remain unchanged.

## v3.14.0

- Unify author preparation, generated bindings, type checks, builds, business tests, package validation, and source-consistency evidence; retain compatibility with existing project configurations.
- Report missing or mismatched dependencies and Node/Rust targets before building; give Web templates independent business tests and honor custom Cargo target directories.
- Add explicitly selected persistent development environments with exclusive locking, fresh sessions, recoverable metadata, controlled data reset, and manual candidate application that protects unsaved drafts.
- Replace repeated source hashing with debounced filesystem events and bounded reconciliation; preserve single-flight builds and last-valid previews.
- Add real connection review/approval/revocation, loopback-only development policy, schema-based action inputs, confirmed Surface actions, execution inspection/cancellation, and build-stage feedback.
- Prepare development runtimes from attested platform manifests and checksum-verified published Rust crates using the fixed toolchain; cache only identity-bound build inputs and emit auditable evidence.
- Exercise five original templates with packed package dependencies, authenticated browser workflows, draft retention, source failures, explicit reset, and process-restart persistence. Plugin API, runtime wire, and production control schema remain unchanged.

## v3.13.0

- Default to pure Web authoring; add data, monitor and files templates, manifest-derived TS/Rust bindings, check/doctor diagnostics and execution/diagnostic inspection.
- Add signed Surface private KV, settings and SQLite access, conditional writes, atomic batches, bounded transactions and snapshot watches without forwarding Workers.
- Add scoped binary private/selected-file streams and controlled WebSockets with bounded queues, cancellation, exact Surface authority and explicit unknown write outcomes.
- Migrate private files namespace schema 1 to chunked schema 2 transactionally; preserve data, retained snapshots, crash recovery and idempotent reopen. Control and KV schemas stay unchanged.
- Project resource ceilings into verified summaries and generated contracts; expose Worker storage extensions under an explicit feature. Plugin API and runtime wire stay unchanged.
- Cover multi-window conflicts, revision-checked edits/undo, binary transfers, authenticated browser sockets, revocation, resource limits and migration interruption.

## v3.12.2

- Bind parent-SDK execution queries, events and cancellation to the current surface gateway and exact plugin/session owner; preserve host management APIs and application SDK signatures.
- Enforce authenticated read/write ceilings and read-only method effects before local process dispatch, including confirmation preflight. Preserve signed installed package identity and ordinary Web packaging.
- Pin SQLite broker operations to a restricted physical connection, authorize compiled SQL including quoted names and stored views, and limit intermediate values, statement complexity and total concurrent operations. Block database-path metadata access without changing ordinary SQL call shapes.
- Cover cross-plugin cancellation, invalid and revoked gateways, quoted SQL functions, bounded expression allocation, metadata views, and read-only process calls. Plugin API, runtime wire and durable schemas remain unchanged.

## v3.12.1

- Bind runtime recovery observations to the exact active fingerprint, installation timestamp, and management revision; stop returning old startup failures for replaced or removed installations.
- Expose the same identity in Go, HTTP, generated contracts and the UI SDK, with a shared current-record predicate for host presentation.
- Keep recovery reads observational: no automatic worker restart, write replay or readiness inference; preserve current failures, trust revocation and independent sibling results.
- Cover identical-package reinstall, disable, revision changes, explicit retry and HTTP/SDK round trips. Runtime wire, plugin API and durable storage remain unchanged.

## v3.12.0

- Expose a trusted host-owned HTTPS transport for package and release-document downloads, preserving normal VPN, DNS, proxy, private-source and TLS-root policy without changing plugin execution grants.
- Accept canonical IPv6 literal package origins without applying DNS-name validation to IP addresses; host network policy still governs routing.
- Share the host transport with GitHub resolution while retaining per-hop URL, declared-host, credential, quota, staging and content-integrity validation.
- Preserve network failure causes through every trust document and classify network policy denials consistently in durable install operations and HTTP responses.
- Bound and release platform-owned idle connections without mutating or closing caller-owned custom transports; cover proxy-side DNS, private HTTPS, redirects, TLS, cancellation, quotas and Host module wiring.
- Apply trusted host routing to already-authorized HTTPS hostname connectors through isolated grant-bound transport factories, retaining method restrictions, quotas, TLS credentials, cancellation, redirect denial and pool retirement. Exact private-prefix bindings and other protocols retain their address policy.
- Keep plugin API, runtime wire and durable schema unchanged; publish the additive Go adapter with the coordinated platform artifact set.

## v3.11.2

- Preserve exact signed pre-Web v9 manifests in installed records and version history when opening released control schemas, including transactional generation binding and idempotent reopen.
- Keep historical packages non-executable while allowing inventory, disable, uninstall, and upgrade to a current Web package without discarding data or signed history.
- Reject retired package enablement before any state mutation and preserve explicit package-update approval independently of a disabled state.
- Publish an explicit read-only stored-manifest projection and generated inventory types; package admission still requires the current Web contract.
- Cover supported schemas, interruption rollback, corrupt-state rejection, real Host restart, sibling availability, and migration to the current Web package.

## v3.11.1

- Authorize private environment storage for durably claimed intervals without requiring an online-user management session. Preserve exact claim, method, namespace, owner, revision, token, quota and audit checks.
- Persist interval execution and maintenance failures using the existing closed background diagnostic contract.
- Cover strict online-only management adapters, invalid claims and owners, direct API denial, real WASM storage, restart and sibling isolation.

## v3.11.0

- Run declared environment-scoped WASM methods on durable bounded intervals, with one invocation per plan and missed periods coalesced.
- Reuse method authorization, grants, runtime leases and cancellation; authorize unattended work through an explicit host-neutral background policy adapter.
- Persist claims before dispatch, reject stale completion after lifecycle changes, and mark interrupted work unknown without replaying its side effects.
- Migrate released control schemas 1–4 transactionally to schema 5 and expose owner-scoped interval status through the existing inventory API and generated clients.
- Bind interval limits and methods into shared Go/TypeScript security summaries; cover real WASM execution, restart, sibling isolation and lifecycle cancellation.

## v3.10.0

- Convert plugin settings and private files, KV, and SQLite data through declared isolated WASM upgrade methods, using the existing update API and author SDK.
- Atomically switch the verified package and active data generation, retain prior generations for exact version restoration, and preserve shared datasets across ordinary same-shape updates and explicit imports.
- Fence ordinary executions during conversion; reject input writes, network, secrets, processes, selected files, and ordinary resource access. Enforce per-store quotas, bounded conversion time, cancellation, and sticky output limits.
- Migrate control schemas 1–3 transactionally to schema 4, bind verified historical versions to existing generations, and leave inconsistent or unknown durable state unchanged.
- Publish canonical conversion requests, shared Go/Rust/TypeScript-facing contracts and fixtures, CLI data-shape digests, and source-package author SDK coverage. Preserve unknown commit outcomes without automatic replay.

## v3.9.0

- Pin the patched minimatch dependency across tooling to remove globparts amplification exposure.

- Remove redundant HTTP response JSON passes while preserving validated envelope bytes, escaping, headers, and fail-closed encoding errors.

- Discover compatible retained sources through the existing list API using a target installation, with Host-owned identity, shape, expiry, and owner filtering.

- Add explicit retained-data recovery inspection, exact-plan commit, and read-only outcome reconciliation through the Go Host, HTTP adapter, and TypeScript client.
- Atomically exchange a retained generation with an existing disabled installation while retaining both data generations, checking owner, shape, fingerprint and revisions, and preserving disabled state.
- Reject duplicate commits, stale plans and cross-owner requests; reconcile unknown responses after Host restart without replaying the exchange or restoring grants, secrets or prior approvals.
- Keep the existing control schema and Rust runtime wire unchanged: the Host catalog owns the transaction, and existing runtime revocation applies before subsequent execution.

## v3.8.0

- Publish strict security-summary normalization, standalone JSON Schema, canonical JSON, and SHA-256 APIs in the contracts npm package, with types and validators generated from the platform OpenAPI schema.
- Bind optional process and background declarations into the Go summary digest without a second payload field list. Preserve existing hashes when those declarations are absent.
- Preserve required empty method-access arrays for declared network and storage resources. Reject unknown fields, null collections, invalid values, and unsafe numbers without downstream adapters.
- Share canonical byte fixtures across Go and TypeScript for native Web routes, configurable connections, execution declarations, Unicode and numeric boundaries; include the fixtures in the exact release contract set.

## v3.7.4

- Keep ordinary settings available with a Core-only Host and while an unrelated secret store is unavailable. Return an empty secret metadata array when the requested scope declares no secret fields.
- Require the Secrets module only for scoped secret metadata, with the existing explicit feature-not-configured error instead of a nil-adapter panic.
- Resolve required secret metadata before patching settings so a known unavailable authority rejects the operation without committing values or producing an unknown write outcome.
- Cover Core-only reads and writes, persisted revisions, scope isolation, unavailable adapters, and unchanged secret authority behavior.

## v3.7.3

- Preserve required JSON arrays in author presentation catalogs and locale resolution, including empty highlights, surfaces and setting options.
- Fix package inspection and published presentation readback for ordinary Web applications without adding downstream null adapters or changing signed package bytes.
- Cover empty collections in Go serialization and a shared TypeScript presentation fixture; retain detached copies and the existing array-only schema.

## v3.7.2

- Unify local package signing, external-signer publication, release verification, and Host admission on one domain-separated SHA-256 package preimage.
- Keep source, channel, version and distribution authorization in the independently verified release metadata and source policy; package identity remains portable.
- Verify embedded signatures during publication and cover publish-to-admission, revoked keys, tampering and cross-language fixtures.
- Require newly signed packages for the corrected preimage; reject prior raw-JSON and release-context package signatures without compatibility fallback.

## v3.7.1

- Accept exact canonical HTTP loopback IP parent origins for native host listeners without rewriting their authenticated identity.
- Keep child applications on independent allocated hostnames; reject noncanonical IP/port spellings, mapped IPv6, private-network and non-loopback HTTP parents.
- Share parent-origin fixtures across Go and TypeScript and verify native applications, source-bound handshakes, revocation and network isolation in real Chromium with both localhost and IPv4 loopback parents.

## v3.7.0

- Expose declared application methods through the existing source-bound Web bridge and Host intent, authorization, confirmation, and Execution/Event pipeline.
- Bind delivery to an explicit live surface and receiver generation; reject ambiguous windows, stale confirmations, duplicate claims, and late results.
- Publish asynchronous handler registration, exact receiver CAS, bounded queues and cancellation without granting application management credentials.
- Reject unclaimed calls when handlers unregister and preserve unknown outcomes for dispatched writes without automatic replay.
- Cover real Chromium document selection, revision conflicts, native undo, multi-window routing and reload, plus race-sensitive lifecycle, closed request shapes and SDK lease renewal.

## v3.6.0

- Route Worker HTTP, WebSocket, TCP and UDP through one connector-scoped network authority with explicit method declarations, pinned destinations, bounded streams and cancellation.
- Add durable owner-scoped connection review, approval, inventory, replacement and revocation; migrate exact control schemas 1 and 2 transactionally to schema 3.
- Expose native fetch-compatible connection URLs for ordinary Web applications, authenticated by each isolated child session and declared independently from Worker access.
- Require explicit private CIDRs and host policy, keep package downloads public-only, and resolve host credential references and verified TLS/mTLS without exposing secret values.
- Report unavailable connections and stale connection revisions with explicit recoverable HTTP conflict errors.
- Bind active streams to exact session and surface lifetimes, reject stale revisions without canceling current streams, and retain WebSocket message context across bounded I/O operations.
- Validate real Rust Worker protocols, Chromium native fetch streams and isolation, TLS identities, schema migration, cross-origin credential handling and standalone npm consumption.

## v3.5.0

- Add explicit selected-file and directory approval, durable owner-scoped resource authority, bounded lifetimes and quotas, independent revocation, and exact object identity checks.
- Publish Go file-picker adapters, management HTTP routes, closed file-resource contracts, and an ordinary Web SDK over the existing Host I/O table and Worker filesystem API.
- Migrate the exact control schema 1 to schema 2 transactionally, retaining existing state and rejecting unknown or drifted databases without mutation.
- Bind Web handles to their individual surface and revalidate resource authority on every bounded operation, including after restart, policy changes, replacement, and revocation.
- Preserve zero write and seek results across runtime IPC, bound directory pages by encoded size without losing entries, and report dispatched write failures as uncertain without automatic replay.
- Cover real Rust Worker and Chromium open/save flows, partial mutations, concurrent lifecycle changes, approval reconciliation, Unicode paths, and private host-path exclusion.

## v3.4.0

- Publish pkg/testhost to compose the real Host, HTTP adapter, isolated Web surfaces, durable assets, explicit test adapters, bounded events, and verified runtime ownership.
- Deny management and resource access by default; bind test requests to one exact session and loopback origin, preserve real grants and revocation, and clean up only owned temporary state.
- Reuse the public harness in author dev/test and remove the duplicate preview session and HTTP guard assembly.
- Preserve explicit CLI private-storage ceilings and storage-handle authorization, verified by a real Memos SQLite bootstrap.
- Pin the generated Rust toolchain and WASM target, include audited frontend dependency overrides, and remove retired render-acknowledgement documentation.

## v3.3.2

- Validate rooted file descriptors before truncating bytes, preserving both paths when a hard-linked file is rejected.
- Reject copy-overwrite onto the same file, including a rooted symlink alias, before modifying the destination.
- Cover refused writes, copy-overwrite, legitimate truncation, append, and exclusive creation with file-integrity regression tests.

## v3.3.1

- Use a native modal dialog for Showcase app details, keeping background plugin frames out of modal focus and restoring the invoking control on close.
- Preserve newly reopened details when an earlier close event arrives, and cover Escape, backdrop dismissal, and mobile interaction.
- Remove decorative iframe admission animation that interfered with the first plugin click during modal transitions.

## v3.3.0

- Apply Web confinement headers to all responses, including rejected or expired origin routing.
- Correct the even-sized route performance order-bias median, record sustained
  warmup evidence, preallocate complete sample buffers, and lengthen short
  sampling windows without changing
  regression or noise thresholds.

- Expose a trusted-parent origin preparation adapter before child navigation, with aggregate opening deadlines, surface-lifetime cancellation, exact routing metadata, and no token or bootstrap override.
- Replace the virtual-node surface contract with one ordinary Web application runtime. Remove custom JSX, UI patches, rendering proxies, retired asset routes, and legacy package exports. Existing plugin packages must rebuild for the current Web manifest.
- Serve verified HTML, modules, styles, Workers, Canvas, WebGL, and WASM on independent per-container origins with one-use admission, source-bound ports, revocable resource leases, and browser-enforced outbound confinement. Unsupported browsers fail before application code executes.
- Preserve native application routing and Unicode resources; bind each document reconnection to a fresh identity and reject overlapping or stale handshakes.
- Add bounded unsaved-close negotiation and deterministic test clocks while keeping forced revocation independent of application confirmation.
- Migrate all platform examples and author scaffolds to native DOM applications with published Floe styling, light/dark themes, and responsive interactions.
- Validate packed SDK entrypoints in an independent consumer and cover real browser network receivers, lifecycle races, author workflows, and native application performance.

## v3.2.0

- Add the explicit local author project contract and init/dev/test workflow with isolated real Host preview, bounded builds, immutable package updates, explicit grants, and process cleanup.
- Publish production-bridge author fixtures through the UI testing entrypoint and a minimal read-only host embedding example.
- Include canonical project and test-report schemas in the platform release artifact set and real browser author acceptance in the local gate.
- Keep source-built Go platform identity anchored to VERSION when Go adds VCS pseudo-versions or dirty metadata. Published host dependencies retain their exact module identity.

## v3.1.0

- Upgrade golang.org/x/net to 0.62.0 to address reachable HTML parsing and rendering advisories GO-2026-6860 and GO-2026-6866.
- Add explicit Worker permission ceilings and surface startup requirements under authorization.scoped.v1, preserving absent-field package semantics and signed canonical content.
- Enforce the exact method ceiling in Host authorization, execution evidence, runtime I/O brokers, installation review, and permission discovery. Project independent surface availability through the released SDK.
- Add explicit background method and argument declarations under background.method.v1. Apply method policy, confirmation, request/response validation, and the existing execution lifecycle without overriding execution or cancellation behavior.

## v3.0.37

- Compare immutable process launch requests by field instead of hashing environment values and secret references; reject argument/environment boundary collisions and retain the original request after caller mutations.
- Raise the existing fast-uri override to 3.1.9 to address URI normalization advisories.
- Update the Go, npm, Rust, and GitHub Actions dependency groups from Dependabot PRs #38, #40, #41, #42, #43, and #44, including SQLite 1.61.0 and parse 2.8.20, and pin Go 1.27.3 with its matching official Linux validation image.

## v3.0.36

- Upgrade to Go 1.27.2 and golang.org/x/net 0.60.0 to clear the release security audit; pin the matching official Linux validation image and Go-compatible golangci-lint 2.15.0.

- Reuse validated method-schema content in one bounded concurrent compilation cache across manifest decoding and Host calls, preserving complete validation and resource identity.

- Support WebGL and WebGL2 on SDK-transferred canvases through the generated context allowlist while retaining opaque-origin, Worker, network, and canvas-budget restrictions.
- Verify real sandbox rendering, resize, context loss/restoration, close/reopen, native availability semantics, sealed APIs, and rejected resource limits.

## v3.0.35

- Add Host-owned headless background Worker lifecycle management with idempotent startup, cancellation, recovery, and shutdown cleanup.
- Bind process sessions to the originating plugin session/channel, expose bounded list and stream helpers, and release completed background sessions for recovery.
- Project local-process and background declarations in installation security reviews without exposing process handles, credentials, or plugin business state.

## v3.0.34

- Add generic local-process broker access with opaque handles, bounded binary streams, owner isolation, secret references, and process-tree cleanup.
- Add declarative process permissions, resource limits, headless background-entry lifecycle management, and Worker SDK process calls.

## v3.0.33

- Upgrade the Go, npm, GitHub Actions, and Rust dependency groups, including
  stable wasmi 2.0.0 and SQLite 1.59.0. Align the in-process engine identity and
  verified upstream license-source record with the released wasmi crates.
- Retain canvas backing stores on unchanged layout notifications, and verify
  hidden/visible transitions without duplicate initial repaint events.
- Reuse the validated canonical manifest bytes during registry reads and package
  admission instead of normalizing the same JSON twice. Preserve strict manifest
  validation and the original signed wire representation.

## v3.0.32

- Verify trusted-parent handshake transcripts and sandboxed asset bytes on HTTP
  origins using standard SHA-256 without requiring SubtleCrypto. Preserve exact
  transcript encoding, byte limits, digest checks, and sandbox restrictions.
- Generate the embedded renderer hash implementation from the pinned
  `@noble/hashes` dependency, retaining license and reproducible build evidence.
- Verify real network HTTP plugin startup and valid assets in Chromium, and
  reject same-length tampering without weakening browser security settings.

## v3.0.31

- Accept startup Worker prewarming diagnostics in the closed observability
  presentation contract so successful compilation and catalog, runtime, or
  module preparation failures reach durable and host-projected sinks.
- Verify successful and failed sessionless startup using the real SQLite sink,
  including reopen validation and rejection of arbitrary diagnostic content.

- Make examples UI weather reads deterministic while retaining real surface
  startup, Worker UI, WASM persistence, and independent network conformance.

## v3.0.30

- Start bounded worker compilation prewarming when a process Host opens before
  its first user session. Reuse the existing verified runtime lifecycle and
  module cache without creating sessions, leases, invocations or permissions.

- Add an optional bounded persistent release-document byte cache so installed
  plugin recovery does not repeat network downloads on every runtime restart.
  Current projection hashes, signatures, expiry and revocations are revalidated;
  cache failures fall back to the existing verified remote transport.
- Publish the disposable cache's initial SQLite schema and cover restart,
  corruption, changed projections, trust failures, cancellation and quotas.

## v3.0.29

- Open hidden, offscreen, and zero-size plugin surfaces without waiting for
  browser animation frames, while requiring verified initialization, worker
  readiness, and the first validated DOM commit.
- Start bounded lazy asset loading independently of browser paint and keep
  exact-surface cancellation, revocation, and retry behavior.
- Report bounded opening-stage progress and timeout diagnostics without
  exposing credentials or plugin content. Replace the private first-paint
  startup signal with renderer readiness in the current platform contract.
- Cover visibility transitions, suppressed animation frames, and each blocked
  opening milestone with real-browser and contract regression tests.

## v3.0.28

- Wait for the Host runtime, worker modules, and connectivity policy before
  dispatching an authorized worker call, while sharing preparation across
  concurrent calls and never retrying an executed method.

## v3.0.27

- Keep canvas CSS layout separate from backing pixels so hidden surfaces do not
  multiply their device pixel ratio again when a host switches views.
- Defer canvas transfer until layout is measurable, retain hidden canvas pixel
  reservations, and clean up pending opens on surface disposal.
- Validate DPR-scaled dimensions before delivering canvas metrics while retaining
  the existing worker dimension, count, and aggregate pixel limits.
- Update SQLite to 1.57.0, wasmparser/wat to the 0.258/1.258 family, CodeQL to
  4.37.9, ESLint to 10.9.1, and typescript-eslint to 8.68.0.

## v3.0.26

- Preserve the owning button's value when a plugin action is triggered by a
  nested label or icon, so selection controls respond across their full area.

## v3.0.25

- Let sandboxed plugin Surfaces export bounded PNG, JPEG, WebP, SVG, and text
  files through a Host-owned adapter after a current click or submit action.
- Allow sealed plugin OffscreenCanvas instances to encode image bytes while
  keeping constructors, direct downloads, and network escape paths blocked.

## v3.0.24

- Preserve the latest focus and text selection when a controlled Surface input
  receives another edit before its queued DOM patch commits.

## v3.0.23

- Deliver complete `keydown` and `keyup` input from the focused plugin Surface,
  including Canvas, editable controls, buttons, modifier keys, repeat state,
  IME composition state, and keyed target metadata.
- Let plugins install bounded exact keyboard bindings so the sandbox can
  synchronously prevent declared browser defaults without suppressing unbound
  control input.

## v3.0.22

- Deliver bounded wheel input to sandboxed plugin canvases with canvas-local
  coordinates, standard delta modes, and modifier keys.
- Keep wheel ownership on the canvas so zoom gestures do not also scroll the
  containing host surface.

## v3.0.21

- Keep retained plugin surfaces responsive when their host view is not rendered,
  while preserving animation-frame commits for visible surfaces.
- Cancel pending renderer commits during surface teardown so delayed callbacks
  cannot mutate a closed surface or advance its UI revision.

## v3.0.20

- Keep sealed runtime launch compatible with Linux 5.9 and 5.10 by falling
  back to segmented descriptor closure only when `CLOSE_RANGE_CLOEXEC` is not
  supported.

## v3.0.19

- Admit the verified runtime through the historical executable-memfd default
  when a Linux kernel rejects the newer explicit execution flag, while keeping
  the existing digest, ELF, sealing, and containment checks unchanged.
- Start, bind, and prewarm worker runtimes through one enabled-state activation
  path for installs, updates, enablement, downgrades, and startup recovery.

## v3.0.18

- Allow canonical non-negative `maxlength` values on sandboxed input elements.
- Preserve the first renderer failure through opening revocation and local teardown.
- Report one authoritative opening error instead of replacing it with a disposal error.

## v3.0.17

- Resolve each pinned capability contract once while projecting plugin action state and permission requirements.
- Keep exact contract validation while removing method-count-dependent inventory latency.

## v3.0.16

- Treat canceled enabled-plugin recovery as request control flow instead of a cached plugin failure.
- Do not publish or retain a recovery snapshot when the recovery request is canceled.

## v3.0.15

- Classify non-JSON HTTP failures as transport rejections with their HTTP status instead of reporting invalid JSON.
- Preserve invalid JSON diagnostics for successful responses and keep valid platform error envelopes mapped to stable error codes.

## v3.0.14

- Publish explicit release-install failure retryability with each failed progress event.
- Export the canonical TypeScript progress type and decoder so hosts do not recreate the platform event contract.
- Add a closed release-install Execution filter so hosts recover tasks without guessing from general operations.
- Preserve interrupted installation failure semantics across Host restarts.
- Classify unknown internal install failures and temporarily unavailable runtimes as retryable while keeping version incompatibility terminal.

## v3.0.13

- Remove the production dynamic-import CSP probe so normal plugin startup does not emit an expected Console violation.
- Keep strict sandbox enforcement and move the one-time dynamic-import denial check into the browser security harness.

## v3.0.12

- Bind official market installation to a canonical release identity digest and reject tampered release references.
- Remove the obsolete official-install inspection phase while retaining inspection for external package sources.

## v3.0.11

- Let verified presentation icon extraction consume the same exact capability
  contract artifacts as release verification, so capability-backed releases
  retain one fail-closed evidence path through market ingest.

## v3.0.10

- Add direct official-market installation with stable download, verification,
  install, and enable progress events; market installs no longer require a
  package inspection transaction.
- Bind market install declarations to the exact release and verified package
  evidence while retaining inspection for external package sources.

## v3.0.9

- Preserve the instance revoke epoch across retained-data and delete-data
  reinstalls so a freshly installed plugin can mint new surface credentials in
  the same Host session without reviving credentials revoked by uninstall.
- Remove the obsolete control-store external-install bypass so every fresh and
  repeated install commits through the same plugin-data and tombstone
  transaction; the remaining external-package control path is update-only.

## v3.0.8

- Make official release inspection the single installation entry point, reuse
  its short-lived owner-bound verified package during commit, and remove the
  obsolete synchronous release-install route.
- Fetch the release signature and package concurrently after metadata
  verification, keep inspection free of lifecycle and runtime preflight work,
  and derive permission review from verified capability contracts without
  requiring a live business adapter.
- Preserve stable inspection, package, trust, runtime, and retained-data errors
  with the exact failed installation phase.

## v3.0.7

- Add an environment-level reset API with a canonical ownership manifest,
  exact platform-owned paths, preflight, idempotent cleanup, and a cross-process
  Host lock. Reset fails closed for a live Host, a tampered manifest, unsafe
  roots, symlinks, or unrecognized data categories.

## v3.0.6

- Allow reinstall after deleting plugin data and expose a stable error when
  retained plugin data is incompatible with the package being installed.

## v3.0.5

- Validate execution authorization snapshots using the security facts they
  carry, so externally uploaded plugins remain runnable after explicit grants.

## v3.0.4

- Preserve manifest-declared worker permissions in execution bindings so
  authorized worker calls remain valid through runtime execution validation.

## v3.0.3

- Preserve remote release asset missing, integrity, and resolver failures as
  stable platform errors instead of collapsing them into an internal failure.

## v3.0.2

- Derive final public release-manifest verification from the canonical contract
  artifact list so the complete signed release manifest is verified after
  publication.

## v3.0.1

- Publish the filesystem-path canonicalization security fix from the current
  v3 main line as a complete Go, npm, Rust source-crate, and contract package
  set.

## v3.0.0

- Replace the compatibility matrix, contract registry, package-set publication,
  and public runtime/performance version axes with one current plugin API, one
  internal runtime wire, and one externally staged platform release manifest.
- Use `VERSION` as the platform release source and align the Go `/v3` module,
  npm packages, Rust crates, and canonical OpenAPI projection to `3.0.0`.
- Make manifest v9 the only accepted plugin package format and install verified
  plugins directly as enabled while keeping permission readiness Host-derived.
- Use a fresh, explicitly selected `redevplugin_control_v3` state root. ReDevPlugin
  does not discover, import, migrate, mutate, or delete a 2.x state root.

Earlier release history remains available from Git tags. It is intentionally not
maintained here as a current contract or compatibility promise.
