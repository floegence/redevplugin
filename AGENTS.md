# ReDevPlugin Repository Guide

This file is the repository-level operating guide for `redevplugin/`.

Goals:

- keep ReDevPlugin usable as an independent, reusable plugin platform;
- keep host-product boundaries explicit and auditable;
- never develop directly on `main`;
- preserve intentional commit history;
- keep the Git workflow self-contained here instead of depending on another
  repository's guide for day-to-day development;
- publish versioned Go modules, npm packages, Rust source crates, and
  machine-contract artifacts that host products such as Redeven can consume
  without local checkout wiring.

## Repository Scope

`redevplugin` owns the reusable plugin platform as an independently released
library/runtime repository. Host products import it; they do not vendor, copy,
or partially reimplement it. It must stay host-neutral and must not import
Redeven internal packages, Env App internals, Flower/Floret internals,
Workbench components, or Redeven business adapters.

This repository owns:

- the embeddable Go Host library, adapter interfaces, registry, lifecycle APIs,
  package/manifest validation, permissions, confirmations, audit
  contracts, runtime manager/supervisor, and mountable HTTP adapter;
- the TypeScript UI package for sandboxed plugin surfaces, bridge SDK, generated
  clients, settings/intent helpers, and host-neutral developer utilities;
- the Rust `redevplugin-runtime` process plus the host-neutral process lifecycle
  contract used to start, stop, health-check, restart, and observe that process;
- the Rust IPC protocol, WASM actor/job execution, storage/network hot paths,
  quotas, stream handling, revocation handling, and runtime diagnostics;
- OpenAPI specs, JSON schemas, Rust IPC schemas, WASM ABI schemas,
  token/ticket schemas, target-classifier fixtures, generated DTOs, and contract
  hashes;
- CLI commands, plugin templates, host-neutral Flower-generation-compatible scaffolds,
  package/validate/dev-harness tools, replay fixtures, and cross-language tests;
- package publication evidence, registry checksums and provenance, license
  notices, and the canonical platform release manifest for each release.

The repository must be usable as a library/runtime product, not just as a
collection of specifications. When a platform feature is declared supported, it
must provide the host-importable implementation surface that products need:

- Go packages that expose stable constructors, adapter interfaces, DTOs,
  lifecycle services, and mountable HTTP handlers;
- TypeScript packages that expose the sandbox surface host, bridge SDK,
  generated clients, and host-neutral helpers needed by plugin UIs and product
  shells;
- published Rust source crates for `redevplugin-runtime` and
  `redevplugin-worker-sdk`, plus a Go-managed supervisor contract for
  admission, launch, health, shutdown, restart, and diagnostics;
- generated contracts, fixtures, and release metadata that let host products
  validate the exact artifacts they are consuming.

The Go, TypeScript, and Rust pieces are one platform contract. ReDevPlugin
publishes the Rust runtime as source crates. A host product must be able to
import the Go library, mount the HTTP adapter, use the TypeScript surface/bridge
package, and build the runtime binary from exact published Rust source crates
without sibling wiring or a host-local protocol. Keep APIs embeddable,
versioned, and generated where practical.

ReDevPlugin must provide the full front-end and back-end platform implementation
surface that a host imports:

- Front-end platform implementation lives in released npm packages: sandbox
  surface host, iframe bootstrap helpers, asset-ticket/session client pieces,
  bridge SDK, settings and intent helpers, generated clients, replay/dev-harness
  utilities, and host-neutral UI primitives required by plugin UIs and product
  shells.
- Host/back-end platform implementation lives in released Go packages:
  lifecycle services, the Host-owned control database and process-local package
  inspection state, manifest/package validators, permission and
  confirmation pipeline, token/ticket issuance, broker contracts, unified
  Execution/Event envelopes, runtime manager/supervisor,
  stable errors, audit DTOs, HTTP adapter, and adapter interfaces.
- Plugin backend execution lives in the published Rust source crates for
  `redevplugin-runtime`: WASM actor/job execution, IPC, hostcall contracts,
  storage/network hot paths, stream handling, leases, quotas, revoke epochs,
  generation IDs, and diagnostics. Host products build
  the executable bytes but do not own or fork these runtime semantics.
- Host products provide concrete adapters and product policy. They should never
  be asked to implement a second manifest parser, lifecycle state machine,
  sandbox bridge, token issuer, storage/network broker, execution event stream,
  runtime process supervisor, IPC protocol, or WASM executor to make
  ReDevPlugin usable.

Public ReDevPlugin behavior must be expressed as released contracts before a
host product depends on it. A feature that changes plugin lifecycle behavior,
manifest shape, bridge messages, token/ticket semantics, runtime IPC, WASM ABI,
broker behavior, Execution/Event envelopes, registry state, stable errors, or
generated SDK calls is not complete until the Go API, TypeScript API, Rust
runtime contract, machine-readable schema, fixtures, compatibility metadata,
and tests are updated together.

Host products own their own product policy and adapters. For Redeven, that means
Redeven owns session metadata mapping, Local UI/AppServer route mounting,
Env App/Activity Bar/Workbench/Settings integration, Flower/Floret tool wiring,
Desktop/installer bundling, state-root selection, audit sink adapters,
diagnostics sink adapters, secret adapters, and business capabilities such as
container resource management.

ReDevPlugin APIs must expose explicit adapter interfaces and host-neutral DTOs.
If a feature requires a Redeven-specific type or policy decision, keep that
logic in Redeven and pass it through an adapter boundary instead of moving
Redeven internals into this repository.

Do not add a host-specific "convenience" path that bypasses the reusable
contract. For example, a host product may provide a vault adapter or a Docker
capability adapter, but the plugin lifecycle, sandbox bootstrap, bridge tokens,
Execution/Event envelopes, storage/network/runtime brokers, and runtime
supervisor remain ReDevPlugin responsibilities.

Do not leave platform behavior as "the host should implement this later" unless
it is deliberately represented as an adapter interface. A host adapter may
provide policy decisions or concrete resources, but ReDevPlugin must own the
common lifecycle around that adapter: validation, request context, permission
checks, confirmation, token/ticket issuance, lease/quota enforcement, revocation
handling, audit/error shape, and generated client/contract behavior.

The intended host integration shape is:

- the host imports released ReDevPlugin Go and TypeScript packages;
- the host verifies the signed `PlatformReleaseManifest` and builds the runtime
  binary from its exact published source crates with a fixed product toolchain;
- the host verifies, signs, and bundles that product-owned runtime binary;
- the host mounts ReDevPlugin HTTP handlers or calls the embeddable lifecycle
  APIs instead of reimplementing endpoint behavior;
- the host registers explicit adapters for sessions, origin/CSRF policy,
  storage roots, vault access, audit sinks, diagnostics sinks, release-artifact
  resolution, and business capabilities;
- the host product decides where surfaces appear and who may operate them, while
  ReDevPlugin keeps ownership of sandbox bootstrap, bridge handshake, lifecycle
  state, permission evaluation, tokens/tickets, leases, quotas, revoke epochs,
  and runtime execution.

If a host integration needs more than adapter registration, route mounting,
artifact selection, product UI, or business capability implementation, treat the
missing piece as a ReDevPlugin platform requirement and add it here first.

Use this placement rule when designing a new package:

- Platform library: belongs here. It defines reusable plugin package,
  lifecycle, registry, bridge, sandbox, broker, runtime, Execution/Event,
  permission, generated SDK, CLI validator, template, or compatibility
  behavior.
- Host adapter contract: belongs here as an interface, DTO, schema, callback, or
  fixture when the concept is reusable across host products.
- Host adapter implementation: belongs in the host product when it talks to a
  product session model, Env App route, Workbench surface, Desktop installer,
  secret vault, Docker/Podman daemon, shell, cloud account, database server, or
  other product/business resource.
- Reference or fake host implementation: allowed here only for tests, examples,
  conformance harnesses, and developer documentation, and it must not import a
  real host product.

The clean architectural rule is dependency direction:

- host products import released ReDevPlugin artifacts;
- ReDevPlugin never imports host-product code;
- ReDevPlugin owns generic extension mechanics, while host products own the
  concrete business capability adapters registered into those mechanics.

When a new requirement is ambiguous, place it in ReDevPlugin only if it can be
used by multiple host products without knowing Redeven concepts, product UI,
session semantics, or business entities. Otherwise define an adapter interface in
ReDevPlugin and implement the policy or capability in the host product.

## Redeven Host Boundary

Redeven is the first host product, not the owner of the plugin platform. The
boundary must stay explicit in both directions:

- ReDevPlugin defines the plugin package format, manifest schema, source identity and enable state machines, lifecycle API, sandbox bootstrap,
  bridge protocol, token/ticket rules, permission evaluation, confirmation
  intents, storage/network broker contracts, runtime manager/supervisor, Rust
  runtime wire, WASM author ABI, CLI validators, templates, and release manifest.
- Redeven defines product policy and host adapters: session metadata mapping,
  CSRF/origin enforcement, local policy caps, state-root selection, audit and
  diagnostics sinks, secret vault integration, Env App placement, Workbench and
  Settings presentation, Desktop packaging, installer wiring, Flower/Floret
  orchestration, and Redeven-owned business capabilities.
- ReDevPlugin may provide host-neutral UI SDK pieces and reference components,
  but it must not contain Redeven navigation, Activity Bar layout, Workbench
  chrome, product copy, or Flower-specific interaction logic.
- Manifest surfaces use only host-neutral `view`, `command`, or `background`
  kinds plus optional semantic intent. Host products map those declarations to
  navigation, workspace, settings, modal, or command placement.
- Redeven may wrap ReDevPlugin routes, commands, and generated clients to fit
  its product shell, but it must not carry a second manifest parser, weaker
  validator, alternate package builder, independent registry lifecycle, forked
  bridge protocol, or separate runtime execution model.
- Redeven may expose product-specific CLI commands or UI routes, but the
  platform-management behavior behind them must still be ReDevPlugin library or
  HTTP-adapter behavior.
- Business capabilities such as container management are host adapters
  registered by Redeven. They are not plugin runtime mechanisms and must not be
  implemented as generic ReDevPlugin core unless the capability becomes
  host-neutral by design.
- Capability schemas ship as exact artifacts in the platform release manifest. Host adapters register
  known capability contracts, and release requirements bind only to that closed
  local registry; no independent capability publisher or remote admission chain
  exists.
- ReDevPlugin may define the generic capability registration contract, request
  context, permission hooks, Execution/Event envelope, and audit/error shapes;
  Redeven owns the adapter implementation that talks to Docker, Podman, local
  files, shells, cloud APIs, or any other Redeven-specific resource.
- Flower-generated plugins are supported through host-neutral templates,
  validators, SDKs, replay harnesses, and lifecycle APIs in ReDevPlugin.
  Redeven/Flower owns user intent collection, approval UX, environment selection,
  prompt orchestration, and any product-specific generation policy.

Use this responsibility matrix as the default decision rule:

| Area | ReDevPlugin owns | Host product owns |
| --- | --- | --- |
| Package and source | Package layout, canonical hashes, manifest validation, source identity, release artifact identity | Which registries or local sources are allowed, product review UX, enterprise policy caps |
| Lifecycle | Install, enable, open, disable, uninstall, update, downgrade, export/import, diagnostics, and data-retention APIs; durable owner-scoped inspected-install Executions with idempotent request recovery, restart reconciliation, progress, and stable failure codes | Where those actions appear in product UI, who may invoke them, and how they are audited in the host product |
| UI runtime | Sandboxed iframe bootstrap, asset ticket/session protocol, bridge SDK, dedicated-origin source/port-bound MessageChannel messaging, settings and intent contracts | Activity Bar, Workbench, Settings, Desktop shell, route mounting, native product chrome, and product copy |
| Backend runtime | Rust `redevplugin-runtime` source crates, runtime admission and manager/supervisor, WASM actor/job model, IPC, leases, quotas, revocation, hostcall contracts, stream envelopes | Fixed package coordinates and toolchain, verified source build, product binary/SBOM/provenance/signature, process placement, and diagnostics presentation |
| Storage, network, and secrets | Host-neutral broker contracts, request contexts, Go connectivity target classification, quotas, secret reference contracts, and stable errors | Concrete vault, filesystem root, environment policy, allowlists, proxy settings, and product-specific grant UX |
| Business capabilities | Generic capability adapter interface, permission hooks, Execution/Event envelope, and audit DTOs | Docker/Podman, files, shells, cloud services, database access, local product APIs, and any domain-specific adapter |
| Plugin generation | Templates, validators, package builder, replay harness, generated SDK clients, and example fixtures | Flower prompt orchestration, user intent collection, environment selection, review/approval UX, and generated-plugin install flow |

If the right column is needed before the left column has a stable contract, add
or fix the ReDevPlugin contract first and release it before asking a host product
to depend on the behavior.

Plugin distribution is open. Authors publish ordinary `.redevplugin` packages
and a repository index. Plugin signatures, trust evidence, publisher registration,
review admission, release references and external signer exchanges are disabled
and absent from public contracts. Official/community classification is display
metadata and never changes installation or update authority. GitHub-distributed
packages use `github.repo.<numeric-repository-id>` as their publisher and that
prefix plus one author-selected slug as their plugin ID. The released author CLI
resolves and writes these values before packaging; markets and Hosts validate
against independently observed repository IDs. Local declarations never acquire
GitHub source authority. Repository rename/transfer preserves identity; a fork
or replacement repository receives a different namespace.

The platform owns source resolution, package inspection, exact content and owner
binding, one durable inspected-install Execution, progress and retry recovery.
Installing enables the plugin. Runtime permissions require explicit exact-package
consent through `approved_permissions`; omitted consent grants nothing. Manual
installation commits the reviewed grants and package atomically. Automatic
updates require a saved user preference, the original source, a higher stable
version and unchanged capabilities. Source changes require explicit confirmation;
same-version content replacement is rejected. Hosts provide source selection,
review presentation and scheduling UX through these released APIs.

Runtime isolation, permission grants, session credentials, token/ticket and lease
verification remain unchanged. Platform release manifests and product runtime
artifact validation remain independent release requirements.

Any platform bug found while integrating Redeven must be fixed in ReDevPlugin
first, released as a versioned artifact, and then consumed by Redeven. Temporary
Redeven-side workarounds are allowed only inside an unmerged feature branch and
must not become the committed integration contract.

## Boundary Enforcement Checklist

- Name published SDK entry points, author examples and method contracts for the
  reusable capability. They must make sense in an independent host. Product
  vocabulary, setup, model preferences and product-specific recipes belong in
  the consuming host's version-bound author guide, not an SDK convenience alias.

Use this checklist whenever adding or reviewing ReDevPlugin code:

- If the code imports Redeven, Env App, Workbench, Flower, Floret, Desktop, or a
  Redeven business package, the boundary is wrong. Replace the import with a
  host-neutral adapter interface, DTO, schema, or callback.
- If the feature mentions a concrete product route, menu, Activity Bar position,
  Workbench layout, Flower prompt, local installer path, or Redeven session
  field, it belongs in the host product unless it can be expressed as a generic
  adapter contract.
- If the feature talks to Docker, Podman, shells, files outside a plugin storage
  namespace, cloud-provider APIs, database servers, or any other business
  resource, ReDevPlugin may own the permission and Execution/Event envelope, but the
  concrete adapter must live in the host product.
- If a plugin UI document is loaded, the loading path must remain the
  ReDevPlugin sandbox bootstrap, asset-ticket/session validation, and
  dedicated-origin source/port-bound MessageChannel bridge handshake path.
  Every live container uses a fresh origin distinct from the parent hostname.
  Bootstrap must validate the exact allocated origin and window source before
  transferring a port. Browser network confinement must pass admission before
  plugin scripts execute; no legacy renderer or permissive fallback is allowed.
  Authorization must additionally bind the window source,
  transferred `MessagePort`, asset session, surface instance, bridge nonce,
  active fingerprint, session hash, management revision, and revoke epoch. Host UI
  chrome may surround the surface but must not replace that path.
- Live application methods use declared surface routes, source-bound bridge
  registration and the same Host intent, confirmation and Execution/Event APIs.
  The platform owns exact receiver targeting, one-time claiming, cancellation,
  bounded queues and unknown-outcome handling; hosts own Agent orchestration,
  document placement and review UX. Applications keep their own revision and
  undo model. Hosts must not implement a second application-call dispatcher.
- Host UI interaction ownership observations must travel over that same
  source/port-bound surface channel and remain tied to the current frame
  generation and opaque surface handle. They may report activation, focus,
  wheel/local-scroll, text-selection, and action intent for host placement and
  chrome behavior only. Action names and target keys remain plugin-controlled
  semantic metadata and must never become permission, route-authorization,
  identity, or privilege inputs. Opt-in context menus use the same channel and
  return only bounded visual target hints and normalized viewport geometry.
  Opt-in visual selection uses mode revisions on that same channel, intercepts
  clicks and drags, and reports hover/selection/cancel with DOM-free regions.
  Hosts bind comments to their reviewed artifact and own stale-comment handling;
  visual text and selectors are untrusted context, never executable authority.
- Saved host layout and live surface authority are separate lifetimes. Hosts may
  retain a product container while its SDK slot is closed or invalidated, then
  open a fresh slot after authoritative session, inventory, and permission
  reconciliation. Each simultaneous container owns an independent slot and
  iframe; hosts must not move or reuse an iframe between containers. Revocation
  and unknown-outcome invalidation remain platform-owned and cannot be bypassed
  to preserve layout. Placement persistence, current-mode navigation, and removal
  after confirmed uninstall belong to the host product, not platform stores or
  manifest fields.
- A close whose response is lost must be reconcilable through the idempotent
  single-surface revocation contract. Reconciliation may confirm that the exact
  bound surface is closed or authoritatively absent, but it must not widen into
  session-scope revocation or affect sibling surfaces.
- Closed authenticated plugin sessions use the Host-owned Go maintenance
  lifecycle. Fresh close, startup recovery, teardown resume, and finalization
  bind the exact four-hash session scope and one opaque durable teardown
  identity without an HTTP, npm, Rust IPC, plugin-callable, or host-adapter
  maintenance path. Unknown or conflicting durable state fails closed without
  mutation, and platform fence deletion remains the finalization commit point.
- Permission requirement discovery must project only the active plugin
  version's Host-verified capability contracts and bind the result to the
  plugin instance, active fingerprint, version, management revision, contract
  identity, and contract hash. It must not trust manifest-authored permission
  claims or require a concrete capability adapter to be currently available.
- If a plugin backend executes, it must execute through the Rust
  `redevplugin-runtime` WASM actor/job model. Third-party native processes,
  container images, shell hooks, dynamic libraries, and postinstall scripts are
  not plugin backend mechanisms.
- If runtime process lifecycle code is needed, it belongs in ReDevPlugin as a
  host-neutral admission layer and manager/supervisor with explicit hooks for a
  host-provided trusted directory handle, expected runtime artifact identity,
  logging, health reporting, and shutdown deadlines. Host products build the
  product binary and may call those hooks, but must not implement a parallel
  supervisor.
- If a contract is observable by a host product or plugin author, update the
  canonical schema, generated types, fixtures, release-manifest generator,
  release metadata, and tests in the same change.
- Tests for host integration should use a small fake host adapter inside this
  repository. Do not import Redeven tests, fixtures, package paths, or product
  configuration as the ReDevPlugin test oracle.

## Cross-Repository Dependency Boundary

Host products consume ReDevPlugin through published artifacts only:

- Go module versions;
- npm package versions;
- Rust source crate versions and registry checksums for `redevplugin-runtime`
  and `redevplugin-worker-sdk`;
- package publication evidence and the closed Cargo dependency metadata;
- the signed `PlatformReleaseManifest` release asset, whose exact artifact
  hashes bind the released canonical contracts and packages.

Do not require host products to use local `../redevplugin` checkouts. Do not
document or support `go.work`, `go.work.sum`, `replace`, `file:`, `link:`,
`workspace:`, `portal:`, Rust path overrides, absolute paths, relative sibling
paths, copied source trees, or build aliases as a host-product integration path.
Run dependency and contract checks that touch Go with `GOWORK=off`.

When ReDevPlugin changes a public contract, update the canonical schema,
generated types, fixtures, release-manifest generator, release notes, and tests
in the same feature change. Host products validate the one platform release and
its exact artifact hashes without reconstructing a compatibility matrix.

Do not publish a feature as "implemented" for a host product until the Go/npm
libraries, Rust source crates, generated SDKs, canonical contracts, signed
platform release manifest, and package publication evidence that the host
consumes are released together. The host-built OS runtime binary is a product
artifact and is not a ReDevPlugin release artifact.

## Durable Schema Migration

ReDevPlugin owns the migration lifecycle for every durable schema and on-disk
layout that ReDevPlugin defines. Host products select the state root and invoke
released migration APIs, but they must not copy ReDevPlugin schemas, SQL, file
layout rules, or migration state machines into host code.

### ReDevPlugin 3 Current-Only Baseline

ReDevPlugin 3 has one platform SemVer, one app author compatibility input,
and one internal Host/runtime wire. The root `VERSION` file is the only editable
platform-version source. The Go module major is `/v3`; npm and Cargo package
versions, OpenAPI `info.version`, generated version constants, release tags,
and registry readback must equal that source. Current packages declare only
manifest v10 with `app.app_id`, author source v2 with `app.slug`, and
repository-index v2 with `apps[]`; current author and package contracts use
`plugin_api=1`. The bounded v9 reader exists only for read-only inventory of
retained historical packages. Go Host and Rust runtime use
`internal_wire=1`, carried only by the exact Hello/HelloAck handshake; normal
frames do not carry or negotiate a version.

The canonical contract sources use fixed names, including
`spec/openapi/plugin-platform.yaml`,
`spec/internal/runtime-wire.schema.json`, and the current plugin/WASM author
contracts. Do not restore versioned predecessor files, aliases, fallback
decoders, compatibility ranges, or a second ABI/version axis. The staging-only
`PlatformReleaseManifest` is the sole platform artifact index; it is generated
after package artifacts, signed as a release asset, and is not checked into any
package whose hash it contains.

Persisted package identity is not executable admission. Installed pre-Web v9
records released before 3.3 may retain the exact signed manifests without a
`surfaces[].web` declaration, including their version and data history. The
bounded `DecodeStoredCanonical` reader and read-only inventory projection exist
only while such records remain. They must never synthesize Web declarations,
rewrite signed content, authorize execution, or revive the retired renderer.
Current package admission and execution remain strict; a user can disable,
uninstall, or update the retained installation to a current package. Unknown,
mixed, corrupt, and future declarations remain rejected. Removing this reader
requires proving no supported installed or historical data still needs it.

Manifest presentation is author-owned package content. ReDevPlugin owns
its validation, canonicalization, locale resolution, inspection, and installed
inventory projection. A host or market must consume the verified normalized
presentation and must not maintain a second manifest parser, author-copy
catalog, plugin-ID presentation marker, or host-authored replacement copy.
When a presentation declares a package-local icon, ReDevPlugin also owns the
verified icon evidence and controlled extraction path. Hosts and markets consume
only the published versioned evidence and extracted bytes; they must not parse a
`.redevplugin` archive, recompute icon metadata, or substitute an icon by plugin
identity. A market may retain only the current evidence-bound derived image and
must not treat it as package or installation authority.

The control database kind is `redevplugin_control_v3` at schema version 8.
Schema 2 transactionally migrates the exact released schema 1 and adds selected-file
resource authority without changing existing registry, grants, or settings.
Schema 3 adds owner-scoped controlled connections through the same atomic migration
without modifying selected files, plugin data, registry, grants, or settings.
Schema 4 adds exact package-bound retained generations for atomic plugin data
upgrades and downgrade restoration through the same migration lifecycle.
Schema 5 adds environment-owned durable interval plans and execution claims.
ReDevPlugin owns schedule reconciliation, bounded dispatch, crash recovery, and
revision-bound cancellation. Hosts supply BackgroundPolicyAdapter and present
verified inventory state; they must not implement a second scheduler.
Schema 6 adds a unique owner-scoped inspected-package install claim to the
existing Execution authority, preserving request receipts across restart.
Schema 7 removes retired plugin admission fields from existing records and
retained generations transactionally, preserving package identity, grants, data
and execution receipts. It does not infer new execution permission or update
sources. Schema 8 fences the explicit permission-choice field in inspected-install
receipts without rewriting released receipts, grants, packages or data. Repeated
requests must retain the original reviewed permission set. The Host accepts only an explicit state root and never discovers or imports a
2.x sibling root. A wrong, legacy, drifted, or future root fails closed without
changing its bytes. The v3 kind is the permanent lineage once 3.0 is released;
future supported changes append contiguous migrations instead of resetting the
kind or silently importing an older lineage.

- Every change to a released ReDevPlugin-owned durable schema or layout must
  include an automatic, versioned, idempotent, and crash-recoverable migration
  path from every supported released predecessor before new readers or writers
  open that state.
- A normal upgrade from recognized supported state must not fail with an error
  that requires the user to delete a database, run SQL manually, or reinstall.
  Startup errors are reserved for unknown, corrupt, ambiguous, tampered, or
  future state that cannot be migrated without violating ownership or security.
- Migrations must preserve user data whenever ownership and semantics are
  provable. State whose owner cannot be proven must be retained in an atomic
  quarantine and replaced with a fresh owner-scoped generation; automatic
  migration must never silently assign ambiguous state or delete quarantine.
- Migration entrypoints must recover safely from every persisted intermediate
  state and return the active durable root only after the committed generation
  has been verified. Repeated startup must reuse that generation without
  rewriting or discarding data created after migration.
- A fully committed generation may atomically rebind after only its enclosing
  state-root directory identity changes, but only when every recorded internal
  filesystem identity, snapshot hash, inventory binding, generation marker, and
  quarantine binding remains exact. File-level copies or restores that change
  recorded snapshot identity, incomplete migrations, cleanup transactions,
  tampered journals, and future state must remain fail closed without mutation.
- A host may recover an otherwise valid committed root whose file-level copy or
  restore changed recorded snapshot identity only through the released explicit
  inspect-and-commit recovery API. Inspection is read-only and commit binds the
  exact plan hash; the transaction atomically retains the complete prior root in
  an undeletable recovery archive, creates a new empty owner-scoped generation,
  never reauthorizes prior registry, grant, setting, secret, or storage state,
  and resumes idempotently after every persisted stage. Normal startup must not
  invoke this recovery or mutate an eligible root without host approval.
- Tests must cover fresh install, each supported historical schema or fixture,
  interruption recovery, idempotent restart, data preservation, and fail-closed
  handling that leaves unknown or corrupt state unchanged.
- ReDevPlugin must not inspect, migrate, or delete schemas owned by a host
  product or another component. Those repositories own their own migrations;
  the cross-repository boundary remains explicit even when their state roots are
  colocated by a product.
- Migration behavior is a released platform contract. Update the public Go API,
  machine contracts and fixtures when observable, release notes, and the exact
  `PlatformReleaseManifest` artifact set together before a host consumes it.

## Host-Owned Scheduled Work

`pkg/schedule` owns neutral durable cadence, dispatch intentions and receipts for
verified built-in or extension work. Hosts own business graphs, target admission
and current authorization; unknown dispatches are reconciled, never replayed.
A host may take ownership of its standalone ledger through the transactional
schedule handoff API. The source library validates and transfers exact released
layouts through typed callbacks. The receiving host owns its successor schema.
This separate store does not alter plugin interval or control-store semantics.
The published `agent.work` capability uses the existing capability bridge and
permission lifecycle; host adapters own Agent engines and business results.

## Author Resource Boundary

Manifest-derived bindings never infer permissions. Pure Web Surfaces may access
explicitly declared private resources without a forwarding Worker. Resource
ceilings, binary streams, bounded snapshots and controlled sockets remain
platform-owned, session/Surface-bound and revocable. Hosts present verified
declarations and register adapters; they never implement alternate resource
endpoints or author runtimes. Private files namespace schema 2 automatically
upgrades recognized schema 1 and preserves retained snapshots read-only. This
layout is separate from control and application-authored schema versions.

## Local Author Workflow Ownership

Author input declares a repository-local `app.slug` in `redevplugin.source.v2`;
repository indexes declare the same slug in `apps[]` and never numeric IDs or
full package identities. ReDevPlugin compiles the canonical v10 App identity and bindings
before build, package hashing and publication without modifying source files.
Local author operations require no GitHub lookup. GitHub release preparation,
market discovery and Host admission independently resolve actual repository
identity. A source document cannot be admitted as a package. No publisher
registration, signing requirement, compatibility alias or host-local parser is
introduced by this separation.


ReDevPlugin owns the source-project pipeline, generated bindings, readiness
checks, persistent developer environments, candidate application, connection
review tooling, and verified published-source runtime preparation. Hosts and
Flower orchestration invoke these released tools rather than rebuilding them.
Version-bound author guides and read-only capability/permission inspection also
belong to ReDevPlugin. Hosts expose them through owned author contexts, supply
product capability notes and exact-instance settings navigation, and preserve
unknown read outcomes. A binding does not declare methods; inspection never
dispatches adapters, grants authority or certifies business execution.
Developer state is explicitly selected and project-bound; stable data ownership
never preserves prior session or Surface authority. Preview writes use the normal
Host lifecycle, permission, confirmation and Execution APIs. Local runtime build
evidence does not replace a product's binary signing or release provenance.

## Git Workflow (Worktree, Required)

This section is the authoritative ReDevPlugin copy of the Git workflow. It
mirrors the generally applicable parts of Redeven's public runtime repository
rules, adjusted for this repository's package names, worktree names, and release
artifacts. Developers should be able to follow this file alone for day-to-day
ReDevPlugin work.

When Redeven changes its public runtime Git discipline, review this section in
the same cross-repository change and copy over any generally applicable rule.
When this repository changes its plugin-platform boundary, review Redeven's
`AGENTS.md` in the same change so both sides continue to describe the same
dependency direction and ownership split.

Generally applicable Redeven rules include worktree-only development, clean
`main`, full-tip `main` pushes, private feature branches, fast-forward
integration, no routine backup branches, short-lived stash use, `go.work`
prohibition, published-dependency consumption, conflict resolution in feature
worktrees, English maintained docs/comments, Conventional Commit messages,
local gate before commit, and `AGENTS.md` as the repository rule source. Do not
copy Redeven product-specific UI, OKF, release, Desktop, Flower, or installer
rules unless they are rewritten as host-neutral ReDevPlugin rules.

The ReDevPlugin copy of the Git discipline must stay self-contained. A developer
working only in this repository should not need to open Redeven's guide to know
how to create a worktree, sync a feature, resolve conflicts, run local gates,
preserve meaningful commits, avoid local sibling wiring, or integrate back to
`main`. When Redeven adds a generally applicable Git rule, copy the rule here in
ReDevPlugin terms instead of linking to it as an external prerequisite.

Do not replace the concrete procedure below with a pointer to Redeven's
`AGENTS.md`. ReDevPlugin contributors must have the full day-to-day Git
procedure in this repository, including worktree naming, branch naming, rebase
sync, fast-forward integration, conflict handling, stash cleanup, no-backup-branch
discipline, `go.work` prohibition, released-artifact dependency policy, and
local quality gates. Redeven's guide may be the source of a generally useful
rule, but this file is the rule that governs this repository.

If a rule cannot be copied because it depends on Redeven product concepts, do
not import the product rule by name. Either omit it or rewrite the durable
host-neutral invariant that applies to ReDevPlugin. Examples of rules that must
not be copied verbatim include Redeven Desktop verification, Workbench
interaction contracts, Flower UI projection, OKF maintenance, installer routes,
and Redeven runtime release tags.

When copying a generally applicable Git rule from Redeven, make it actionable in
ReDevPlugin terms in this file: include the concrete `../redevplugin-feat-*`
worktree naming, the release-artifact dependency constraints, the local gate
expectations for Go/TypeScript/Rust/contracts, and the forbidden local wiring
forms. Do not add a sentence that merely tells contributors to "see Redeven" for
the actual procedure.

- Never develop directly on `main`.
- The only direct-`main` exception is the first repository bootstrap commit that
  creates this guide before a usable `origin/main` exists. After that commit, all
  changes must use the worktree flow below.
- Every change must be done in a dedicated worktree plus feature branch.
- `main` is only for `pull --ff-only` and final integration.
- Do not leave uncommitted changes in the `main` worktree.
- Before creating a feature worktree, synchronize `main` with
  `git fetch origin`, `git switch main`, and `git pull --ff-only`. If this is a
  fresh bootstrap and `origin/main` does not exist yet, finish publishing the
  bootstrap `main` before starting normal feature work.
- `main` and `origin/main` may only be exact matches, or local `main` may be
  ahead with the intent to push the complete current local tip. Do not maintain a
  plan where only some local `main` commits are pushed and newer local `main`
  commits remain unpublished.
- Do not create routine `backup/*` branches. If recovery is needed, abort the
  rebase, inspect the feature worktree, and use explicit user-approved branches
  only when the branch itself has a real collaboration purpose.
- `git stash` is allowed only as a short-term safety rope before rebasing or
  switching context. Every stash must be applied back and continued, or dropped
  once it is confirmed obsolete. Do not leave stale stashes as hidden work.
- Never introduce or rely on `go.work` or `go.work.sum` in this repository,
  sibling repositories, or their shared parent directory as a cross-repo
  development shortcut.
- Do not wire local sibling repositories into builds, tests, examples, fixtures,
  docs, generated contracts, or release validation.
- If local `main` is pushed, push the full current local `main` tip together with
  all of its latest commits.
- Do not partial-push `main`, and do not update `origin/main` through another
  branch while newer local `main` commits remain unpublished.
- One task may own at most one feature worktree and one feature branch at a
  time.
- Before creating another task-owned worktree or branch, finish or stop the
  current task and remove the worktree and branch that this task created.
- Never remove or modify worktrees, branches, or stashes owned by another task.
- Do not mix independent topics in one feature branch. If two pieces of work can
  ship or be reviewed separately, they should use separate worktrees.
- Feature worktree directories live next to the repository and use the
  `../redevplugin-feat-<topic>` naming pattern. Feature branches use
  `feat-<topic>` unless the user explicitly requests a different name.
- Keep feature branches private until they are merged into `main`.
- Do not push feature branches or create pull requests unless the user explicitly
  asks for that collaboration path.
- Do not create a pull request merely to trigger CI; by default, fast-forward the
  ready feature into `main`, push `main`, and verify the `main` Actions run.
- Every push of `main` must be followed by an explicit check of the corresponding
  GitHub Actions run. A push is not complete evidence until the required Actions
  jobs finish successfully; if a run fails, diagnose and fix the failure (or
  report the concrete blocker) before declaring the change complete.
  Ordinary GitHub push and pull-request CI is intentionally a short source
  integrity check. Complex tests, browser/runtime conformance, packaging,
  performance, property, and stress coverage belong to the exact-main local
  pre-push gate. Run that local gate first and use CI as a quick independent
  confirmation, not as the first validator or a duplicate full gate.
- Default sync strategy for a feature branch: `git rebase origin/main`.
- Do not merge `origin/main` into a feature branch in the normal flow.
- If a feature worktree needs to catch up with `main`, rebase it on
  `origin/main` from inside that feature worktree and resolve any conflicts
  there.
- Preserve intentional commit history when integrating:
  - use `git merge --ff-only "$BR"` on `main` once the feature branch history is
    ready;
  - if the feature branch history is too noisy, clean it inside the feature
    branch before integration instead of hiding it behind `--squash`.
- Do not use `git merge --squash` as the default integration path. This
  repository preserves meaningful commits the same way Redeven does; noisy
  feature history should be cleaned before the fast-forward merge.
- Resolve conflicts only inside the feature worktree, never on `main`.
- Do not merge feature branches into each other.
- Do not use local sibling repositories as an unpublished integration surface
  during development. When a change needs an upstream fix, land and release that
  upstream artifact first, then consume the released version here or in the host
  product.
- Do not commit changes that make this repository require a Redeven checkout to
  build, test, validate contracts, generate SDKs, or run examples. A fake host
  adapter inside this repository is acceptable; a real Redeven package import,
  path alias, fixture dependency, or local runtime lookup is not.

Recommended setup:

```bash
git fetch origin
git switch main
git pull --ff-only

BR=feat-<topic>
WT=../redevplugin-feat-<topic>
git worktree add -b "$BR" "$WT" origin/main
```

## Feature Sync

Inside the feature worktree:

```bash
git status
# The worktree must be clean before rebasing.

git fetch origin
BASE=$(git rev-parse HEAD)
git rebase origin/main
```

If conflicts happen:

```bash
git add <resolved-files>
git rebase --continue
```

If you are unsure:

```bash
git rebase --abort
```

After every rebase:

```bash
git range-diff "$BASE"...HEAD
git diff origin/main...HEAD
```

Then rerun the relevant local quality gate from this file. For public contracts,
also inspect the generated contract diff and staged release-manifest fixture so
the feature still represents the intended API surface after replaying on latest
`main`.

Do not continue after a failed or uncertain rebase by manually deleting conflict
markers until the tree compiles. Abort, reassess the latest `main` shape, and
replay the feature intent deliberately.

If `git stash` was used before the rebase, immediately apply or drop the exact
stash after the rebase decision. Do not leave the repository with hidden pending
work.

## Integration Back To Main

Once the feature branch is ready:

```bash
git switch main
git fetch origin
git pull --ff-only

# If local main is already ahead of origin/main, publish the full local main tip first.
# Do not keep older local main commits unpublished while only pushing the new feature result.
# git push origin main

git merge --ff-only "$BR"
git push origin main
```

Cleanup:

```bash
git worktree remove "$WT"
git branch -d "$BR"
```

If the feature branch was pushed:

```bash
git push origin --delete "$BR"
```

Additional rules:

- Remote `main` should always move directly to the latest local `main` tip
  whenever `main` is pushed.
- Do not discard, collapse, or silently rewrite meaningful feature commits during
  integration.
- Integration and conflict resolution must preserve the semantic intent of all
  involved branches, not just produce text that compiles.
- Before resolving merge or rebase conflicts, review the substantive commits on
  each side for new features, bug fixes, behavior changes, tests, and
  user-facing workflows.
- Do not drop, overwrite, or silently weaken current or historical functionality
  unless the user explicitly approves that product decision.
- If two branches introduce incompatible behavior, surface the product or
  architecture tradeoff instead of choosing one side silently.
- After resolving conflicts, run focused checks for the affected behavior in
  addition to the repository quality gate.
- If a feature branch has already been pushed and someone depends on it, switch
  to a conservative coordination flow instead of freely rewriting history.
- Do not integrate a feature branch that depends on unpublished sibling
  repository state. ReDevPlugin should be independently buildable, testable, and
  releasable from its own checkout.

Recommended Git configuration:

```bash
git config --global rerere.enabled true
git config --global merge.conflictstyle zdiff3
```

### Commit Messages

Use Conventional Commit style for every commit:

```text
<type>(<scope>): <summary>
```

Rules:

- Use a lowercase type. Prefer `feat`, `fix`, `docs`, `test`, `refactor`,
  `chore`, `build`, or `ci`.
- Always include a concise lowercase scope that names the affected area, for
  example `host`, `runtime`, `ipc`, `wasm`, `ui`, `sdk`, `contracts`, `cli`,
  `templates`, `release`, or `repo`.
- Keep the summary in imperative mood, start it lowercase, and omit a trailing
  period.
- Use English for commit messages.
- Examples:
  - `feat(runtime): add wasm actor lease renewal`
  - `fix(contracts): reject stale bridge tickets`
  - `docs(repo): document host adapter boundary`

## Conflict Resolution Principles

- Resolve conflicts only in the feature worktree.
- If a conflict happens on `main`, abort and go back to the feature branch.
- During `git rebase origin/main`, do not use `--ours` and `--theirs` blindly:
  - `--ours` usually means the rebasing target (`origin/main`);
  - `--theirs` usually means the replayed feature commit.
- Start from the latest `main` structure and then re-apply the real feature
  intent on top of it.
- For renames, file moves, formatting changes, or import reshuffles:
  - keep the latest `main` layout first;
  - then restore the feature logic in the new location.
- For generated files, snapshots, and lockfiles:
  - prefer regeneration over manual conflict stitching.
- For shared contracts, schemas, and cross-repo payload fields:
  - align semantics manually instead of blindly taking one side.
- For generated SDKs, lockfiles, package metadata, contract hashes, and release
  manifests:
  - prefer regenerating from the authoritative source after resolving the source
    conflict.
- For delete/modify conflicts:
  - first verify whether `main` intentionally removed or migrated the surface;
    do not mechanically restore deleted platform code.
- For behavior conflicts that are not obvious from conflict markers, inspect the
  relevant commit history and tests so fixes and existing product behavior are
  not regressed.
- If you are not confident about the resolution, abort the rebase and reassess.

## Temporary Work Documents

Local test runs, build intermediates, writable tool caches, and reports must be attributable to ReDevPlugin by directory. Use its project-specific test storage or its own task worktree; do not write to anonymous shared test directories or another project's caches. Verify external daemon storage separately and keep machine-specific paths in local configuration only.

Temporary design notes, investigation scratchpads, review checklists, and
handoff notes must not be committed as maintained repository documents. Prefer
placing them outside the repository. If a temporary file must live inside the
repository while a feature is in progress, put it under an ignored path and
remove it before integration.

Maintained documentation for ReDevPlugin belongs in intentional repository files
such as `README.md`, `AGENTS.md`, public specs, generated contracts, release
notes, or future canonical docs. Do not leave stale planning drafts that compete
with machine-readable schemas or the signed platform release manifest.

## Cross-Repository Rule Synchronization

`AGENTS.md` is part of the public host/platform contract. Keep it synchronized
with Redeven at the responsibility-boundary level:

- If ReDevPlugin changes what the platform owns, what the host owns, how released
  artifacts are consumed, or how the Rust runtime boundary works, update
  Redeven's `AGENTS.md` in the corresponding Redeven worktree before asking
  Redeven to consume the new behavior.
- If Redeven changes its ReDevPlugin boundary, review this file and copy the
  matching host-neutral rule here before landing ReDevPlugin work that depends on
  the new interpretation.
- If the two files disagree, treat the disagreement as a review blocker and fix
  both files before landing dependent integration. For ReDevPlugin work, this
  file remains the local authority; do not resolve the disagreement by adding a
  convenience path in either repository.
- Treat boundary changes like contract changes: update tests, fixtures, release
  metadata, and release notes when the rule implies observable platform
  behavior.

## Cross-Repository Release Discipline

ReDevPlugin is an upstream dependency for host products. A change is not
host-consumable until it has been released as versioned artifacts with the
matching contract metadata.

Release-bound changes must keep these artifacts aligned:

- Go module version for embeddable host libraries and DTOs;
- npm package versions for UI SDKs, generated clients, bridge helpers, and
  templates;
- Rust source crate versions, registry checksums, closed dependency metadata,
  and packaged-source conformance for `redevplugin-runtime` and
  `redevplugin-worker-sdk`;
- OpenAPI, JSON schema, IPC, WASM ABI, token/ticket, and classifier contract
  hashes;
- signed platform release manifest, release notes, package publication evidence,
  registry provenance, and third-party notices.

ReDevPlugin publishes versioned source crates, not OS runtime binaries. Host
products build the runtime binary from exact published crates, then own the
resulting binary, SBOM, provenance, signature, installer, and product archive.
This artifact boundary does not transfer runtime admission, supervisor, IPC,
WASM, lease, quota, revocation, or hostcall semantics to the host product.

Do not instruct Redeven or another host product to consume unreleased local
behavior. If an integration needs a fix, land and release it here first, then
upgrade the host product to the published artifact.

Release publication uses three explicit gates:

- Before creating a release tag, the exact clean `main` tip must pass the local
  pre-push gate and the bounded main-branch Quick CI. The local gate owns
  deterministic package builds, package closure, generated metadata, source
  conformance, browser/runtime coverage, performance, stress, and verifier
  fixtures. The tag workflow may retain only ref-bound publication work and
  hosted-platform checks that cannot run on one local development machine,
  including the Linux amd64/arm64 containment matrix, registry
  publication/readback, attestation, and GitHub Release.
- After publication starts, registry readbacks must use bounded retries with
  backoff only for temporary availability, rate-limit, and propagation failures.
  A source commit, tag ref, package digest, checksum, provenance, platform release manifest, or
  module identity mismatch is immutable evidence of the wrong coordinate and
  must fail immediately without retry. A retry or recovery run must reconcile
  the original immutable tag, source commit, and package artifact; it must never
  rebuild, overwrite, or substitute an already published coordinate.
- A release is host-consumable only after Go proxy and SumDB, npm provenance,
  all Rust crate registry entries, the canonical completion manifest, its
  attestation, the exact GitHub Release asset, and the final public verification
  job have all succeeded. Downstream repositories must wait for that complete
  public evidence before changing dependency coordinates.

Do not create a release tag to discover deterministic source, generated
artifact, packaging, or contract failures. Fix and validate those failures on
the exact clean `main` tip first. Do not create a new version only to retry CI,
packaging, registry propagation, or GitHub Release publication. Recover
transient publication failures against the same immutable tag; a new version
requires changed source or published artifact content.

## Repository Language Policy

- English is the default language for all maintained repository content.
- Use English for source comments, developer-facing Markdown, generated contract
  descriptions, CLI help, script output, test names, fixture descriptions,
  release notes, commit messages, and PR-facing text.
- Non-English text is allowed only when necessary for product
  internationalization, locale fixtures, Unicode validation, or generated sample
  plugins that explicitly test localization.
- When non-English text is added for i18n, keep it scoped to the relevant locale,
  resource, or test file and document the reason in English when the purpose is
  not obvious.

## Security Boundary

Third-party plugins are untrusted.

ReDevPlugin must treat every plugin package, manifest, iframe, WASM module,
network target, storage request, and generated plugin as untrusted input until it
passes the relevant host-controlled validation, policy, quota, and lifecycle
checks.

Core invariants:

- third-party plugins must not ship native backends, dynamic libraries,
  postinstall scripts, shell backend hooks, or container-image backends;
- plugin UI must run inside sandboxed iframes through the ReDevPlugin bridge and
  asset-ticket/session protocol;
- plugin backend code must run through the Rust `redevplugin-runtime` WASM
  actor/job model and hostcall contracts;
- storage, networking, streaming, secrets, confirmations, and privileged host
  capabilities must go through ReDevPlugin brokers and host adapters;
- Rust runtime hot paths enforce signed grants, leases, quotas, revoke epochs,
  and generation IDs. Go connectivity is the sole target-classification
  execution owner, and Host policy remains authoritative;
- host products may register business capabilities, but they must not bypass the
  ReDevPlugin permission, confirmation, token, lease, audit, or lifecycle chain.
- package and repository-index retrieval uses a trusted host-selected single-hop
  HTTPS transport for normal DNS, VPN routes, system/explicit proxies, and private
  sources. Address classes are not evidence that a user-selected network is
  invalid. Hosts own network policy; plugin execution grants remain separate.
  An omitted transport retains the documented public-address-pinned server
  policy, not automatic desktop network detection. ReDevPlugin validates URLs,
  every redirect, origin-scoped credentials,
  verified TLS, bounded identity-encoded bytes, staging and exact hashes under
  either policy. Custom transports must not follow redirects or attach ambient
  cookies or origin credentials. Proxy authentication belongs to the transport;
- already-authorized HTTPS hostname requests may use the trusted host's network
  transport factory. ReDevPlugin still owns grant admission, exact destination
  and method binding, per-plugin/revision/epoch connection pools, cancellation,
  TLS credential validation, redirect denial, quotas and retirement. Factories
  create isolated transports without network IO, must not attach ambient origin
  credentials, and must not replay writes. Explicit private-prefix connections,
  literal-address targets and other protocols retain address-bound enforcement;
- download transport construction is local and must not probe connectivity or
  block host startup. Network failures affect only the attempted operation and
  remain distinguishable from package integrity failures;
- external package installation reopens and re-verifies exact staged bytes and
  binds acceptance and explicit permission choices to the authenticated owner.
  Only reviewed declared method grants may commit with installation; resource
  ceilings retain their separate exact-resource review. Updates preserve existing
  grants, revocations and security policy; automatic updates grant nothing new;
- no plugin-signature or publisher-trust policy participates in admission.
  Missing grants affect only the relevant open/capability action. Explicit user
  disable remains the only user-disabled lifecycle state; runtime or permission
  failures revoke derived authority without rewriting that intent.

## First-Principles And Occam Review

- Begin from observable runtime behavior, public contracts, durable state, and reproducible tests. Label facts, assumptions, and decisions separately; a compelling hypothesis is not evidence until the relevant call path or failing test confirms it.
- Reduce each change to its necessary inputs, invariants, owner, and outcome. Implement the smallest complete solution for that contract and do not add speculative product features, attack scenarios, policy restrictions, or compatibility branches that no current consumer requires.
- Apply Occam's razor to the platform architecture: prefer one authoritative lifecycle state, one owner for each boundary, and one obvious call path over duplicated projections, facades that preserve old ambiguity, fallback implementations, or extra protocol/configuration layers.
- Delete or physically merge obsolete behavior whenever the current contract permits it. If a compatibility path is required, name its exact consumer, removal version, and bounded scope in the change; otherwise return a clear unsupported result at the active contract boundary.
- When new evidence disproves the working model, update the model and focused tests before changing production code. Do not conceal uncertainty with unbounded retries, polling, silent recovery, or a second source of truth.
- Every review should answer three questions: what is the simplest explanation supported by evidence, who is the single owner, and what code or protocol can be removed? A proposal that cannot answer them is not ready to implement.

## Change Workflow

- Define one task scope, acceptance criterion, owner, and non-goals before
  editing. Split independent problems into separate tasks.
- Reproduce the problem with read-only evidence before changing production
  behavior. A fix requires a deterministic failing test or a documented
  external blocker.
- Use focused tests during development. Run the complete repository gate only
  before integrating into `main` or publishing.
- Check downstream contract requirements before releasing an upstream change.
  Fix missing platform contracts upstream; never use local sibling wiring or a
  host-side duplicate implementation.
- Before reporting a task as complete, verify its acceptance evidence. After
  integration, verify `main == origin/main`, then remove the worktree and branch
  created by the task.

## Quality Gates

Keep the complete gate local and keep ordinary GitHub CI deliberately short.
The cloud workflow verifies source formatting and script syntax but must not
install browsers, run Docker, compile release packages, execute stress or
performance gates, or invoke the complete pre-push gate.

`.node-version` is the single source of truth for the first-party Node.js toolchain.
GitHub workflows and local gates must read that exact version instead of carrying
independent Node major or fallback ranges.

Before pushing `main`, configure the tracked hook with:

```bash
git config core.hooksPath .githooks
```

`.githooks/pre-push` invokes `scripts/check_redevplugin_pre_push.sh` only for a
clean, fast-forward update of `refs/heads/main` from the checked-out `main`
branch whose `HEAD` matches the pushed object. That script is the authoritative
complete repository gate for every check that does not require GitHub credentials,
artifact storage, tag/ref identity, registry readback, Sigstore signing, or a
hosted multi-platform runner. It includes Go, TypeScript, browser, canonical
WASM, bridge, performance, Rust, audit, full stress, property, contract, platform,
and release-package/manifest smoke gates. The hook behavior itself is
covered by
`scripts/test_redevplugin_pre_push_hook.sh`. The main-branch `Quick CI` invokes
only `scripts/check_redevplugin_quick_ci.sh`; it must remain bounded to five
minutes and must not duplicate the complete gate. Add complex repository gates
to the pre-push script and run them before the next main push.

### Stage Evidence And Failure Recovery

The complete gate means complete coverage, not mandatory recomputation of a
successful stage. The tracked stage plan in `scripts/redevplugin_gate.mjs` is
the sole orchestration authority; neither a caller nor a receipt may select a
smaller acceptance set. Development uses focused checks. A stable clean
candidate runs the complete gate before integration, and the exact-main hook
runs the same gate after integration.

- Check toolchains, the exact historical performance tag and probe hashes,
  script syntax, hook behavior, dependency availability, current vulnerability
  audits, and generated contracts before expensive functional measurements.
- Every invocation refreshes dependency preparation and vulnerability audits.
  A failed stage blocks completion and leaves no success receipt. Other
  completed stages remain usable only after independent input validation.
  Explicit network failures and interrupted execution are recorded separately
  from assertion failures; unknown failures remain check failures. Do not retry
  assertions automatically or turn an execution failure into a passing result.
- Receipts live in the local Git common directory, outside tracked source.
  They bind the stage command and input policy, tracked file names/modes/blob
  identities, test scripts, locks, toolchain versions, host/OS/boot, checkout,
  configuration and allowlisted execution-environment hashes, installed npm bytes, log
  digest, declared output digests, and completion time. Raw environment values
  must not be recorded. Only declared tool/build/network/locale variables enter
  child commands; SSH session identity and unrelated credentials are excluded.
  These are local trusted-runner records, not portable
  release attestations or a security boundary against that runner's owner.
- The default source closure is the entire tracked tree. Only the Rust
  compilation stage has a narrower documented closure: crates, internal Worker
  fixtures, example Workers, Cargo files,
  Rust configuration, canonical fixtures/contracts, version/license, and all
  gate scripts and repository rules. Any new cross-language Rust input must be
  added to that closure before the check can use it. npm locks invalidate
  cross-language stages but do not invalidate unchanged Rust-only compilation.
- Deterministic stage receipts expire after seven days. Performance, stress,
  and property results expire after 24 hours; performance, stress, source
  packaging and aggregate runtime/platform checks additionally bind the exact
  commit. Measurements are never relabeled to another commit or host. A
  feature-to-main fast-forward may reuse exact-commit evidence within that
  window after the existing hook revalidates clean HEAD, pushed ref and ancestry.
- Missing, altered, expired, failed or interrupted receipts, logs or declared
  outputs require re-execution of that stage. Source changes during execution
  invalidate the stage and block completion. Old free-form logs cannot be
  imported as receipts. `--fresh` explicitly recomputes all stages.
- Only the complete runner writes a final receipt after every stage passes or
  is independently revalidated and the source/environment remain exact. Main
  identity checks, Quick CI, release-tag admission and public verification
  remain mandatory and are never replaced by this local evidence.

Run the relevant gate before creating any commit that another person or host
product may build on. Do not commit or push first and use CI as the first place
that discovers broken formatting, stale generated contracts, incompatible
schemas, or missing release metadata.

Expected gates for platform changes:

- Go: formatting, `GOWORK=off go list ./cmd/... ./examples/... ./pkg/...`, unit tests, race-sensitive lifecycle tests where practical,
  linting, SQLite schema initialization and reopen tests, HTTP adapter contract tests, and generated DTO
  checks.
- TypeScript: clean install, typecheck, lint, unit tests, SDK contract tests,
  bridge replay tests, and build output checks.
- Rust: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, license/advisory audit, IPC fixture tests, WASM ABI
  tests, classifier tests, and runtime smoke tests for supported targets.
- Contracts: OpenAPI/schema validation, generated Go/TS/Rust type sync, golden
  fixture decode/encode, token/ticket fixture validation, stable error-code
  coverage, and contract hash generation.
- Release: registry package closure and readback, package checksums/provenance,
  packaged-source extraction and conformance, reproducible source builds,
  third-party notices, exact-one signed `platform-release-manifest.json` asset,
  exact platform-version equality, and canonical contract hashes. Registry
  verifier fixtures must prove bounded retry of
  temporary failures and immediate rejection of immutable identity, digest,
  checksum, source, or provenance mismatches.

The complete main-push gate is:

```bash
./scripts/check_redevplugin_pre_push.sh
```

When another worktree holds the shared gate, use
`./scripts/check_redevplugin_pre_push.sh --wait-lock 3600` for a bounded,
cancellable wait. This never stops the owner or replaces its evidence. Stale,
foreign-host and malformed locks still require explicit inspection.

Dependency-boundary checks must prove that the repository builds without sibling
workspace wiring:

- Go commands that can be affected by a workspace must run with `GOWORK=off`.
- Package-manager installs must use registry-resolved package versions rather
  than local links.
- Rust runtime checks must not rely on path overrides to host-product source
  trees.

Do not ship a public contract change without tests that prove the current
contract accepts valid inputs, rejects invalid and out-of-bound inputs with
fail-closed behavior, and produces stable diagnostic errors.

## Repository Rule File

- `AGENTS.md` is the canonical repository rule file for this repository.
- Do not add or keep a committed repository-level `.develop.md` here.
