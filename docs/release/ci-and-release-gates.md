# CI And Release Gates

Published registries and canonical machine contracts are the only supported
ReDevPlugin integration surface for host products. ReDevPlugin publishes exact
Rust source crates together with a matching Go module, npm packages, contract
hashes, and a signed `PlatformReleaseManifest`. Host products build the
runtime binary from exact published Rust source crates; local checkout wiring
and upstream OS runtime downloads are not supported.

## Local And Quick CI Gates

Go checks that can be affected by a workspace must run with `GOWORK=off`.
Ordinary GitHub push and pull-request CI is one five-minute source-only job. It
checks repository diffs, Go and Rust formatting, shell and JavaScript syntax,
and the policy that keeps complex work out of cloud CI. It does not install
browsers, run Docker, build packages, or execute the complete tests.

Local pre-push scans the committed source with the CodeQL CLI bundle 2.27.3.
Use the [platform-specific bundle](https://github.com/github/codeql-action/releases/tag/codeql-bundle-v2.27.3), verify the archive digest, and extract the complete archive including its query packs. The standalone CLI reports the same version but does not include those packs. Put the bundled CLI in `PATH` or set `REDEVPLUGIN_CODEQL_CLI` to its executable.
The Actions, Go, JavaScript/TypeScript and Rust code-scanning suites produce
SARIF reports in the gate evidence directory under `codeql/`. Go uses autobuild.
Extraction, analysis and invalid report errors fail the gate. Each report retains
all findings for security review.

Example and scaffold worker binaries use Linux/amd64 as the canonical Rust
build host. The committed `examples/plugins/worker-artifacts.lock.json` and
`pkg/authoring/scaffold_assets/worker-artifacts.lock.json` bind the exact WASM
bytes to the root workspace, pinned Rust toolchain, Worker SDK, generation
scripts, and the recursive local Cargo dependency source trees discovered from
Cargo metadata. Both generators share `scripts/canonical_wasm_builder.mjs`,
which remaps checkout and Cargo registry paths, pins the exact Rust release,
uses a clean native target directory, isolated Cargo home, and environment
allowlist, rejects Cargo configuration inherited from outside the repository,
and rejects any source snapshot change observed across compilation. Normal
`examples:check` and `scaffold:check` perform the native rebuild on the
canonical Linux build host and verify their source/artifact lock on every host.
The explicit
`examples:generate` and `scaffold:generate` commands use a platform-specific
immutable Rust image digest when run elsewhere;
`examples:check:canonical` and `scaffold:check:canonical` force that same Docker
path for a full local reproduction without accepting host-specific LLVM
output. The Docker path verifies the pinned Rust release and the exact digest of
the host-prepared `wasm32-unknown-unknown` standard library, mounts that target
and the host Cargo registry cache read-only, disables container networking, and
runs Cargo with `--offline --locked`. This keeps canonical compilation
independent of rustup and registry availability after the pre-push toolchain
preparation step. The exact-main pre-push gate runs both paths and requires byte
parity. Normal package builds only verify committed scaffold assets and never
rewrite them implicitly. Package
publication also verifies the scaffold before packing source artifacts, and the
package job installs the pinned WASM target before that check.

Rust source packaging uses a fresh Cargo home and `cargo fetch --locked` against crates.io. The isolated test registry uses the official sparse index records fetched by that same pinned Cargo toolchain. Each dependency's index checksum and archive hash must match its exact source, name and version in `Cargo.lock`. Missing, ambiguous or unknown index formats stop the build. This avoids downloading the same index again during browser tests and packaging; public registry verification after publication still reads the published coordinates independently.

The authoritative complete gate runs on a stable feature candidate and through
the exact-main local pre-push hook:

```bash
./scripts/check_redevplugin_pre_push.sh
```

The hook rejects main deletion, non-fast-forward updates, dirty worktrees,
feature worktrees, and local objects that do not match `HEAD`. It does not
cover GitHub-only publication, hosted multi-platform execution, registry
readback, artifact upload/download, Sigstore signing, or GitHub API checks.
The local release audit retries npm audit only for a closed set of endpoint and
network availability failures, with four total attempts and bounded backoff.
Vulnerability findings and unclassified failures remain immediate terminal
errors. This audit and its retry fixtures stay in the exact-main local gate;
ordinary GitHub Quick CI performs syntax and source-integrity checks only.

The tagged release workflow does not repeat the complete local gate. Preflight
requires the immutable tag commit to equal the current remote `main` tip, and
package publication waits for hosted Linux/amd64 and Linux/arm64 runtime
containment checks. The remaining jobs are the ref-bound build-once package,
registry publication/readback, completion manifest, attestation, and exact-one
GitHub Release transaction that cannot be completed by the pre-push hook.
The transaction reconciles duplicate exact-tag drafts only when every candidate
is bound to the same source commit, remains unpublished, and has no assets. It
keeps the lowest release ID, revalidates all candidates before each deletion,
and adopts a successful deletion after a lost API response. Any public release,
asset-bearing draft, mismatched transaction marker, or unreadable state remains
fail closed without mutation. Normal publication and manual recovery execute
the same transaction logic.

`scripts/check_redevplugin_release_metadata.mjs` keeps the source release
coordinate closed before packaging. The local complete gate derives the intended
version from the first `CHANGELOG.md` release section, then requires the Go
minimum version and the canonical `redevplugin-worker-sdk`
Cargo metadata to match. Tagged preflight repeats the same check against the
actual `vX.Y.Z` tag. Mutation tests reject tag, changelog, Go compatibility,
Worker SDK version, and canonical manifest-path drift.

`check_redevplugin_platform.sh` and
`check_redevplugin_runtime_contract.sh` explicitly accept `--ci`, support
`--help`, reject unknown arguments, and export `GOWORK=off` internally. The
`--ci` flag is an explicit no-op so documentation, local runs, and CI can share
the same command shape.

The author workflow and examples browser smoke run in separate Go test processes,
each with the existing ten-minute deadline. One completed workload cannot consume
the next workload's deadline. The complete gate still requires both outcomes.

## Contract Gates

`scripts/check_redevplugin_runtime_contract.sh --ci` validates:

- exact `VERSION`, plugin API, and internal wire projections without fallback
  decoders or compatibility ranges;
- OpenAPI/HTTP route/TypeScript SDK binding coverage, including inspected-package
  install/update routes that resolve catalog and URL packages on the Host and
  accept explicit local uploads through the same inspection lifecycle;
- Web document/transport consistency across package validation, the Go
  resource handler, browser bootstrap, and TypeScript SDK;
- the platform release manifest schema, deterministic external-staging
  generator, and exact canonical contract set;
- manifest, package integrity, token/ticket, bridge, error-code, release
  metadata, runtime wire, WASM ABI, worker invocation, network
  grant, the capability contract/pin schemas, and target classifier
  contract snippets;
- shared Go/TypeScript restricted-schema conformance fixtures, typed capability
  business-error identity, unified Execution/Event identity and cursor, and
  atomic surface-scoped confirmation rejection;
- executable Go/Rust runtime IPC golden fixtures for handshake/version
  mismatch, replay, unknown-frame, missing-field, and runtime-generation
  mismatch cases;
- mandatory ephemeral runtime lease signing, non-empty Rust startup keyrings,
  Rust-side expiry and invocation-binding validation, and pre-artifact rejection;
- event-driven observation and cursor-aware waiting, bounded event and byte
  backpressure, failure retry, and atomic Execution/Event terminal state across
  SQLite reopen;
- release-package/readback verifier behavior, including exact registry package
  closure, safe `.crate` structure, immutable tag documentation, and rejection
  of extra or mismatched packages;
- npm registry readback mutation fixtures for tarball SHA-512, SLSA subject,
  repository, workflow path/ref, tag, and source commit;
- Rust IPC, runtime, target classifier, and WASM ABI tests when Cargo is
  available.

`scripts/check_redevplugin_platform.sh --ci` validates:

- Go package tests;
- positive generated-plugin package fixtures for minimal, networked, storage,
  and method-contract manifests through the shared CLI validate/package path;
- malicious generated-plugin package fixtures, including npm lifecycle scripts,
  npm dependency fields, Cargo build scripts, proc macros, native linker config,
  and Cargo dependency sections;
- CLI validate/package/sign/install/dev lifecycle smoke paths;
- canonical platform identity and release-manifest generator verification;
- bridge SDK checks;
- TypeScript typecheck;
- browser harness contract and smoke tests;
- real runtime browser smoke through the Go Host library, HTTP adapter, Rust
  runtime, isolated Web origins, native modules and Workers, resource leases,
  parent-owned streams, storage broker, and network broker.

## Stress Gates

`scripts/check_redevplugin_stress.sh` supports `--fast`, `--full`, `--release`,
and `--summary PATH`.

- `--fast` runs race-sensitive Go packages and `pkg/stress`. The Host's full fence-capacity lifecycle workload and the rest of its race tests run serially in separate processes, each with Go's standard package deadline. Every other core race package runs without a test filter.
- `--full` starts from a clean `npm ci`, then adds browser harness, runtime
  contract, package extraction, isolated-registry, and packaged-source fake-host
  fixtures.
- `--release` adds validation of the exact generated release summary through
  the same structured validator used for registry readback and the completion
  manifest. Omission, duplication, unexpected entries, or a non-zero required
  step fail closed.

Every mode collects the Linux-only runtime revoke evidence. Linux hosts run it
directly. Non-Linux hosts require Docker and run the focused test in an
architecture-matched, immutable Go image with a read-only source and module
cache mount and no container network access.

The script always emits a JSON summary. `stress_evidence` contains structured
counters for event backpressure, execution cancellation and inactive-execution
non-redispatch, connectivity
classifier/grant denials, runtime revoke ACK p95 latency, KV and SQLite storage
quota pressure, and SQLite sidecar/sparse bypass checks. The exact-main
pre-push gate writes and validates the release-mode summary locally before the
tag can be created. The publication manifest remains limited to immutable
registry and package identities and does not embed transient stress evidence.

Host-owned execution terminal audit behavior is verified at the scoped adapter
sink boundary.

## Performance Gates

`scripts/check_redevplugin_performance.sh` supports `--fast`, `--smoke`,
`--full`, and `--release`.

- `--fast` runs deterministic admission, notification, backpressure, migration,
  TypeScript type, and bridge lifecycle tests during focused development.
- `--full` runs the real Go Host and Rust runtime, 32-way invocation and cache
  scenarios, blocking-hostcall isolation, queued and running cancellation, a
  bounded 10,000-frame IPC burst, indexed scheduler and module-cache stress,
  paired namespace/package/HTTP/authorization measurements, real
  Execution/Event snapshots, the fixed-capacity UDP limiter, 500 event waiters,
  SQLite batch reads, and real Chromium Web application opening, native DOM
  updates, and local reordering measurements.
- `--smoke` executes every scenario and records actual measurements without
  enforcing absolute latency thresholds. It is used only by non-publishing
  bundle smoke tests.
- `--release` runs the same acceptance set with release gate identity in the
  exact-main pre-push gate before a tag may be created.

`REDEVPLUGIN_PERFORMANCE_RUNTIME` may select an explicit executable for smoke
and full measurements. Release evidence rejects that override and always builds
`redevplugin-runtime` from exact packaged source bytes bound to `source_commit`.

Performance scenarios, limits, and evidence are local quality-gate inputs. They
do not appear in the public `spec/` artifact set or platform release manifest.
The exact-main pre-push gate runs the measurements from the clean checked-out
source, while registry conformance independently validates published package
bytes and identities without treating transient performance output as a
publication artifact.

Each concurrency profile warms the actual handler for at least 32 batches and
one second before measurement. Evidence records the actual warmup batch count
and elapsed time. Measured batch counts are 1000, 1024, and 256 at concurrency
1, 100, and 1000 respectively, with 32 requests per worker in each batch. These
longer windows reduce sensitivity to short scheduling phases; noise
qualification still rejects unstable runs. The four-observation BA group uses
the average of its two central observations for the statistical median.
The collector allocates its complete request-duration and batch-cost buffers
before recording batches, avoiding growth allocations between measurements.
Neither noise nor regression limits are relaxed.

Route authorization alternates the pinned baseline and candidate process order
across nine adjacent complete-profile pairs and takes the median of the nine
paired candidate/baseline ratios. Concurrency one keeps request-level P95 and
P99 evidence. Concurrency 100 and 1000 use median and P95 complete-batch elapsed
nanoseconds per request, which measures delivered throughput without treating
one delayed goroutine as handler latency. High-concurrency batch medians retain
strict 7.5% relative-MAD, 25% maximum-deviation, and 7.5% AB/BA order-bias noise
limits. Batch P95 uses bounded 12.5%, 50%, and 20% limits for the naturally
wider tail distribution. Only an independently classified noisy attempt may be
retried; a qualified threshold failure fails immediately, and noise is bounded
to three attempts.

Every route-authorization decision first writes a canonical-hash diagnostic
containing the environment, run order, all raw profile pairs, profile and
attempt hashes, noise metrics and reasons, and raw threshold results. A
threshold failure marks the failing metrics in `threshold_results`; it never
labels them as passing scenarios. The exact-main gate retains this diagnostic
next to the local performance evidence on success or failure whenever it
exists. Failures before the performance sampler creates the file do not create
a misleading empty diagnostic.

Other short wall-clock paths continue to use their owning paired measurement
contracts. The UDP limiter alternates small and large batches within every
repetition before it compares the independent median P95 values. This preserves the original
operation timing and published limits while preventing one scheduler phase from
becoming the release verdict.

Relative acceptance targets use paired measurements from the same process and
input fixture and encode the current-to-reference ratio in basis points. The
package materialization scenario is the exception: it compares isolated child
process `MaxRSS` values so retained package bytes cannot be hidden by heap
accounting. Scheduler and module-cache complexity evidence records operations on
the actual request index, bounded tombstone compaction, and `BTreeSet` eviction
index instead of inferring algorithmic behavior from noisy wall-clock timings.
The UDP limiter combines a fixed 65,536-bucket capacity assertion with nine
alternating paired high-cardinality P95 repetitions. Release evidence is emitted
only by the owning Go package or Rust runtime test after its behavioral
assertions pass.

## Platform Release Artifacts

ReDevPlugin publishes one exact set of artifacts at the version in `VERSION`:

- the Go module containing the Host library, adapters, HTTP integration, and
  generated DTOs;
- `@floegence/redevplugin-contracts` and
  `@floegence/redevplugin-ui` on the npm registry;
- the independently consumed Rust source crates `redevplugin-runtime` and
  `redevplugin-worker-sdk` on crates.io. Runtime-owned IPC and WASM ABI
  modules are private implementation details and are not published as
  standalone coordinates;
- canonical OpenAPI, JSON schemas, contract hashes, and conformance fixtures.

The platform release manifest contains no OS runtime binary, target archive, installer,
product checksum, or product signature. Every Rust package is extracted into a
clean directory and checked with exact registry dependencies. Higher-level
crates resolve lower-level packages through an isolated registry fixture before
formal publication and through crates.io during release readback. Path, git, and
sibling overrides are rejected.

Host products build the runtime binary from verified published source crates
with their own fixed toolchain. The host product owns the resulting binary,
SBOM, provenance, signature, installer, and product archive. ReDevPlugin still
owns runtime admission and supervision, IPC, WASM execution, hostcalls, leases,
quotas, revocation, and diagnostics contracts.

## npm Package Publishing

The contracts npm package exposes one explicit root surface:

- `@floegence/redevplugin-contracts` contains the current repository-index, presentation and security-summary
  types, strict validators and canonical content helpers. It does not publish another
  contract registry or release index.

The UI npm package exposes five deliberate import surfaces:

- The root and explicit /trusted-parent entrypoints contain host-shell
  management, surface ownership, transport, and policy clients.
- The /plugin entrypoint contains the ordinary Web application's bridge client,
  capability helpers, process client, and plugin API identity. It does not
  expose management, bearer tokens, or local package import.
- The /local-import entrypoint contains the explicit dev/admin raw package
  import client. Product distribution paths must not bundle it.
- The /testing entrypoint contains the production bridge fixture, context
  builder, and deterministic clock. Fixture results do not certify real Host
  permission enforcement or WASM execution.

The package verifier imports every packed entrypoint, checks the exact runtime
export sets, and scans declarations for trusted-parent and bearer-token leakage.
It installs the packed contracts and UI tarballs into a standalone consumer and
runs TypeScript without source aliases. The clean UI build removes stale output
before compiling, so removed UI renderers and platform-specific JSX entrypoints
cannot survive in a published tarball.

The UI package uses an exact contracts dependency. The platform release manifest
binds both npm artifacts and their publication evidence at the single version
in VERSION. No transitional or predecessor release-bundle contract is published.

## Package Publication

`VERSION` is the one editable platform version. Go `/v3`, npm, and Rust package
versions must match it exactly. Their registry readback SHA-256 values and the
canonical `spec/` contract hashes are recorded only after readback succeeds in
the externally staged `PlatformReleaseManifest`.

The public Rust set is exactly `redevplugin-runtime` and
`redevplugin-worker-sdk`. IPC and WASM ABI implementations are private runtime
modules and do not have separate registry coordinates.

The release manifest contains sorted `{name, sha256}` entries. Contract names
are derived from the `spec/` path, so no hand-maintained contract registry or
per-artifact compatibility version exists. Performance results remain local
quality evidence and are not publication artifacts.

Any change to the inspected-package install/update request schema, route set,
source identity, token/ticket schema, or bridge contract must update the
machine-readable contract, route fixtures, SDK bindings, release hash, and
focused contract tests in the same feature change.

Host products verify the platform release-manifest attestation, independently read
back every registry package, validate the exact hashes, and only then
build a product runtime binary.

## GitHub Release Completion

Tagged GitHub Releases publish exactly one machine asset:

- `platform-release-manifest.json`, with the fixed publication content
  type and an OIDC artifact attestation bound to the exact release workflow and
  source commit.

ReDevPlugin GitHub Releases do not contain OS runtime binaries, runtime archives,
installers, or product signatures. They also reject npm tarballs, `.crate`
files, checksum collections, detached signatures, screenshots, and any second
machine asset. Human-readable release notes are not a trust anchor.

The release workflow defaults to `contents: read`. Build, test, pack, hash, and
verification jobs have no publication credentials. Registry, attestation, and
GitHub Release jobs have minimal isolated permissions, do not checkout or run
candidate code, and consume only artifact-ID and digest-pinned verified bytes.
A per-ref concurrency group prevents concurrent publishers. Tag identity and
main ancestry are rechecked immediately before every mutation.

After publication, the release verifier downloads the Go module, both npm
packages, and all Rust crates from their formal registries, verifies checksums,
provenance, source commit, dependency closure, and exact artifact identity,
then runs the registry-only fake-host E2E offline. Only after that gate
passes is the completion manifest generated, attested, uploaded, and read back
by exact bytes. Partial or conflicting publication permanently fails that
version; existing package bytes are never overwritten.

## Dependency Audit

`scripts/check_redevplugin_release_audit.sh` runs:

- `npm audit --audit-level=moderate`;
- `GOWORK=off go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 ./...`;
- `cargo deny check`.

When `cargo-deny` is not installed, set `REDEVPLUGIN_INSTALL_AUDIT_TOOLS=1` to
let the script install the pinned `cargo-deny@0.19.9` for the run.

## Host Product Consumption

Host products must not build ReDevPlugin from an unpublished sibling checkout or
consume local path dependencies. A release-ready host integration should:

1. select the published Go, npm, and Rust source crate versions named by one
   signed `PlatformReleaseManifest`;
2. verify registry checksums, provenance, source identity, dependency closure,
   publication completion evidence, and exact artifact hashes;
3. build the runtime binary from verified registry source with a fixed,
   reproducible product toolchain and no sibling/path overrides;
4. generate and verify the product-owned binary evidence, SBOM, provenance, and signature;
5. bundle that product runtime into the host installer or desktop package;
6. keep host-side release gates aligned with the consumed ReDevPlugin version
   while continuing to use the ReDevPlugin admission and supervisor APIs.

The examples browser UI suite uses explicit Weather read-response fixtures for
public geocoding and forecast data. Its surface SDK, Worker UI, WASM persistence,
mutations, and error recovery remain real. Current resource-I/O network security
and streaming contracts have separate runtime tests; public weather availability
is not an examples UI gate. Product integration acceptance still consumes real
published SDK and plugin packages.


## Resumable Local Acceptance

The complete gate means complete coverage, not mandatory recomputation of a
successful stage. The tracked stage plan in `scripts/redevplugin_gate.mjs` is
the sole orchestration authority; neither a caller nor a receipt may select a
smaller acceptance set. Development uses focused checks. A stable clean
candidate runs the complete gate before integration, and the exact-main hook
runs the same gate after integration.
Use `./scripts/check_redevplugin_pre_push.sh --wait-lock 3600` when another
worktree holds the shared gate. Waiting is bounded and cancellable, does not
stop the owner or replace its evidence, and acquires the same exclusive lock
before checking the source again and running the full stage plan. Stale,
foreign-host and malformed locks still fail closed for explicit inspection.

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
  compilation stage has a narrower documented closure: crates, Cargo files,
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
