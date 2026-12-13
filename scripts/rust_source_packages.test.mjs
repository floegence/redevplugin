#!/usr/bin/env node

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  assertNoFirstPartyBuildHooks,
  assertSafePackageEntryPaths,
  assertSafePackageMemberSizes,
  assertSafePackagedFile,
  buildRustSourcePackages,
  exactSparseIndexEntry,
  primeLockedDownloads,
  rustSourcePackages,
  validateSourcePackageMetadata,
  writeRegistryEntry,
} from "./rust_source_packages.mjs";

test("isolated packaging reuses only verified locked downloads, not configuration or unpacked sources", () => {
  const root = mkdtempSync(join(tmpdir(), "locked-downloads-"));
  try {
    const registry = "index.crates.io-1949cf8c6b5b557f";
    const cache = join(root, "cache");
    const target = join(root, "isolated");
    const archive = join("registry/cache", registry, "example-1.0.0.crate");
    const index = join("registry/index", registry, ".cache/ex/am/example");
    const bytes = Buffer.from("locked bytes");
    const checksum = createHash("sha256").update(bytes).digest("hex");
    const locks = { "example@1.0.0": checksum };
    const entry = { name: "example", vers: "1.0.0", cksum: checksum };
    mkdirSync(join(cache, "registry/cache", registry), { recursive: true });
    mkdirSync(join(cache, "registry/index", registry, ".cache/ex/am"), { recursive: true });
    mkdirSync(join(cache, "registry/src"), { recursive: true });
    writeFileSync(join(cache, "config.toml"), "not a build input");
    writeFileSync(join(cache, "registry/src/unpacked"), "not a build input");
    writeFileSync(join(cache, archive), bytes);
    primeLockedDownloads(cache, target, locks);
    assert.equal(existsSync(target), false);
    writeFileSync(join(cache, index), Buffer.concat([Buffer.from([3, 2, 0, 0, 0]), Buffer.from(`etag: test\0${entry.vers}\0${JSON.stringify(entry)}\0`)]));
    primeLockedDownloads(cache, target, locks);
    assert.deepEqual(readFileSync(join(target, archive)), bytes);
    assert.equal(existsSync(join(target, "config.toml")), false);
    assert.equal(existsSync(join(target, "registry/src")), false);
    writeFileSync(join(cache, archive), "changed");
    assert.throws(() => primeLockedDownloads(cache, target, locks), /checksum mismatch/);
    assert.throws(() => primeLockedDownloads(cache, target, { "../unsafe@1.0.0": checksum }), /invalid locked/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("isolated packaging reads exactly the locked official sparse coordinate", () => {
  const entry = { name: "example", vers: "2.0.0", cksum: "a".repeat(64), deps: [], yanked: false };
  const record = (value) => `${value.vers}\0${JSON.stringify(value)}\0`;
  const index = (payload) => Buffer.concat([Buffer.from([3, 2, 0, 0, 0]), Buffer.from(`etag: test\0${payload}`)]);
  const bytes = index(record({ ...entry, vers: "1.0.0" }) + record(entry));
  assert.deepEqual(exactSparseIndexEntry(bytes, "example", "2.0.0"), entry);
  for (const invalid of [bytes.subarray(1), bytes.subarray(0, -1), index(record(entry) + record(entry)),
    index(record({ ...entry, name: "other" })), index(record({ ...entry, cksum: "broken" })),
    index(record({ ...entry, vers: "1.0.0" })), index(`2.0.0\0${JSON.stringify({ ...entry, vers: "3.0.0" })}\0`)]) {
    assert.throws(() => exactSparseIndexEntry(invalid, "example", "2.0.0"));
  }
});

test("Cargo metadata build-code policy accepts inert manifests and rejects executable hooks", () => {
  const inert = { links: null, targets: [{ kind: ["lib"] }], dependencies: [] };
  assert.doesNotThrow(() => assertNoFirstPartyBuildHooks(inert, "inert crate"));
  for (const pkg of [
    { ...inert, links: "native-library" },
    { ...inert, targets: [{ kind: ["custom-build"] }] },
    { ...inert, targets: [{ kind: ["proc-macro"] }] },
    { ...inert, dependencies: [{ kind: "build" }] },
  ]) {
    assert.throws(() => assertNoFirstPartyBuildHooks(pkg, "active crate"), /forbidden build code/);
  }
});

test("Rust source package metadata matches the closed platform topology", () => {
  assert.deepEqual(rustSourcePackages.map(({ name, role }) => ({ name, role })), [
    { name: "redevplugin-runtime", role: "runtime" },
    { name: "redevplugin-worker-sdk", role: "worker_sdk" },
  ]);
  assert.match(
    readFileSync("crates/redevplugin-runtime/Cargo.toml", "utf8"),
    /"proptest-regressions\/\*\*"/,
  );
  validateSourcePackageMetadata();
});

test("crate-local fixtures remain exact copies of their canonical repository inputs", () => {
  for (const [canonical, local] of [
    ["spec/plugin/data-upgrade-fixtures.json", "crates/redevplugin-worker-sdk/testdata/data-upgrade-fixtures.json"],
    ["testdata/contracts/runtime-lease-signature-v2.json", "crates/redevplugin-runtime/testdata/runtime-lease-signature-v2.json"],
    ["testdata/contracts/ipc/missing_required.json", "crates/redevplugin-runtime/testdata/ipc/missing_required.json"],
    ["testdata/contracts/ipc/replay_frame.json", "crates/redevplugin-runtime/testdata/ipc/replay_frame.json"],
    ["testdata/contracts/ipc/runtime_generation_mismatch.json", "crates/redevplugin-runtime/testdata/ipc/runtime_generation_mismatch.json"],
    ["testdata/contracts/ipc/unknown_enum.json", "crates/redevplugin-runtime/testdata/ipc/unknown_enum.json"],
    ["testdata/contracts/ipc/valid_hello_ack.json", "crates/redevplugin-runtime/testdata/ipc/valid_hello_ack.json"],
    ["testdata/contracts/ipc/valid_invoke_worker_result.json", "crates/redevplugin-runtime/testdata/ipc/valid_invoke_worker_result.json"],
    ["testdata/contracts/wasm/invalid-final-opcode.hex", "crates/redevplugin-runtime/testdata/wasm/invalid-final-opcode.hex"],
    ["testdata/contracts/wasm/table-maximum-exceeds-limit.hex", "crates/redevplugin-runtime/testdata/wasm/table-maximum-exceeds-limit.hex"],
    ["testdata/contracts/runtime-lease-signature-v2-invocation.json", "crates/redevplugin-runtime/testdata/runtime-lease-signature-v2-invocation.json"],
    ["spec/internal/runtime-wire-fixtures.json", "crates/redevplugin-runtime/testdata/runtime-wire-fixtures.json"],
    ["pkg/authoring/scaffold_assets/backend.wasm", "crates/redevplugin-runtime/testdata/scaffold-backend.wasm"],
  ]) {
    assert.equal(readFileSync(canonical).compare(readFileSync(local)), 0, local);
  }
  for (const { name } of rustSourcePackages) {
    const local = `crates/${name}/LICENSE`;
    assert.equal(readFileSync("LICENSE").compare(readFileSync(local)), 0, local);
  }
});

test("package file security rejects build hooks, native code, and credentials", () => {
  for (const [path, bytes, pattern] of [
    ["build.rs", Buffer.from("fn main() {}"), /forbidden package file/],
    ["src/native.o", Buffer.from([0x7f, 0x45, 0x4c, 0x46]), /forbidden package file|native executable/],
    ["src/renamed.bin", Buffer.from("!<arch>\n"), /native executable/],
    ["src/renamed.dat", Buffer.from([0x64, 0x86, 0x00, 0x00]), /native executable/],
    ["src/thumb.bin", Buffer.from([0xc2, 0x01, 0x00, 0x00]), /native executable/],
    ["src/ia64.bin", Buffer.from([0x00, 0x02, 0x00, 0x00]), /native executable/],
    ["src/arm64ec.bin", Buffer.from([0x41, 0xa6, 0x00, 0x00]), /native executable/],
    ["src/renamed.cache", Buffer.from([0xca, 0xfe, 0xba, 0xbf]), /native executable/],
    ["src/renamed.payload", Buffer.from([0x42, 0x43, 0xc0, 0xde]), /native executable/],
    ["testdata/private.txt", Buffer.from("-----BEGIN PRIVATE KEY-----\n"), /credential material/],
    ["testdata/token.txt", Buffer.from(`ghp_${"a".repeat(40)}`), /credential material/],
    [
      "testdata/binary-token.bin",
      Buffer.concat([Buffer.from([0x00, 0xff]), Buffer.from(`ghp_${"c".repeat(40)}`)]),
      /credential material/,
    ],
    [
      "testdata/large-token.txt",
      Buffer.concat([Buffer.alloc(2 * 1024 * 1024 + 1, 0x61), Buffer.from(`ghp_${"b".repeat(40)}`)]),
      /credential material/,
    ],
  ]) {
    assert.throws(() => assertSafePackagedFile(path, bytes), pattern);
  }
  assert.doesNotThrow(() => assertSafePackagedFile(
    "testdata/redaction.json",
    Buffer.from('{"token":"secret-token","path":"/Users/private/key"}\n'),
  ));
  assert.doesNotThrow(() => assertSafePackagedFile(
    "testdata/worker.wasm",
    Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
  ));
});

test("source archive security rejects path collisions and expansion limits", () => {
  assert.throws(() => assertSafePackageEntryPaths([
    "crate-0.6.0/",
    "crate-0.6.0/src/Foo.rs",
    "crate-0.6.0/src/foo.rs",
  ]), /case-colliding/);
  assert.throws(() => assertSafePackageEntryPaths([
    "crate-0.6.0/",
    "crate-0.6.0/src/Foo/a.rs",
    "crate-0.6.0/src/foo/b.rs",
  ]), /case-colliding/);
  assert.throws(() => assertSafePackageEntryPaths([
    "crate-0.6.0/",
    "crate-0.6.0/src/data",
    "crate-0.6.0/src/data/value.json",
  ]), /conflicting file and directory/);
  assert.throws(() => assertSafePackageEntryPaths(Array.from(
    { length: 4_097 },
    (_, index) => `crate-0.6.0/testdata/${index}.json`,
  )), /too many archive members/);
  assert.throws(() => assertSafePackageMemberSizes(new Map([
    ["crate-0.6.0/testdata/large.bin", 8 * 1024 * 1024 + 1],
  ])), /member .* exceeds the size limit/);
  assert.throws(() => assertSafePackageMemberSizes(new Map(Array.from(
    { length: 5 },
    (_, index) => [`crate-0.6.0/testdata/${index}.bin`, 8 * 1024 * 1024],
  ))), /uncompressed size limit/);
});

test("temporary registry coordinates are create-only", () => {
  const registry = mkdtempSync(join(tmpdir(), "redevplugin-registry-entry-"));
  try {
    const entry = {
      name: "redevplugin-contracts",
      vers: "0.6.0",
      deps: [],
      cksum: "a".repeat(64),
      features: {},
      yanked: false,
    };
    writeRegistryEntry(registry, entry);
    writeRegistryEntry(registry, entry);
    assert.throws(() => writeRegistryEntry(registry, { ...entry, cksum: "b".repeat(64) }), /different bytes/);
  } finally {
    rmSync(registry, { recursive: true, force: true });
  }
});

test("all Rust source crates package deterministically and test from an isolated registry", async () => {
  const version = readFileSync(new URL("../VERSION", import.meta.url), "utf8").trim();
  const result = await buildRustSourcePackages({ allowDirty: true });
  try {
    assert.deepEqual(result.artifacts.map(({ name, version, size, sha256 }) => ({
      name,
      version,
      validSize: size > 0,
      validDigest: /^[0-9a-f]{64}$/.test(sha256),
    })), rustSourcePackages.map(({ name }) => ({
      name,
      version,
      validSize: true,
      validDigest: true,
    })));
  } finally {
    result.cleanup();
  }
});
