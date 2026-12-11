import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const script = readFileSync(new URL("./check_redevplugin_performance.sh", import.meta.url), "utf8");
const stressScript = readFileSync(new URL("./check_redevplugin_stress.sh", import.meta.url), "utf8");
const goVersion = readFileSync(new URL("../go.mod", import.meta.url), "utf8").match(/^go ([0-9.]+)$/mu)?.[1];

test("pinned Linux Go images match the module toolchain", () => {
  assert.ok(goVersion);
  for (const source of [script, stressScript]) {
    const image = source.match(/PINNED_GO_LINUX_IMAGE="docker\.io\/library\/golang:([0-9.]+)@sha256:[0-9a-f]{64}"/u)?.[1];
    assert.equal(image, goVersion);
  }
});

test("non-Linux release performance runs the supported runtime in pinned Linux containers", () => {
  assert.match(script, /PINNED_GO_LINUX_IMAGE="docker\.io\/library\/golang:1\.27\.5@sha256:[0-9a-f]{64}"/);
  assert.match(script, /PINNED_RUST_LINUX_AMD64_IMAGE="docker\.io\/library\/rust@sha256:[0-9a-f]{64}"/);
  assert.match(script, /PINNED_RUST_LINUX_ARM64_IMAGE="docker\.io\/library\/rust@sha256:[0-9a-f]{64}"/);
  assert.match(script, /arm64\|aarch64\)[\s\S]*platform="linux\/arm64"/);
  assert.match(script, /x86_64\|amd64\)[\s\S]*platform="linux\/amd64"/);
  assert.match(script, /rust_toolchain="1\.98\.0-aarch64-unknown-linux-gnu"/);
  assert.match(script, /rust_toolchain="1\.98\.0-x86_64-unknown-linux-gnu"/);
  assert.match(script, /--env "RUSTUP_TOOLCHAIN=\$rust_toolchain"/);
  assert.match(script, /src=\$ROOT_DIR,dst=\/repo,readonly/);
  assert.match(script, /cargo build --locked --release -p redevplugin-runtime/);
  assert.match(script, /go_module_cache=\$\(go env GOMODCACHE\)/);
  assert.match(script, /--network none/);
  assert.match(script, /src=\$go_module_cache,dst=\/go\/pkg\/mod,readonly/);
  assert.match(script, /--env GOMODCACHE=\/go\/pkg\/mod/);
  assert.match(script, /go test \.\/pkg\/host -run '\^TestPerformanceRuntime' -count=1/);
  assert.doesNotMatch(script, /--privileged/);
});

test("native Linux release performance keeps the direct runtime path", () => {
  assert.match(script, /if \[\[ "\$\(uname -s\)" == "Linux" \]\]; then[\s\S]*REDEVPLUGIN_PERFORMANCE_RUNTIME="\$runtime_path"/);
});
