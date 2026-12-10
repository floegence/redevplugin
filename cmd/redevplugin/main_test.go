package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/floegence/redevplugin/v3/pkg/bridge"
	"github.com/floegence/redevplugin/v3/pkg/host"
	"github.com/floegence/redevplugin/v3/pkg/manifest"
	"github.com/floegence/redevplugin/v3/pkg/permissions"
	"github.com/floegence/redevplugin/v3/pkg/plugindata"
	"github.com/floegence/redevplugin/v3/pkg/pluginpkg"
	"github.com/floegence/redevplugin/v3/pkg/registry"
	"github.com/floegence/redevplugin/v3/pkg/releasepublisher"
	"github.com/floegence/redevplugin/v3/pkg/runtimetarget"
	"github.com/floegence/redevplugin/v3/pkg/secrets"
	"github.com/floegence/redevplugin/v3/pkg/sessionctx"
	"github.com/floegence/redevplugin/v3/pkg/settings"
	"github.com/floegence/redevplugin/v3/pkg/storage"
	"github.com/floegence/redevplugin/v3/pkg/version"
)

func TestCLIScaffoldProducesPackageableApp(t *testing.T) {
	dir := t.TempDir()
	scaffoldDir := filepath.Join(dir, "generated")
	output, err := captureCLIOutput(t, "scaffold", "com-example-generated", "Generated App", scaffoldDir)
	if err != nil {
		t.Fatalf("scaffold command error = %v", err)
	}
	var summary scaffoldSummary
	if err := json.Unmarshal(output, &summary); err != nil {
		t.Fatalf("scaffold output decode error = %v: %s", err, output)
	}
	if summary.AppID != "com-example-generated" || len(summary.Files) != 23 {
		t.Fatalf("scaffold summary mismatch: %#v", summary)
	}

	if _, err := captureCLIOutput(t, "validate", filepath.Join(scaffoldDir, "dist", "manifest.json")); err != nil {
		t.Fatalf("validate scaffold manifest error = %v", err)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(scaffoldDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"schema_version": "redevplugin.source.v2"`, `"api": {`, `"presentation": {`} {
		if !bytes.Contains(manifestRaw, []byte(want)) {
			t.Fatalf("scaffold manifest missing current protocol %q: %s", want, manifestRaw)
		}
	}
	for _, want := range []string{`"workers"`, `"backend"`, `"worker.echo"`} {
		if !bytes.Contains(manifestRaw, []byte(want)) {
			t.Fatalf("scaffold manifest missing %q: %s", want, manifestRaw)
		}
	}
	for _, forbidden := range []string{`"worker.brokerSample"`, `"broker_access"`, `"storage"`, `"network_access"`, `"sqlite_bootstrap"`, `"storage_handle_grant_token"`} {
		if bytes.Contains(manifestRaw, []byte(forbidden)) {
			t.Fatalf("minimal scaffold manifest retained forbidden capability %q: %s", forbidden, manifestRaw)
		}
	}
	distManifestRaw, err := os.ReadFile(filepath.Join(scaffoldDir, "dist", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, compiledSource, err := manifest.DecodeAuthorCanonical(bytes.NewReader(manifestRaw))
	if err != nil {
		t.Fatal(err)
	}
	_, compiledOutput, err := manifest.DecodeCanonical(bytes.NewReader(distManifestRaw))
	if err != nil || !bytes.Equal(compiledSource, compiledOutput) {
		t.Fatal("distributable manifest differs from compiled author source", err)
	}
	if bytes.Contains(manifestRaw, []byte(`"app_id"`)) || bytes.Contains(manifestRaw, []byte(`"publisher_id"`)) {
		t.Fatal("source contains generated identity")
	}
	indexRaw, err := os.ReadFile(filepath.Join(scaffoldDir, "dist", "ui", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(indexRaw, []byte(`<title>Generated App</title>`)) || !bytes.Contains(indexRaw, []byte(`type="module"`)) {
		t.Fatalf("scaffold index missing Web module entry: %s", indexRaw)
	}
	for _, forbidden := range []string{`data-plugin-id`, `data-surface-id`, `parent_origin`, `surface_instance_id`, `active_fingerprint`, `bridge_nonce`, `allow-same-origin`} {
		if bytes.Contains(indexRaw, []byte(forbidden)) {
			t.Fatalf("scaffold index retained browser bootstrap field %q: %s", forbidden, indexRaw)
		}
	}
	appRaw, err := os.ReadFile(filepath.Join(scaffoldDir, "dist", "ui", "assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PluginBridgeClient", "redevplugin.bridge.call", "worker.echo", "echo-form", "Generated App", "application.read", "registerMethod"} {
		if !bytes.Contains(appRaw, []byte(want)) {
			t.Fatalf("scaffold app.js missing %q: %s", want, appRaw)
		}
	}
	for _, forbidden := range []string{"window.parent.postMessage", "parent_origin", "redevplugin.bridge.handshake", "asset_ticket", "plugin_gateway_token", "stream_ticket", "worker.brokerSample"} {
		if bytes.Contains(appRaw, []byte(forbidden)) {
			t.Fatalf("scaffold app.js retained parent-only or hand-written bridge field %q", forbidden)
		}
	}
	for _, sourcePath := range []string{"ui/src/app.ts", "worker/src/lib.rs", "worker/Cargo.toml", "package.json", "tsconfig.json", "scripts/build.mjs", "README.md"} {
		if _, err := os.Stat(filepath.Join(scaffoldDir, filepath.FromSlash(sourcePath))); err != nil {
			t.Fatalf("editable scaffold source %s is missing: %v", sourcePath, err)
		}
	}
	packageJSONRaw, err := os.ReadFile(filepath.Join(scaffoldDir, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"name": "redevplugin-generated-app"`, `"check"`, `ui/src/app.ts`, `--format=esm`, `@floegence/redevplugin-ui`} {
		if !bytes.Contains(packageJSONRaw, []byte(want)) {
			t.Fatalf("scaffold package.json missing %q: %s", want, packageJSONRaw)
		}
	}
	wasmRaw, err := os.ReadFile(filepath.Join(scaffoldDir, "dist", "workers", "backend.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	if len(wasmRaw) < 8 || !bytes.Equal(wasmRaw[:4], []byte{0x00, 0x61, 0x73, 0x6d}) {
		t.Fatalf("scaffold wasm artifact is invalid: %x", wasmRaw[:prefixLen(len(wasmRaw), 8)])
	}
	if !bytes.Contains(wasmRaw, []byte("redevplugin.io")) || !bytes.Contains(wasmRaw, []byte("rdp_call_v1")) {
		t.Fatal("scaffold wasm artifact does not exercise the Worker API 1 imports")
	}
	packageFile := filepath.Join(dir, "generated.redevplugin")
	if _, err := captureCLIOutput(t, "package", filepath.Join(scaffoldDir, "dist"), packageFile); err != nil {
		t.Fatalf("package scaffold error = %v", err)
	}
	generatedPackage, err := pluginpkg.ReadFile(context.Background(), packageFile, pluginpkg.DefaultReadLimits())
	if err != nil {
		t.Fatalf("ReadFile(scaffold) error = %v", err)
	}
	entries := make(map[string]pluginpkg.Entry, len(generatedPackage.Entries))
	for _, entry := range generatedPackage.Entries {
		entries[entry.Path] = entry
	}
	if _, ok := entries["ui/assets/app.js"]; !ok {
		t.Fatal("scaffold application script is missing")
	}
	if !bytes.Contains(generatedPackage.Files["ui/index.html"], []byte("type=\"module\"")) {
		t.Fatal("scaffold must load a native module")
	}
	if _, err := captureCLIOutput(t, "install-local", packageFile); !errors.Is(err, host.ErrFeatureNotConfigured) {
		t.Fatalf("install-local scaffold package error = %v, want ErrFeatureNotConfigured", err)
	}
	for _, action := range []string{"enable", "disable", "uninstall"} {
		if _, err := captureCLIOutput(t, action, packageFile); !errors.Is(err, host.ErrFeatureNotConfigured) {
			t.Fatalf("%s scaffold package error = %v, want ErrFeatureNotConfigured", action, err)
		}
	}

	if _, err := captureCLIOutput(t, "scaffold", "com-example-generated", "Generated App", scaffoldDir); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("scaffold non-empty dir error = %v, want not empty", err)
	}
}

func TestCLIScaffoldRunsGeneratedWorkerThroughBuiltRustRuntime(t *testing.T) {
	repoRoot := cliRepoRoot(t)
	runtimePath := buildExamplesRuntime(t, repoRoot)

	dir := privateRuntimeTestDir(t)
	scaffoldDir := filepath.Join(dir, "generated-runtime")
	packageFile := filepath.Join(dir, "generated-runtime.redevplugin")
	if _, err := captureCLIOutput(t, "scaffold", "com-example-generated-runtime", "Generated Runtime Plugin", scaffoldDir); err != nil {
		t.Fatalf("scaffold command error = %v", err)
	}
	if _, err := captureCLIOutput(t, "package", filepath.Join(scaffoldDir, "dist"), packageFile); err != nil {
		t.Fatalf("package command error = %v", err)
	}
	packageBytes, err := os.ReadFile(packageFile)
	if err != nil {
		t.Fatal(err)
	}

	ctx := cliContext(context.Background())
	adapters := newTestEphemeralCLIAdapters(t, ctx, dir)
	runtimeModule, err := newCommandRuntimeModule(
		ctx,
		runtimePath,
		dir,
		mustInspectCommandRuntimeArtifact(t, runtimePath),
		15*time.Second,
	)
	if err != nil {
		t.Fatal(err)
	}
	adapters.Runtime = runtimeModule
	h, err := host.Open(ctx, adapters)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	health, err := h.StartRuntime(ctx, host.StartRuntimeRequest{
		Target: mustCurrentCommandRuntimeTarget(t),
	})
	if err != nil {
		diagnostics, diagnosticsErr := h.ListDiagnosticEvents(ctx, host.ListDiagnosticEventsRequest{Limit: 50})
		t.Fatalf("StartRuntime() error = %v, diagnostics = %#v (error = %v)", err, diagnostics, diagnosticsErr)
	}
	if !health.Ready || len(health.Shards) != 1 {
		t.Fatalf("runtime health mismatch: %#v", health)
	}
	for _, shard := range health.Shards {
		if !shard.Ready || shard.RuntimeGenerationID == "" {
			t.Fatalf("runtime shard health mismatch: %#v", shard)
		}
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(cliContext(context.Background()), 3*time.Second)
		defer cancel()
		if err := h.StopRuntime(stopCtx); err != nil {
			t.Errorf("StopRuntime() error = %v", err)
		}
	})

	installed, err := host.ImportLocalPackageBytes(ctx, h, "plugini_cli_test", packageBytes)
	if err != nil {
		t.Fatalf("ImportLocalPackageBytes() error = %v", err)
	}
	if installed.EnableState != registry.EnableEnabled {
		t.Fatalf("installed enable state = %q, want %q", installed.EnableState, registry.EnableEnabled)
	}
	now := time.Now().UTC()
	bootstrap, err := h.OpenSurface(ctx, host.OpenSurfaceRequest{
		PluginInstanceID:           installed.PluginInstanceID,
		ExpectedManagementRevision: installed.ManagementRevision,
		SurfaceID:                  "com-example-generated-runtime.view",
		SurfaceInstanceID:          "surface_generated_runtime",

		Now: now.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("OpenSurface() error = %v", err)
	}
	prepared, err := h.PrepareSurface(ctx, host.PrepareSurfaceRequest{
		SurfaceInstanceID: bootstrap.SurfaceInstanceID,
		AssetTicket:       bootstrap.AssetTicket,

		Now: now.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("PrepareSurface() error = %v", err)
	}
	if !strings.HasSuffix(prepared.Document.EntryURL, "/index.html") || prepared.Document.BootstrapURL == "" {
		t.Fatalf("PrepareSurface() document mismatch: %#v", prepared.Document)
	}
	handshake := bridge.Handshake{
		PluginID:           bootstrap.PluginID,
		SurfaceID:          bootstrap.SurfaceID,
		SurfaceInstanceID:  bootstrap.SurfaceInstanceID,
		ActiveFingerprint:  bootstrap.ActiveFingerprint,
		BridgeNonce:        bootstrap.BridgeNonce,
		AssetSessionNonce:  bootstrap.AssetSessionNonce,
		ManagementRevision: bootstrap.ManagementRevision,
		RevokeEpoch:        bootstrap.RevokeEpoch,
	}
	gateway, err := h.MintBridgeToken(ctx, host.MintBridgeTokenRequest{
		Handshake:                 handshake,
		BridgeChannelID:           "bridge_generated_runtime",
		HandshakeTranscriptSHA256: bridge.HandshakeTranscriptSHA256(handshake, "bridge_generated_runtime"),

		Now: now.Add(3 * time.Second),
	})
	if err != nil {
		t.Fatalf("MintBridgeToken() error = %v", err)
	}

	result, err := h.CallPluginMethod(ctx, host.CallMethodRequest{
		PluginInstanceID:  installed.PluginInstanceID,
		SurfaceInstanceID: bootstrap.SurfaceInstanceID,

		BridgeChannelID: "bridge_generated_runtime",
		GatewayToken:    gateway.GatewayToken,
		Method:          "worker.echo",
		Params:          map[string]any{"message": "hello from scaffold"},
		Now:             now.Add(4 * time.Second),
	})
	if err != nil {
		t.Fatalf("CallPluginMethod() with generated scaffold error = %v", err)
	}
	data, ok := result.Data.(map[string]any)
	if !ok {
		t.Fatalf("worker result data = %#v, want map", result.Data)
	}
	if data["backend"] != "executed wasm worker scaffold" ||
		data["transport"] != "rust runtime ipc" ||
		data["method"] != "worker.echo" ||
		data["worker_id"] != "backend" {
		t.Fatalf("generated scaffold runtime result mismatch: %#v", data)
	}

}

func TestInspectCommandRuntimeArtifactCapturesExactBytes(t *testing.T) {
	runtimePath := filepath.Join(t.TempDir(), "redevplugin-runtime")
	content := []byte("runtime artifact\n")
	if err := os.WriteFile(runtimePath, content, 0o700); err != nil {
		t.Fatal(err)
	}
	target := mustCurrentCommandRuntimeTarget(t)
	identity, err := inspectCommandRuntimeArtifact(runtimePath, target)
	if err != nil {
		t.Fatalf("inspectCommandRuntimeArtifact() error = %v", err)
	}
	if err := os.WriteFile(runtimePath, []byte("replaced runtime artifact\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	if identity.PlatformVersion().String() != version.CurrentPlatformVersion() ||
		identity.Target().String() != target.String() ||
		identity.BinarySHA256().String() != fmt.Sprintf("%x", sum) {
		t.Fatalf("runtime artifact identity mismatch: %#v", identity)
	}
}

func TestCommandRuntimeModuleRejectsBinaryReplacedAfterInspection(t *testing.T) {
	if goruntime.GOOS != "linux" && goruntime.GOOS != "darwin" {
		t.Skip("verified runtime executable admission is unsupported on this platform")
	}
	runtimePath := filepath.Join(privateRuntimeTestDir(t), "redevplugin-runtime")
	original, err := os.ReadFile(buildExamplesRuntime(t, cliRepoRoot(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runtimePath, original, 0o700); err != nil {
		t.Fatal(err)
	}
	identity, err := inspectCommandRuntimeArtifact(runtimePath, mustCurrentCommandRuntimeTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	module, err := newCommandRuntimeModule(context.Background(), runtimePath, privateRuntimeTestDir(t), identity, time.Second)
	if err != nil {
		t.Fatalf("newCommandRuntimeModule(original binary) error = %v", err)
	}
	if _, err := module.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runtimePath, append(original, '\n'), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = newCommandRuntimeModule(context.Background(), runtimePath, privateRuntimeTestDir(t), identity, time.Second)
	if !errors.Is(err, host.ErrRuntimeArtifactIdentityMismatch) {
		t.Fatalf("newCommandRuntimeModule(replaced binary) error = %v, want %v", err, host.ErrRuntimeArtifactIdentityMismatch)
	}
}

func TestInspectCommandRuntimeArtifactRejectsUnsupportedTarget(t *testing.T) {
	runtimePath := filepath.Join(t.TempDir(), "redevplugin-runtime")
	if err := os.WriteFile(runtimePath, []byte("runtime artifact\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := inspectCommandRuntimeArtifact(runtimePath, runtimetarget.Target(255))
	if !errors.Is(err, host.ErrRuntimeArtifactIdentityInvalid) {
		t.Fatalf("inspectCommandRuntimeArtifact() error = %v, want %v", err, host.ErrRuntimeArtifactIdentityInvalid)
	}
}

func newTestEphemeralCLIAdapters(t *testing.T, ctx context.Context, stateRoot string) host.Config {
	t.Helper()
	config, err := newEphemeralCLIAdapters(stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	config.Web = &host.WebModule{Origins: localWebOrigins{port: "4242"}}
	return config
}

func mustInspectCommandRuntimeArtifact(t *testing.T, path string) host.RuntimeArtifactIdentity {
	t.Helper()
	identity, err := inspectCommandRuntimeArtifact(path, mustCurrentCommandRuntimeTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func mustCurrentCommandRuntimeTarget(t *testing.T) runtimetarget.Target {
	t.Helper()
	target, err := runtimetarget.Current()
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestCLIDevLifecyclePersistsGeneratedPluginState(t *testing.T) {
	ctx := cliContext(context.Background())
	dir := t.TempDir()
	scaffoldDir := filepath.Join(dir, "generated")
	stateRoot := filepath.Join(dir, "state")
	packageFile := filepath.Join(dir, "generated.redevplugin")
	if _, err := captureCLIOutput(t, "scaffold", "com-example-generated-lifecycle", "Generated Lifecycle Plugin", scaffoldDir); err != nil {
		t.Fatalf("scaffold command error = %v", err)
	}
	makeScaffoldUIOnly(t, filepath.Join(scaffoldDir, "dist", "manifest.json"))
	addLifecycleStorageToManifest(t, filepath.Join(scaffoldDir, "dist", "manifest.json"))
	if _, err := captureCLIOutput(t, "package", filepath.Join(scaffoldDir, "dist"), packageFile); err != nil {
		t.Fatalf("package command error = %v", err)
	}

	installOutput, err := captureCLIOutput(t, "dev-install", stateRoot, packageFile)
	if err != nil {
		t.Fatalf("dev-install error = %v", err)
	}
	assertAppInstanceIdentity := func(command string, output []byte) {
		t.Helper()
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(output, &fields); err != nil {
			t.Fatalf("%s output decode error = %v: %s", command, err, output)
		}
		if _, ok := fields["app_instance_id"]; !ok {
			t.Fatalf("%s output is missing app_instance_id: %s", command, output)
		}
		if _, ok := fields["plugin_instance_id"]; ok {
			t.Fatalf("%s output exposes plugin_instance_id: %s", command, output)
		}
	}
	assertAppInstanceIdentity("dev-install", installOutput)
	var installSummary devLifecycleSummary
	if err := json.Unmarshal(installOutput, &installSummary); err != nil {
		t.Fatalf("dev-install output decode error = %v: %s", err, installOutput)
	}
	if installSummary.EnableState != registry.EnableEnabled || installSummary.StateRoot != stateRoot || installSummary.PluginDataRoot != filepath.Join(stateRoot, devPluginDataDir) {
		t.Fatalf("dev-install summary mismatch: %#v", installSummary)
	}
	for _, filename := range []string{devPackageFile, "control.sqlite", devSecretsFile} {
		if _, err := os.Stat(filepath.Join(stateRoot, filename)); err != nil {
			t.Fatalf("dev state artifact %s missing: %v", filename, err)
		}
	}
	rootEntries, err := os.ReadDir(stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range rootEntries {
		if filepath.Ext(entry.Name()) == ".json" {
			t.Fatalf("dev state root contains a JSON authority mirror: %s", entry.Name())
		}
	}
	harness, record, err := loadDevHarness(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	if record.EnableState != registry.EnableEnabled {
		t.Fatalf("Host record after install = %#v", record)
	}
	if err := harness.Close(); err != nil {
		t.Fatal(err)
	}

	openOutput, err := captureCLIOutput(t, "dev-open", stateRoot, "com-example-generated-lifecycle.view")
	if err != nil {
		t.Fatalf("dev-open error = %v", err)
	}
	assertAppInstanceIdentity("dev-open", openOutput)
	var openSummary devOpenSurfaceSummary
	if err := json.Unmarshal(openOutput, &openSummary); err != nil {
		t.Fatalf("dev-open output decode error = %v: %s", err, openOutput)
	}
	if !openSummary.OK || openSummary.AppInstanceID != installSummary.AppInstanceID || openSummary.BridgeNonce == "" || openSummary.AssetTicketID == "" {
		t.Fatalf("dev-open summary mismatch: %#v", openSummary)
	}
	inspectOutput, err := captureCLIOutput(t, "inspect-data", stateRoot, installSummary.AppInstanceID)
	if err != nil {
		t.Fatalf("inspect-data error = %v", err)
	}
	assertAppInstanceIdentity("inspect-data", inspectOutput)
	var inspectSummary dataInspectSummary
	if err := json.Unmarshal(inspectOutput, &inspectSummary); err != nil {
		t.Fatal(err)
	}
	if inspectSummary.BindingCount != 1 || inspectSummary.NamespaceCount != 1 || inspectSummary.Namespaces[0].Kind != storage.StoreFiles {
		t.Fatalf("inspect-data summary mismatch: %#v", inspectSummary)
	}

	if _, err := captureCLIOutput(t, "dev-disable", stateRoot); err != nil {
		t.Fatalf("dev-disable error = %v", err)
	}
	uninstallOutput, err := captureCLIOutput(t, "dev-uninstall", stateRoot)
	if err != nil {
		t.Fatalf("dev-uninstall error = %v", err)
	}
	var uninstallSummary devLifecycleSummary
	if err := json.Unmarshal(uninstallOutput, &uninstallSummary); err != nil {
		t.Fatalf("dev-uninstall output decode error = %v: %s", err, uninstallOutput)
	}
	if uninstallSummary.EnableState != registry.EnableDisabledByUser {
		t.Fatalf("dev-uninstall summary mismatch: %#v", uninstallSummary)
	}
	if _, err := os.Stat(filepath.Join(stateRoot, devPackageFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dev package copy still exists after uninstall: %v", err)
	}
	if _, err := captureCLIOutput(t, "dev-status", stateRoot); !errors.Is(err, errDevStateNotInstalled) {
		t.Fatalf("dev-status after uninstall error = %v, want %v", err, errDevStateNotInstalled)
	}
	if _, err := captureCLIOutput(t, "dev-enable", stateRoot); !errors.Is(err, errDevStateNotInstalled) {
		t.Fatalf("dev-enable after uninstall error = %v, want %v", err, errDevStateNotInstalled)
	}
}

func TestCLIDevLifecyclePersistsPluginSettingsState(t *testing.T) {
	dir := t.TempDir()
	scaffoldDir := filepath.Join(dir, "generated")
	stateRoot := filepath.Join(dir, "state")
	packageFile := filepath.Join(dir, "generated.redevplugin")
	if _, err := captureCLIOutput(t, "scaffold", "com-example-generated-settings", "Generated Settings Plugin", scaffoldDir); err != nil {
		t.Fatalf("scaffold command error = %v", err)
	}
	makeScaffoldUIOnly(t, filepath.Join(scaffoldDir, "dist", "manifest.json"))
	addLifecycleSettingsToManifest(t, filepath.Join(scaffoldDir, "dist", "manifest.json"))
	if _, err := captureCLIOutput(t, "package", filepath.Join(scaffoldDir, "dist"), packageFile); err != nil {
		t.Fatalf("package command error = %v", err)
	}
	installOutput, err := captureCLIOutput(t, "dev-install", stateRoot, packageFile)
	if err != nil {
		t.Fatalf("dev-install error = %v", err)
	}
	var installSummary devLifecycleSummary
	if err := json.Unmarshal(installOutput, &installSummary); err != nil {
		t.Fatalf("dev-install output decode error = %v: %s", err, installOutput)
	}
	if _, err := captureCLIOutput(t, "dev-enable", stateRoot); err != nil {
		t.Fatalf("dev-enable error = %v", err)
	}
	ctx := cliContext(context.Background())
	harness, plugin, err := loadDevHarness(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := harness.host.GetPluginSettings(ctx, host.GetSettingsRequest{PluginInstanceID: plugin.PluginInstanceID, Scope: sessionctx.ScopeUser})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ValuesRevision != 1 || snapshot.Values["accent_mode"] != "teal" || snapshot.Values["sync_enabled"] != true {
		t.Fatalf("settings defaults mismatch: %#v", snapshot)
	}
	patched, err := harness.host.PatchPluginSettings(ctx, host.PatchSettingsRequest{
		PluginInstanceID:       plugin.PluginInstanceID,
		Scope:                  sessionctx.ScopeUser,
		ExpectedValuesRevision: snapshot.ValuesRevision,
		Set:                    map[string]any{"accent_mode": "amber", "sync_enabled": false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.host.PatchPluginSettings(ctx, host.PatchSettingsRequest{
		PluginInstanceID:       plugin.PluginInstanceID,
		Scope:                  sessionctx.ScopeUser,
		ExpectedValuesRevision: snapshot.ValuesRevision,
		Set:                    map[string]any{"accent_mode": "indigo"},
	}); !errors.Is(err, plugindata.ErrRevisionConflict) {
		t.Fatalf("stale settings CAS error = %v, want %v", err, plugindata.ErrRevisionConflict)
	}
	if err := harness.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, plugin, err := loadDevHarness(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := reopened.host.GetPluginSettings(ctx, host.GetSettingsRequest{PluginInstanceID: plugin.PluginInstanceID, Scope: sessionctx.ScopeUser})
	if err != nil {
		t.Fatal(err)
	}
	if restored.ValuesRevision != patched.ValuesRevision || restored.Values["accent_mode"] != "amber" || restored.Values["sync_enabled"] != false {
		t.Fatalf("settings did not persist across restart: %#v", restored)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	bindOutput, err := captureCLIOutput(t, "dev-secret-bind", stateRoot, " api_token ")
	if err != nil {
		t.Fatal(err)
	}
	var bindSummary devSecretSummary
	if err := json.Unmarshal(bindOutput, &bindSummary); err != nil {
		t.Fatal(err)
	}
	if !bindSummary.Bound || bindSummary.SecretRef != "api_token" {
		t.Fatalf("secret bind summary mismatch: %#v", bindSummary)
	}
	if _, err := captureCLIOutput(t, "dev-secret-test", stateRoot, "api_token"); err != nil {
		t.Fatal(err)
	}
	secretStore, err := secrets.NewSQLiteStore(context.Background(), filepath.Join(stateRoot, devSecretsFile))
	if err != nil {
		t.Fatal(err)
	}
	secretRecords, err := secretStore.List(ctx, secrets.ListRequest{PluginInstanceID: installSummary.AppInstanceID})
	if err != nil {
		t.Fatal(err)
	}
	if err := secretStore.Close(); err != nil {
		t.Fatal(err)
	}
	if len(secretRecords) != 1 || !secretRecords[0].Bound || secretRecords[0].LastTestStatus != "passed" {
		t.Fatalf("SQLite secret record mismatch: %#v", secretRecords)
	}
}

func TestCLIDevLifecycleExportsAndImportsPluginData(t *testing.T) {
	dir := t.TempDir()
	scaffoldDir := filepath.Join(dir, "generated")
	stateRoot := filepath.Join(dir, "state")
	packageFile := filepath.Join(dir, "generated.redevplugin")
	if _, err := captureCLIOutput(t, "scaffold", "com-example-generated-data", "Generated Data Plugin", scaffoldDir); err != nil {
		t.Fatalf("scaffold command error = %v", err)
	}
	makeScaffoldUIOnly(t, filepath.Join(scaffoldDir, "dist", "manifest.json"))
	addLifecycleStorageToManifest(t, filepath.Join(scaffoldDir, "dist", "manifest.json"))
	addLifecycleSettingsToManifest(t, filepath.Join(scaffoldDir, "dist", "manifest.json"))
	if _, err := captureCLIOutput(t, "package", filepath.Join(scaffoldDir, "dist"), packageFile); err != nil {
		t.Fatalf("package command error = %v", err)
	}
	installOutput, err := captureCLIOutput(t, "dev-install", stateRoot, packageFile)
	if err != nil {
		t.Fatalf("dev-install error = %v", err)
	}
	var installSummary devLifecycleSummary
	if err := json.Unmarshal(installOutput, &installSummary); err != nil {
		t.Fatalf("dev-install output decode error = %v: %s", err, installOutput)
	}
	if _, err := captureCLIOutput(t, "dev-enable", stateRoot); err != nil {
		t.Fatalf("dev-enable error = %v", err)
	}
	if _, err := captureCLIOutput(t, "dev-secret-bind", stateRoot, "api_token"); err != nil {
		t.Fatal(err)
	}
	ctx := cliContext(context.Background())
	harness, plugin, err := loadDevHarness(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.host.WritePluginDataFile(ctx, host.WritePluginDataFileRequest{
		PluginInstanceID: installSummary.AppInstanceID,
		Scope:            sessionctx.ScopeUser,
		StoreID:          "workspace",
		Path:             "notes/exported.txt",
		Data:             []byte("original data"),
	}); err != nil {
		t.Fatalf("WriteFile(original) error = %v", err)
	}
	snapshot, err := harness.host.GetPluginSettings(ctx, host.GetSettingsRequest{PluginInstanceID: plugin.PluginInstanceID, Scope: sessionctx.ScopeUser})
	if err != nil {
		t.Fatal(err)
	}
	exportedSettings, err := harness.host.PatchPluginSettings(ctx, host.PatchSettingsRequest{
		PluginInstanceID:       plugin.PluginInstanceID,
		Scope:                  sessionctx.ScopeUser,
		ExpectedValuesRevision: snapshot.ValuesRevision,
		Set:                    map[string]any{"accent_mode": "amber", "sync_enabled": false},
	})
	if err != nil {
		t.Fatalf("Patch(exported settings) error = %v", err)
	}
	if err := harness.Close(); err != nil {
		t.Fatal(err)
	}

	exportOutput, err := captureCLIOutput(t, "dev-export-data", stateRoot)
	if err != nil {
		t.Fatalf("dev-export-data error = %v", err)
	}
	var exportSummary devDataSummary
	if err := json.Unmarshal(exportOutput, &exportSummary); err != nil {
		t.Fatalf("dev-export-data output decode error = %v: %s", err, exportOutput)
	}
	if !exportSummary.OK || exportSummary.AppInstanceID != installSummary.AppInstanceID || exportSummary.BundleRef == "" || exportSummary.ContentHash == "" || exportSummary.SizeBytes <= 0 {
		t.Fatalf("dev-export-data summary mismatch: %#v", exportSummary)
	}
	session, err := sessionctx.Require(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertFileTreeDoesNotContain(t, filepath.Join(
		stateRoot,
		devPluginDataDir,
		"objects",
		"user",
		session.OwnerEnvHash,
		session.OwnerUserHash,
		exportSummary.AppInstanceID,
		exportSummary.BundleRef,
	), []byte("api_token"))

	harness, plugin, err = loadDevHarness(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.host.WritePluginDataFile(ctx, host.WritePluginDataFileRequest{
		PluginInstanceID: installSummary.AppInstanceID,
		Scope:            sessionctx.ScopeUser,
		StoreID:          "workspace",
		Path:             "notes/exported.txt",
		Data:             []byte("mutated data"),
	}); err != nil {
		t.Fatalf("WriteFile(mutated) error = %v", err)
	}
	mutatedSettings, err := harness.host.GetPluginSettings(ctx, host.GetSettingsRequest{PluginInstanceID: plugin.PluginInstanceID, Scope: sessionctx.ScopeUser})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.host.PatchPluginSettings(ctx, host.PatchSettingsRequest{
		PluginInstanceID:       plugin.PluginInstanceID,
		Scope:                  sessionctx.ScopeUser,
		ExpectedValuesRevision: mutatedSettings.ValuesRevision,
		Set:                    map[string]any{"accent_mode": "indigo", "sync_enabled": true},
	}); err != nil {
		t.Fatalf("Patch(mutated settings) error = %v", err)
	}
	if err := harness.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := captureCLIOutput(t, "dev-disable", stateRoot); err != nil {
		t.Fatal(err)
	}
	importOutput, err := captureCLIOutput(t, "dev-import-data", stateRoot, exportSummary.BundleRef)
	if err != nil {
		t.Fatalf("dev-import-data error = %v", err)
	}
	var importSummary devDataSummary
	if err := json.Unmarshal(importOutput, &importSummary); err != nil {
		t.Fatalf("dev-import-data output decode error = %v: %s", err, importOutput)
	}
	if !importSummary.Imported || importSummary.BundleRef != exportSummary.BundleRef {
		t.Fatalf("dev-import-data summary mismatch: %#v export=%#v", importSummary, exportSummary)
	}
	harness, plugin, err = loadDevHarness(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	read, err := harness.host.ReadPluginDataFile(ctx, host.ReadPluginDataFileRequest{
		PluginInstanceID: installSummary.AppInstanceID,
		Scope:            sessionctx.ScopeUser,
		StoreID:          "workspace",
		Path:             "notes/exported.txt",
		MaxBytes:         1024,
	})
	if err != nil {
		t.Fatalf("ReadFile(restored) error = %v", err)
	}
	if string(read.Data) != "original data" {
		t.Fatalf("import did not restore storage data: %q", read.Data)
	}
	importedSettings, err := harness.host.GetPluginSettings(ctx, host.GetSettingsRequest{PluginInstanceID: plugin.PluginInstanceID, Scope: sessionctx.ScopeUser})
	if err != nil {
		t.Fatalf("Get(imported settings) error = %v", err)
	}
	if importedSettings.Values["accent_mode"] != exportedSettings.Values["accent_mode"] ||
		importedSettings.Values["sync_enabled"] != exportedSettings.Values["sync_enabled"] {
		t.Fatalf("import did not restore settings: %#v want %#v", importedSettings, exportedSettings)
	}
	secretRecords, err := harness.secretStore.List(ctx, secrets.ListRequest{PluginInstanceID: plugin.PluginInstanceID, BoundOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(secretRecords) != 1 || secretRecords[0].SecretRef != "api_token" {
		t.Fatalf("import changed external secret bindings: %#v", secretRecords)
	}
	if err := harness.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := captureCLIOutput(t, "dev-delete-export", stateRoot, exportSummary.BundleRef); err != nil {
		t.Fatal(err)
	}
	harness, _, err = loadDevHarness(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	inspection, err := harness.host.InspectPluginData(ctx, host.InspectPluginDataRequest{PluginInstanceID: plugin.PluginInstanceID})
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.Close(); err != nil {
		t.Fatal(err)
	}
	if len(inspection.Objects) != 0 {
		t.Fatalf("deleted export remains in catalog: %#v", inspection.Objects)
	}
	if _, err := captureCLIOutput(t, "dev-import-data", stateRoot); err == nil {
		t.Fatal("dev-import-data accepted a missing bundle ref")
	}
	if _, err := captureCLIOutput(t, "dev-export-data", stateRoot, "unexpected"); err == nil {
		t.Fatal("dev-export-data accepted an unexpected argument")
	}
}

func TestCLIDevLifecyclePersistsPermissionGrants(t *testing.T) {
	ctx := cliContext(context.Background())
	dir := t.TempDir()
	scaffoldDir := filepath.Join(dir, "generated")
	stateRoot := filepath.Join(dir, "state")
	packageFile := filepath.Join(dir, "generated.redevplugin")
	if _, err := captureCLIOutput(t, "scaffold", "com-example-generated-permissions", "Generated Permissions Plugin", scaffoldDir); err != nil {
		t.Fatalf("scaffold command error = %v", err)
	}
	makeScaffoldUIOnly(t, filepath.Join(scaffoldDir, "dist", "manifest.json"))
	if _, err := captureCLIOutput(t, "package", filepath.Join(scaffoldDir, "dist"), packageFile); err != nil {
		t.Fatalf("package command error = %v", err)
	}

	installOutput, err := captureCLIOutput(t, "dev-install", stateRoot, packageFile)
	if err != nil {
		t.Fatalf("dev-install error = %v", err)
	}
	var installSummary devLifecycleSummary
	if err := json.Unmarshal(installOutput, &installSummary); err != nil {
		t.Fatalf("dev-install output decode error = %v: %s", err, installOutput)
	}
	if _, err := captureCLIOutput(t, "dev-enable", stateRoot); err != nil {
		t.Fatalf("dev-enable error = %v", err)
	}
	if _, err := captureCLIOutput(t, "dev-permission-grant", stateRoot, "demo.execute", "alice"); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("dev-permission-grant accepted caller-supplied actor: %v", err)
	}

	grantOutput, err := captureCLIOutput(t, "dev-permission-grant", stateRoot, "demo.execute")
	if err != nil {
		t.Fatalf("dev-permission-grant error = %v", err)
	}
	var grantSummary devPermissionSummary
	if err := json.Unmarshal(grantOutput, &grantSummary); err != nil {
		t.Fatalf("dev-permission-grant output decode error = %v: %s", err, grantOutput)
	}
	if !grantSummary.OK ||
		grantSummary.AppInstanceID != installSummary.AppInstanceID ||
		grantSummary.Permission.PermissionID != "demo.execute" ||
		grantSummary.Permission.GrantedBy != "cli_owner_user" ||
		grantSummary.Permission.Effect != permissions.EffectGrant {
		t.Fatalf("dev-permission-grant summary mismatch: %#v", grantSummary)
	}
	harness, grantedPlugin, err := loadDevHarness(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	grantedRecords, err := harness.host.ListPermissionGrants(ctx, host.ListPermissionGrantsRequest{PluginInstanceID: installSummary.AppInstanceID})
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.Close(); err != nil {
		t.Fatal(err)
	}
	if len(grantedRecords) != 1 || grantedRecords[0].PermissionID != "demo.execute" || grantedPlugin.PolicyRevision <= installSummary.PolicyRevision {
		t.Fatalf("authorization state not persisted after grant: records=%#v plugin=%#v install=%#v", grantedRecords, grantedPlugin, installSummary)
	}

	listOutput, err := captureCLIOutput(t, "dev-permission-list", stateRoot, "--active-only")
	if err != nil {
		t.Fatalf("dev-permission-list error = %v", err)
	}
	var listSummary devPermissionSummary
	if err := json.Unmarshal(listOutput, &listSummary); err != nil {
		t.Fatalf("dev-permission-list output decode error = %v: %s", err, listOutput)
	}
	if !listSummary.ActiveOnly || len(listSummary.Permissions) != 1 || listSummary.Permissions[0].PermissionID != "demo.execute" {
		t.Fatalf("dev-permission-list summary mismatch: %#v", listSummary)
	}

	if _, err := captureCLIOutput(t, "dev-disable", stateRoot); err != nil {
		t.Fatalf("dev-disable error = %v", err)
	}
	if _, err := captureCLIOutput(t, "dev-enable", stateRoot); err != nil {
		t.Fatalf("dev-enable after disable error = %v", err)
	}
	revokeOutput, err := captureCLIOutput(t, "dev-permission-revoke", stateRoot, "demo.execute", "reviewed")
	if err != nil {
		t.Fatalf("dev-permission-revoke error = %v", err)
	}
	var revokeSummary devPermissionSummary
	if err := json.Unmarshal(revokeOutput, &revokeSummary); err != nil {
		t.Fatalf("dev-permission-revoke output decode error = %v: %s", err, revokeOutput)
	}
	if revokeSummary.Permission.RevokedAt == nil ||
		revokeSummary.Permission.RevokedBy != "cli_owner_user" ||
		revokeSummary.Permission.RevokedReason != "reviewed" {
		t.Fatalf("dev-permission-revoke summary mismatch: %#v", revokeSummary)
	}
	harness, revokedPlugin, err := loadDevHarness(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	revokedRecords, err := harness.host.ListPermissionGrants(ctx, host.ListPermissionGrantsRequest{PluginInstanceID: installSummary.AppInstanceID})
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.Close(); err != nil {
		t.Fatal(err)
	}
	if len(revokedRecords) != 1 || revokedRecords[0].RevokedAt == nil || revokedPlugin.RevokeEpoch <= grantedPlugin.RevokeEpoch {
		t.Fatalf("permission revoke state mismatch: records=%#v plugin=%#v before=%#v", revokedRecords, revokedPlugin, grantedPlugin)
	}

	activeOutput, err := captureCLIOutput(t, "dev-permission-list", stateRoot, "--active-only")
	if err != nil {
		t.Fatalf("dev-permission-list active after revoke error = %v", err)
	}
	var activeSummary devPermissionSummary
	if err := json.Unmarshal(activeOutput, &activeSummary); err != nil {
		t.Fatalf("dev-permission-list active output decode error = %v: %s", err, activeOutput)
	}
	if len(activeSummary.Permissions) != 0 {
		t.Fatalf("revoked grant should not be active: %#v", activeSummary)
	}
	fullOutput, err := captureCLIOutput(t, "dev-permission-list", stateRoot)
	if err != nil {
		t.Fatalf("dev-permission-list full after revoke error = %v", err)
	}
	var fullSummary devPermissionSummary
	if err := json.Unmarshal(fullOutput, &fullSummary); err != nil {
		t.Fatalf("dev-permission-list full output decode error = %v: %s", err, fullOutput)
	}
	if len(fullSummary.Permissions) != 1 || fullSummary.Permissions[0].RevokedAt == nil {
		t.Fatalf("full grant list should include revoked record: %#v", fullSummary)
	}

	if _, err := captureCLIOutput(t, "dev-permission-revoke", stateRoot, "missing.permission"); !errors.Is(err, permissions.ErrGrantNotFound) {
		t.Fatalf("dev-permission-revoke missing error = %v, want ErrGrantNotFound", err)
	}
}

func TestCLIVersionPrintsCurrentPlatformIdentity(t *testing.T) {
	output, err := captureCLIOutput(t, "version")
	if err != nil {
		t.Fatalf("version command error = %v", err)
	}
	var identity platformVersionSummary
	if err := json.Unmarshal(output, &identity); err != nil {
		t.Fatalf("version output decode error = %v: %s", err, output)
	}
	if identity.PlatformVersion != version.CurrentPlatformVersion() || identity.PluginAPI != 1 || identity.InternalWire != 1 {
		t.Fatalf("version identity mismatch: %#v", identity)
	}
}

func TestReleaseIconExtractionJSONContract(t *testing.T) {
	summary := presentationIconExtractionSummary{
		OK: true, Phase: "presentation_icon_extracted", Output: "/tmp/release", IconOutput: "/tmp/icon.png",
		PresentationIcon: releasepublisher.PresentationIconEvidenceV1{
			SchemaVersion: releasepublisher.PresentationIconEvidenceSchemaVersion,
			Path:          "ui/assets/plugin.png", MediaType: "image/png", Width: 128, Height: 128,
			SHA256: "sha256:" + strings.Repeat("a", 64), Size: 1024,
		},
		VerifierVersion: "1.0.0",
	}
	raw, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	var output map[string]json.RawMessage
	if err := json.Unmarshal(raw, &output); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"ok", "phase", "output", "icon_output", "presentation_icon", "verifier_version",
	} {
		value, exists := output[field]
		if !exists || len(value) == 0 || string(value) == `""` || string(value) == "null" {
			t.Fatalf("release icon extraction JSON field %q = %s", field, value)
		}
	}
	if len(output) != 6 {
		t.Fatalf("release icon extraction JSON fields = %#v", output)
	}
}

func TestCLIInspectDataReportsCatalogWithoutFileContents(t *testing.T) {
	ctx := cliContext(context.Background())
	dir := t.TempDir()
	scaffoldDir := filepath.Join(dir, "generated")
	stateRoot := filepath.Join(dir, "state")
	packageFile := filepath.Join(dir, "generated.redevplugin")
	if _, err := captureCLIOutput(t, "scaffold", "com-example-generated-inspect", "Generated Inspect Plugin", scaffoldDir); err != nil {
		t.Fatal(err)
	}
	makeScaffoldUIOnly(t, filepath.Join(scaffoldDir, "dist", "manifest.json"))
	addLifecycleStorageToManifest(t, filepath.Join(scaffoldDir, "dist", "manifest.json"))
	if _, err := captureCLIOutput(t, "package", filepath.Join(scaffoldDir, "dist"), packageFile); err != nil {
		t.Fatal(err)
	}
	installOutput, err := captureCLIOutput(t, "dev-install", stateRoot, packageFile)
	if err != nil {
		t.Fatal(err)
	}
	var installed devLifecycleSummary
	if err := json.Unmarshal(installOutput, &installed); err != nil {
		t.Fatal(err)
	}
	if _, err := captureCLIOutput(t, "dev-enable", stateRoot); err != nil {
		t.Fatal(err)
	}
	harness, _, err := loadDevHarness(ctx, stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.host.WritePluginDataFile(ctx, host.WritePluginDataFileRequest{
		PluginInstanceID: installed.AppInstanceID,
		Scope:            sessionctx.ScopeUser,
		StoreID:          "workspace",
		Path:             "notes/private.txt",
		Data:             []byte("secret contents"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := harness.Close(); err != nil {
		t.Fatal(err)
	}

	output, err := captureCLIOutput(t, "inspect-data", stateRoot, installed.AppInstanceID)
	if err != nil {
		t.Fatalf("inspect-data command error = %v", err)
	}
	var summary dataInspectSummary
	if err := json.Unmarshal(output, &summary); err != nil {
		t.Fatalf("inspect-data output decode error = %v: %s", err, output)
	}
	if !summary.OK || summary.BindingCount != 1 || summary.NamespaceCount != 1 || summary.TotalUsageBytes != int64(len("secret contents")) {
		t.Fatalf("inspect-data summary mismatch: %#v", summary)
	}
	if summary.Namespaces[0].PluginInstanceID != installed.AppInstanceID ||
		summary.Namespaces[0].StoreID != "workspace" ||
		summary.Namespaces[0].Kind != storage.StoreFiles ||
		summary.Namespaces[0].UsageBytes != int64(len("secret contents")) {
		t.Fatalf("inspect-data namespace mismatch: %#v", summary.Namespaces)
	}
	if bytes.Contains(output, []byte("secret contents")) {
		t.Fatalf("inspect-data leaked file contents: %s", output)
	}
	allOutput, err := captureCLIOutput(t, "inspect-data", stateRoot)
	if err != nil {
		t.Fatalf("inspect-data all command error = %v", err)
	}
	var allSummary dataInspectSummary
	if err := json.Unmarshal(allOutput, &allSummary); err != nil {
		t.Fatalf("inspect-data all output decode error = %v: %s", err, allOutput)
	}
	if allSummary.NamespaceCount != 1 || allSummary.AppInstanceID != "" {
		t.Fatalf("inspect-data all summary mismatch: %#v", allSummary)
	}
}

func captureCLIOutput(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	originalStdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	runErr := run(context.Background(), args)
	closeErr := writer.Close()
	os.Stdout = originalStdout
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(reader); err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if runErr != nil {
		return buf.Bytes(), runErr
	}
	if closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
		return buf.Bytes(), closeErr
	}
	return buf.Bytes(), nil
}

func cliRepoRoot(t *testing.T) string {
	t.Helper()
	return filepath.Clean(filepath.Join("..", ".."))
}

func makeScaffoldUIOnly(t *testing.T, filename string) {
	t.Helper()
	raw, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	document["workers"] = []any{}
	methods, _ := document["methods"].([]any)
	uiMethods := make([]any, 0, len(methods))
	for _, item := range methods {
		method, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("manifest method has unexpected shape: %#v", item)
		}
		route, _ := method["route"].(map[string]any)
		if route["kind"] == "worker" {
			continue
		}
		uiMethods = append(uiMethods, method)
	}
	if len(uiMethods) == 0 {
		document["methods"] = []any{}
	} else {
		document["methods"] = uiMethods
	}
	updated, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, updated, 0o644); err != nil {
		t.Fatal(err)
	}
}

func addLifecycleStorageToManifest(t *testing.T, filename string) {
	t.Helper()
	raw, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["storage"]; ok {
		return
	}
	doc["storage"] = map[string]any{
		"stores": []map[string]any{{
			"store_id":       "workspace",
			"kind":           string(storage.StoreFiles),
			"scope":          "user",
			"quota_bytes":    4096,
			"schema_version": 1,
		}},
	}
	updated, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, append(updated, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func addLifecycleSettingsToManifest(t *testing.T, filename string) {
	t.Helper()
	raw, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["settings"] = map[string]any{
		"schema_version": 1,
		"fields": []map[string]any{{
			"key":     "accent_mode",
			"type":    settings.FieldSelect,
			"scope":   "user",
			"label":   "Accent mode",
			"default": "teal",
			"options": []map[string]string{
				{"value": "teal", "label": "Teal"},
				{"value": "amber", "label": "Amber"},
				{"value": "indigo", "label": "Indigo"},
			},
		}, {
			"key":     "sync_enabled",
			"type":    settings.FieldBoolean,
			"scope":   "user",
			"label":   "Sync enabled",
			"default": true,
		}, {
			"key":        "api_token",
			"type":       settings.FieldSecret,
			"scope":      "user",
			"label":      "API token",
			"secret_ref": "api_token",
		}},
	}
	updated, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, append(updated, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func assertFileTreeDoesNotContain(t *testing.T, root string, forbidden []byte) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(content, forbidden) {
			t.Fatalf("%s contains forbidden bytes %q", path, forbidden)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func prefixLen(length int, maxLength int) int {
	if length < maxLength {
		return length
	}
	return maxLength
}

func TestAuthorTemplatePinsConsumerToolchainAndAuditedOverrides(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "author")
	if _, err := createPluginScaffold("example-author-inputs", "Author Inputs", dir); err != nil {
		t.Fatal(err)
	}
	toolchain, err := os.ReadFile(filepath.Join(dir, "rust-toolchain.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"channel = \"1.98.0\"", "wasm32-unknown-unknown"} {
		if !bytes.Contains(toolchain, []byte(want)) {
			t.Fatalf("toolchain missing %q", want)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pkg struct{ Overrides map[string]string }
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatal(err)
	}
	if pkg.Overrides["dompurify"] != "3.5.1" || pkg.Overrides["katex"] != "0.18.2" {
		t.Fatalf("overrides = %+v", pkg.Overrides)
	}
}

func TestCLIOrdinaryPackageInspectionNeedsNoSigningInputs(t *testing.T) {
	root := t.TempDir()
	project := filepath.Join(root, "plugin")
	if _, err := captureCLIOutput(t, "scaffold", "example-open", "Open", project); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "plugin.redevplugin")
	if _, err := captureCLIOutput(t, "package", filepath.Join(project, "dist"), archive); err != nil {
		t.Fatal(err)
	}
	raw, err := captureCLIOutput(t, "release", "inspect", archive)
	if err != nil {
		t.Fatal(err)
	}
	var inspected releasepublisher.PackageInspection
	if err = json.Unmarshal(raw, &inspected); err != nil {
		t.Fatal(err)
	}
	if inspected.AppID != "example-open" || inspected.PackageSHA256 == "" || inspected.SecuritySummary.SummarySHA256 == "" {
		t.Fatalf("inspection: %s", raw)
	}
	for _, retired := range []string{"keygen", "sign", "install-verified"} {
		if _, err := captureCLIOutput(t, retired); err == nil {
			t.Fatalf("retired signing command %s accepted", retired)
		}
	}
}
