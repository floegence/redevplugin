package host

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/floegence/redevplugin/v3/pkg/manifest"
	"github.com/floegence/redevplugin/v3/pkg/pluginpkg"
	"github.com/floegence/redevplugin/v3/pkg/registry"
)

func TestIncompleteWebPackageCannotRun(t *testing.T) {
	h, _, _ := newTestHost(t)
	record, err := ImportLocalPackageBytes(hostTestContext(), h, nextTestPluginInstanceID(t), buildFixturePackage(t))
	if err != nil {
		t.Fatal(err)
	}
	record.Manifest.Surfaces[0].Web = manifest.SurfaceWebSpec{}
	if registry.RunnablePluginRecord(record) {
		t.Fatal("retired package admitted")
	}
	if err := h.canRun(hostTestContext(), record); !errors.Is(err, ErrPluginRuntimeIncompatible) {
		t.Fatalf("execution error: %v", err)
	}
	state := h.pluginActionState(hostTestContext(), record)
	if state.CanOpen || state.CanEnable || !state.CanDisable || !state.CanUninstall || state.BlockedReason != PluginActionBlockedIncompatible {
		t.Fatalf("action state: %+v", state)
	}
}

func TestCurrentPackageUpdateKeepsInstanceAndSiblingAcrossRestart(t *testing.T) {
	options := testHostOptions{stateRoot: filepath.Join(t.TempDir(), "state")}
	platform, _, _ := newTestHostWithOptions(t, options)
	ctx := hostTestContext()
	initial := installAndEnablePlugin(t, platform, buildVersionedLifecyclePackage(t, "1.0.0", "Initial"))
	sibling := installAndEnablePlugin(t, platform, buildFixturePackage(t))
	data := buildVersionedLifecyclePackage(t, "1.0.1", "Updated")
	updated, err := platform.UpdateLocalPackage(ctx, UpdateLocalPackageRequest{PluginInstanceID: initial.PluginInstanceID, ExpectedManagementRevision: initial.ManagementRevision, PackageReader: bytes.NewReader(data), PackageSize: int64(len(data)), Now: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err := platform.Close(); err != nil {
		t.Fatal(err)
	}
	platform, _, _ = newTestHostWithOptions(t, options)
	current, err := platform.getPluginRecord(ctx, initial.PluginInstanceID)
	if err != nil || current.Version != "1.0.1" || current.PackageHash != updated.PackageHash || len(current.VersionHistory) != 1 || current.VersionHistory[0].PackageHash != initial.PackageHash || !platform.pluginActionState(ctx, current).CanOpen {
		t.Fatalf("update lost after restart: %s %v", current.Version, err)
	}
	other, err := platform.getPluginRecord(ctx, sibling.PluginInstanceID)
	if err != nil || other.PackageHash != sibling.PackageHash || other.ManagementRevision != sibling.ManagementRevision {
		t.Fatalf("sibling changed after update: %v", err)
	}
}

func TestOpenDistributionMigrationKeepsInstalledPackageAssetsAcrossRestart(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	assetsPath := filepath.Join(t.TempDir(), "assets")
	assets, err := pluginpkg.NewFileAssetStore(assetsPath)
	if err != nil {
		t.Fatal(err)
	}
	options := testHostOptions{stateRoot: root, assets: assets}
	h, _, _ := newTestHostWithOptions(t, options)
	ctx := hostTestContext()
	record, err := ImportLocalPackageBytes(ctx, h, nextTestPluginInstanceID(t), buildVersionedLifecyclePackage(t, "1.0.0", "Retained"))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(root, "control.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	// Released asset stores retained only content entries; signature files were
	// never stored as executable assets. Keep the exact content digest and files.
	if _, err = db.Exec(`UPDATE plugin_records SET record_json=json_set(record_json,'$.trust_state','verified','$.signature_assessment',json('{"state":"verified"}'),'$.source_provenance.kind','local_generated')`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`DROP TABLE environment_storage_binding; UPDATE control_schema SET version=6 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		options.assets, err = pluginpkg.NewFileAssetStore(assetsPath)
		if err != nil {
			t.Fatal(err)
		}
		h, _, _ = newTestHostWithOptions(t, options)
		current, err := h.getPluginRecord(ctx, record.PluginInstanceID)
		if err != nil {
			t.Fatal(err)
		}
		if current.PackageHash != record.PackageHash || current.CanonicalManifest != record.CanonicalManifest {
			t.Fatal("migration rewrote package identity")
		}
		surface, err := h.OpenSurface(ctx, OpenSurfaceRequest{PluginInstanceID: current.PluginInstanceID, SurfaceID: "lifecycle.view", ExpectedManagementRevision: current.ManagementRevision})
		if err != nil || surface.SurfaceInstanceID == "" {
			t.Fatalf("retained package no longer opens: %+v %v", surface, err)
		}
		if err = h.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
