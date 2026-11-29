package controlstore

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/floegence/redevplugin/v3/pkg/permissions"
	"github.com/floegence/redevplugin/v3/pkg/plugindata"
	"github.com/floegence/redevplugin/v3/pkg/sessionctx"
)

func TestEnvironmentStorageAdoptsReleasedPartitionWithoutReassigningUserData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.sqlite")
	ctx := pluginDataCatalogContext("local", "user-a")
	store, err := Open(ctx, Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.db.Exec(`DROP TABLE environment_storage_binding; UPDATE control_schema SET version=8`); err != nil {
		t.Fatal(err)
	}
	record, binding, shape := freshPluginDataCatalogInstall(t, "local", "instance")
	now := time.Now().UTC()
	grant, err := permissions.NewGrant(permissions.GrantRequest{PluginInstanceID: "instance", PermissionID: "documents.read", GrantedBy: "user-a", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	installed, err := store.InstallCommit(ctx, record, nil, binding, shape, now, grant)
	if err != nil {
		t.Fatal(err)
	}
	object := plugindata.Object{PluginInstanceID: "instance", ObjectID: "obj_private", ContentHash: strings.Repeat("a", 64), ShapeHash: strings.Repeat("b", 64), SizeBytes: 1, CreatedAt: now}
	if err := store.CreateObject(ctx, sessionctx.ScopeUser, object); err != nil {
		t.Fatal(err)
	}
	var beforeGrant string
	if err := store.db.QueryRow(`SELECT grant_json FROM permission_grants`).Scan(&beforeGrant); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := InspectEnvironmentStorage(ctx, path)
	if err != nil || before.SchemaVersion != 8 || before.EnvironmentID != "" || len(before.Partitions) != 1 || before.Partitions[0] != "local" {
		t.Fatalf("legacy inventory: %+v, %v", before, err)
	}
	for range 2 {
		store, err = Open(ctx, Config{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if err := store.BindEnvironmentStorage(ctx, "runtime", "wrong"); !errors.Is(err, ErrEnvironmentStorageConflict) {
			t.Fatalf("foreign partition: %v", err)
		}
		if err := store.BindEnvironmentStorage(ctx, "runtime", "local"); err != nil {
			t.Fatal(err)
		}
		got, err := store.Registry().GetPlugin(ctx, "local", "instance")
		if err != nil || got.ActiveFingerprint != installed.ActiveFingerprint || got.EnableState != installed.EnableState || got.ManagementRevision != installed.ManagementRevision {
			t.Fatalf("installation changed: %v", err)
		}
		if got, ok, err := store.GetBinding(ctx, "instance"); err != nil || !ok || got != binding {
			t.Fatalf("data binding changed: %v", err)
		}
		if got, found, err := store.GetObject(ctx, sessionctx.ScopeUser, "instance", "obj_private"); err != nil || !found || got.ContentHash != object.ContentHash {
			t.Fatalf("owner lost object: %v", err)
		}
		if _, found, err := store.GetObject(pluginDataCatalogContext("local", "user-b"), sessionctx.ScopeUser, "instance", "obj_private"); err != nil || found {
			t.Fatalf("private object crossed owner: %v", err)
		}
		var afterGrant string
		if err := store.db.QueryRow(`SELECT grant_json FROM permission_grants`).Scan(&afterGrant); err != nil || afterGrant != beforeGrant {
			t.Fatalf("grant changed: %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMixedEnvironmentStorageKeepsBothOriginalInstallations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.sqlite")
	store, err := Open(t.Context(), Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, owner := range []string{"local", "cloud"} {
		record, binding, shape := freshPluginDataCatalogInstall(t, owner, "instance")
		if _, err := store.InstallCommit(pluginDataCatalogContext(owner, "user"), record, nil, binding, shape, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	preview, err := InspectEnvironmentStorage(t.Context(), path)
	if err != nil || len(preview.Partitions) != 2 || preview.Partitions[0] != "cloud" || preview.Partitions[1] != "local" {
		t.Fatalf("mixed preview: %+v, %v", preview, err)
	}
	if err := store.BindEnvironmentStorage(t.Context(), "runtime", "local"); !errors.Is(err, ErrEnvironmentStorageConflict) {
		t.Fatalf("ambiguous adoption: %v", err)
	}
	for _, owner := range preview.Partitions {
		records, err := store.Registry().ListPlugins(t.Context(), owner)
		if err != nil || len(records) != 1 || records[0].PluginInstanceID != "instance" {
			t.Fatalf("partition %q after conflict: %+v, %v", owner, records, err)
		}
	}
}
