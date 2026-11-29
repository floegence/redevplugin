package host

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/floegence/redevplugin/v3/pkg/sessionctx"
)

func TestEnvironmentStorageBindingSurvivesReopenAndRejectsReassignment(t *testing.T) {
	root := filepath.Join(t.TempDir(), "host")
	ctx := t.Context()
	request := EnvironmentStorageBinding{EnvironmentID: "runtime-a", OwnerEnvHash: "legacy-local"}
	preview, err := InspectEnvironmentStorage(ctx, root)
	if err != nil || preview.SchemaVersion != 0 || preview.Binding != nil {
		t.Fatalf("new root inventory: %+v, %v", preview, err)
	}
	for range 2 {
		got, err := BindEnvironmentStorage(ctx, root, request)
		if err != nil || got != request {
			t.Fatalf("reopen: got %+v, %v", got, err)
		}
	}
	for _, conflict := range []EnvironmentStorageBinding{
		{EnvironmentID: "runtime-b", OwnerEnvHash: request.OwnerEnvHash},
		{EnvironmentID: request.EnvironmentID, OwnerEnvHash: "another-partition"},
	} {
		if _, err := BindEnvironmentStorage(ctx, root, conflict); !errors.Is(err, ErrEnvironmentStorageConflict) {
			t.Fatalf("conflict %+v: %v", conflict, err)
		}
	}
	preview, err = InspectEnvironmentStorage(ctx, root)
	if err != nil || preview.Binding == nil || *preview.Binding != request {
		t.Fatalf("bound root inventory: %+v, %v", preview, err)
	}
	config := modularTestConfig(t)
	config.StateRoot = root
	if opened, err := Open(hostTestContext(), config); !errors.Is(err, ErrEnvironmentStorageConflict) {
		if opened != nil {
			opened.Close()
		}
		t.Fatalf("missing binding: %v", err)
	}
	config.StorageBinding = &request
	if opened, err := Open(hostTestContext(), config); opened != nil || !errors.Is(err, ErrActionDenied) {
		t.Fatalf("foreign startup session: %v", err)
	}
	active, err := Open(hostTestContextWith("session", "user", request.OwnerEnvHash, "channel"), config)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	if _, err := InspectEnvironmentStorage(ctx, root); !errors.Is(err, ErrEnvironmentResetBlocked) {
		t.Fatalf("live inventory: %v", err)
	}
	other := sessionctx.WithContext(ctx, sessionctx.Context{OwnerSessionHash: "session", SessionChannelIDHash: "channel", OwnerEnvHash: "another", OwnerUserHash: "user"})
	if _, err := active.ListPluginInventory(other); !errors.Is(err, ErrActionDenied) {
		t.Fatalf("foreign inventory: %v", err)
	}
	if _, err := BindEnvironmentStorage(ctx, root, request); !errors.Is(err, ErrEnvironmentResetBlocked) {
		t.Fatalf("live owner: %v", err)
	}
}
