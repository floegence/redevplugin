package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/floegence/redevplugin/v3/internal/controlstore"
	"github.com/floegence/redevplugin/v3/pkg/sessionctx"
)

var ErrEnvironmentStorageConflict = controlstore.ErrEnvironmentStorageConflict

type EnvironmentStorageBinding struct {
	EnvironmentID string
	OwnerEnvHash  string
}

type EnvironmentStorageInventory struct {
	SchemaVersion int
	Binding       *EnvironmentStorageBinding
	Partitions    []string
}

func InspectEnvironmentStorage(ctx context.Context, stateRoot string) (inventory EnvironmentStorageInventory, err error) {
	if ctx == nil {
		return inventory, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return inventory, err
	}
	lock, err := acquireEnvironmentRootLock(stateRoot, false)
	if errors.Is(err, os.ErrNotExist) {
		return inventory, nil
	}
	if err != nil {
		return inventory, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	control := environmentResetPaths[EnvironmentResetHostControl]
	if err := validateEnvironmentResetEntries(stateRoot, []EnvironmentResetOwnershipEntry{{Kind: EnvironmentResetHostControl, RelativePath: control}}); err != nil {
		return inventory, err
	}
	path := filepath.Join(stateRoot, control)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return inventory, nil
	} else if err != nil {
		return inventory, err
	}
	stored, err := controlstore.InspectEnvironmentStorage(ctx, path)
	if err != nil {
		return inventory, err
	}
	inventory.SchemaVersion, inventory.Partitions = stored.SchemaVersion, stored.Partitions
	if stored.EnvironmentID != "" {
		inventory.Binding = &EnvironmentStorageBinding{EnvironmentID: stored.EnvironmentID, OwnerEnvHash: stored.OwnerEnvHash}
	}
	return inventory, nil
}

func BindEnvironmentStorage(ctx context.Context, stateRoot string, request EnvironmentStorageBinding) (binding EnvironmentStorageBinding, err error) {
	if ctx == nil {
		return binding, errors.New("context is required")
	}
	if err := ctx.Err(); err != nil {
		return binding, err
	}
	if err := request.validate(); err != nil {
		return binding, err
	}
	lock, err := acquireEnvironmentRootLock(stateRoot, true)
	if err != nil {
		return binding, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if err := validateEnvironmentResetEntries(stateRoot, []EnvironmentResetOwnershipEntry{{Kind: EnvironmentResetHostControl, RelativePath: environmentResetPaths[EnvironmentResetHostControl]}}); err != nil {
		return binding, err
	}
	control, err := controlstore.Open(ctx, controlstore.Config{Path: filepath.Join(stateRoot, environmentResetPaths[EnvironmentResetHostControl])})
	if err != nil {
		return binding, err
	}
	defer func() { err = errors.Join(err, control.Close()) }()
	if err := control.BindEnvironmentStorage(ctx, request.EnvironmentID, request.OwnerEnvHash); err != nil {
		return binding, err
	}
	return request, nil
}

func (binding EnvironmentStorageBinding) validate() error {
	for _, id := range []string{binding.EnvironmentID, binding.OwnerEnvHash} {
		if !(sessionctx.ResourceScope{Kind: sessionctx.ScopeEnvironment, OwnerEnvHash: id}).Valid() {
			return fmt.Errorf("invalid environment storage identity: %w", sessionctx.ErrInvalidResourceScope)
		}
	}
	return nil
}
