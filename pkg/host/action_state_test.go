package host

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/floegence/redevplugin/v3/internal/runtimeclient"
	"github.com/floegence/redevplugin/v3/pkg/capability"
	"github.com/floegence/redevplugin/v3/pkg/registry"
	"github.com/floegence/redevplugin/v3/pkg/runtimetarget"
)

func TestInventoryAndRecoveryAgreeOnManifestAdmission(t *testing.T) {
	platform, _, _ := newTestHost(t)
	ctx := hostTestContext()
	record := installAndEnablePlugin(t, platform, buildFixturePackage(t))
	for _, schema := range []string{"redevplugin.manifest.v9", "redevplugin.manifest.v11"} {
		record.Manifest.SchemaVersion = schema
		state := platform.pluginActionState(ctx, record)
		cause := platform.recoverEnabledRuntimeState(ctx, record)
		reason, action, _ := classifyRefreshFailure(cause)
		if registry.RunnablePluginRecord(record) || state.CanOpen || state.CanEnable || !state.CanDisable || !state.CanUninstall || state.BlockedReason != PluginActionBlockedIncompatible || state.RecoveryAction != "update" || !errors.Is(cause, ErrPluginRuntimeIncompatible) || reason != "manifest_incompatible" || action != "update" {
			t.Fatalf("%s: state=%+v cause=%v reason=%s action=%s", schema, state, cause, reason, action)
		}
	}
}

func TestInventoryUpdateCheckRequiresRetrievableSource(t *testing.T) {
	platform, _, _ := newTestHost(t)
	ctx := hostTestContext()
	record := installAndEnablePlugin(t, platform, buildFixturePackage(t))
	for _, source := range []struct {
		provenance registry.PackageSourceProvenance
		available  bool
	}{
		{record.PackageSourceProvenance, false},
		{registry.PackageSourceProvenance{Kind: registry.PackageSourcePackageUpload}, false},
		{registry.PackageSourceProvenance{Kind: registry.PackageSourcePackageURL}, false},
		{registry.PackageSourceProvenance{Kind: registry.PackageSourcePackageURL, SourceURL: "http://example.org/app.redevplugin"}, false},
		{registry.PackageSourceProvenance{Kind: registry.PackageSourceGitHubRepository, RepositoryURL: "https://example.org/example/apps", GitHubRepositoryID: "123"}, false},
		{registry.PackageSourceProvenance{Kind: registry.PackageSourceGitHubRepository, RepositoryURL: "https://github.com/example/apps", GitHubRepositoryID: "0"}, false},
		{registry.PackageSourceProvenance{Kind: registry.PackageSourcePackageURL, SourceURL: "https://example.org/app.redevplugin"}, true},
		{registry.PackageSourceProvenance{Kind: registry.PackageSourceGitHubRepository, RepositoryURL: "https://github.com/example/apps"}, false},
		{registry.PackageSourceProvenance{Kind: registry.PackageSourceGitHubRepository, RepositoryURL: "https://github.com/example/apps", GitHubRepositoryID: "123"}, true},
	} {
		record.PackageSourceProvenance = source.provenance
		state := platform.pluginActionState(ctx, record)
		_, err := installedUpdateSource(record)
		if state.CanCheckForUpdate != source.available || (err == nil) != source.available {
			t.Fatalf("source=%+v state=%+v error=%v", source.provenance, state, err)
		}
	}
}

type startupSurfaceSink struct {
	published chan SurfaceSnapshot
}

func (sink *startupSurfaceSink) PublishSurfaces(_ context.Context, snapshot SurfaceSnapshot) error {
	sink.published <- snapshot
	return nil
}

type blockingStartupRuntimeManager struct {
	*recordingRuntimeManager
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

type blockingStartupStartManager struct {
	*recordingRuntimeManager
	started       chan struct{}
	startCanceled chan struct{}
	published     <-chan SurfaceSnapshot
	once          sync.Once
}

type cancelingRecoveryRuntimeManager struct {
	*recordingRuntimeManager
	blockRecovery atomic.Bool
	started       chan struct{}
	startedOnce   sync.Once
}

func (manager *cancelingRecoveryRuntimeManager) BindPlugin(ctx context.Context, pluginInstanceID string) (runtimeclient.RuntimeBinding, error) {
	if manager.blockRecovery.Load() {
		manager.startedOnce.Do(func() { close(manager.started) })
		<-ctx.Done()
		return runtimeclient.RuntimeBinding{}, ctx.Err()
	}
	return manager.recordingRuntimeManager.BindPlugin(ctx, pluginInstanceID)
}

func (manager *blockingStartupStartManager) Start(ctx context.Context, target runtimetarget.Target) (runtimeclient.ManagerHealth, error) {
	select {
	case <-manager.published:
	default:
		return runtimeclient.ManagerHealth{}, errors.New("runtime start preceded startup inventory publication")
	}
	manager.once.Do(func() { close(manager.started) })
	<-ctx.Done()
	close(manager.startCanceled)
	return runtimeclient.ManagerHealth{}, ctx.Err()
}

func (manager *blockingStartupRuntimeManager) BindPlugin(ctx context.Context, pluginInstanceID string) (runtimeclient.RuntimeBinding, error) {
	manager.once.Do(func() { close(manager.started) })
	select {
	case <-manager.release:
	case <-ctx.Done():
		return runtimeclient.RuntimeBinding{}, ctx.Err()
	}
	return manager.recordingRuntimeManager.BindPlugin(ctx, pluginInstanceID)
}

func TestListPluginInventoryReturnsAuthoritativeActionState(t *testing.T) {
	h, _, _ := newTestHost(t)
	record := installAndEnablePlugin(t, h, buildFixturePackage(t))

	listed, err := h.ListPluginInventory(hostTestContext())
	if err != nil {
		t.Fatalf("ListPluginInventory() error = %v", err)
	}
	if len(listed) != 1 || listed[0].Plugin.PluginInstanceID != record.PluginInstanceID {
		t.Fatalf("ListPluginInventory() = %#v", listed)
	}
	want := PluginActionState{
		CanOpen:      true,
		CanDisable:   true,
		CanUninstall: true,
	}
	if !reflect.DeepEqual(listed[0].ActionState, want) {
		t.Fatalf("enabled action state = %#v, want %#v", listed[0].ActionState, want)
	}

	disabled, err := h.DisablePlugin(hostTestContext(), DisableRequest{
		PluginInstanceID:           record.PluginInstanceID,
		ExpectedManagementRevision: record.ManagementRevision,
	})
	if err != nil {
		t.Fatalf("DisablePlugin() error = %v", err)
	}
	listed, err = h.ListPluginInventory(hostTestContext())
	if err != nil {
		t.Fatalf("ListPluginInventory() after disable error = %v", err)
	}
	want = PluginActionState{
		CanEnable:     true,
		CanUninstall:  true,
		BlockedReason: PluginActionBlockedDisabled,
	}
	if len(listed) != 1 || listed[0].Plugin.ManagementRevision != disabled.ManagementRevision || !reflect.DeepEqual(listed[0].ActionState, want) {
		t.Fatalf("disabled inventory = %#v, want action %#v", listed, want)
	}
}

func TestListPluginInventoryDoesNotMergeRuntimeReadinessIntoEnabledState(t *testing.T) {
	runtime := newRecordingRuntimeManager()
	h, _, _ := newTestHostWithOptions(t, testHostOptions{
		runtimeManager: runtime,
	})
	record := installAndEnablePlugin(t, h, buildWorkerFixturePackage(t))
	runtime.healthErr = runtimeclient.ErrRuntimeNotReady

	listed, err := h.ListPluginInventory(hostTestContext())
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].Plugin.PluginInstanceID != record.PluginInstanceID {
		t.Fatalf("inventory = %#v", listed)
	}
	if state := listed[0].ActionState; !state.CanOpen || !state.CanDisable || state.BlockedReason != "" || state.RecoveryAction != "" {
		t.Fatalf("enabled inventory merged transient runtime readiness: %#v", state)
	}
}

func TestHostStartupPublishesInventoryBeforeBackgroundRuntimeRecovery(t *testing.T) {
	stateRoot := filepath.Join(t.TempDir(), "control-state")
	first, _, _ := newTestHostWithOptions(t, testHostOptions{
		stateRoot: stateRoot})
	installed := installAndEnablePlugin(t, first, buildWorkerFixturePackage(t))
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	runtime := &blockingStartupRuntimeManager{
		recordingRuntimeManager: newRecordingRuntimeManager(),
		started:                 make(chan struct{}),
		release:                 make(chan struct{}),
	}
	surfaces := &startupSurfaceSink{published: make(chan SurfaceSnapshot, 1)}
	second, _, _ := newTestHostWithOptions(t, testHostOptions{
		stateRoot: stateRoot, runtimeManager: runtime, surfaceCatalog: surfaces,
	})
	defer func() {
		close(runtime.release)
		_ = second
	}()

	select {
	case snapshot := <-surfaces.published:
		if snapshot.PluginInstanceID != installed.PluginInstanceID || len(snapshot.Surfaces) == 0 {
			t.Fatalf("startup surface snapshot = %#v", snapshot)
		}
	default:
		t.Fatal("Host.Open returned before publishing the persisted enabled inventory")
	}
	select {
	case <-runtime.started:
	case <-time.After(time.Second):
		t.Fatal("background runtime recovery did not start")
	}
}

func TestHostStartupPrewarmsPersistedWorkerArtifact(t *testing.T) {
	stateRoot := filepath.Join(t.TempDir(), "control-state")
	first, _, _ := newTestHostWithOptions(t, testHostOptions{
		stateRoot: stateRoot})
	installed := installAndEnablePlugin(t, first, buildWorkerFixturePackage(t))
	record, err := first.getPluginRecord(hostTestContext(), installed.PluginInstanceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	runtime := newRecordingRuntimeManager()
	runtime.prewarmStarted = make(chan runtimeclient.PrewarmWorkerRequest, 1)
	second, _, _ := newTestHostWithOptions(t, testHostOptions{
		stateRoot: stateRoot, runtimeManager: runtime,
	})
	defer func() { _ = second }()

	select {
	case request := <-runtime.prewarmStarted:
		entry, ok := packageEntryByPath(record.PackageEntries, "workers/echo.wasm")
		if !ok {
			t.Fatal("worker artifact metadata is missing from persisted record")
		}
		if request.PluginInstanceID != installed.PluginInstanceID || request.WorkerID != "echo_worker" ||
			request.Artifact.PackageHash != record.PackageHash || request.Artifact.Artifact != "workers/echo.wasm" ||
			request.Artifact.ArtifactSHA256 != entry.SHA256 {
			t.Fatalf("startup prewarm request = %#v", request)
		}
	case <-time.After(time.Second):
		t.Fatal("startup recovery did not prewarm the persisted worker artifact")
	}
}

func TestHostStartupStartsUnreadyRuntimeAfterInventoryAndCloseCancelsRecovery(t *testing.T) {
	stateRoot := filepath.Join(t.TempDir(), "control-state")
	first, _, _ := newTestHostWithOptions(t, testHostOptions{
		stateRoot: stateRoot})
	installAndEnablePlugin(t, first, buildWorkerFixturePackage(t))
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	surfaces := &startupSurfaceSink{published: make(chan SurfaceSnapshot, 1)}
	runtime := &blockingStartupStartManager{
		recordingRuntimeManager: newRecordingRuntimeManager(),
		started:                 make(chan struct{}),
		startCanceled:           make(chan struct{}),
		published:               surfaces.published,
	}
	runtime.health.Ready = false
	second, _, _ := newTestHostWithOptions(t, testHostOptions{
		stateRoot: stateRoot, runtimeManager: runtime, surfaceCatalog: surfaces,
	})

	select {
	case <-runtime.started:
	case <-time.After(time.Second):
		t.Fatal("background runtime start did not begin")
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runtime.startCanceled:
	case <-time.After(time.Second):
		t.Fatal("Host.Close did not cancel and await background runtime startup")
	}
}

func TestListPluginInventoryBlocksOpenWhenRequiredGrantIsMissing(t *testing.T) {
	h, _, _ := newTestHostWithOptions(t, testHostOptions{
		capabilityID:      "example.capability.echo",
		capabilityAdapter: &recordingCapabilityAdapter{result: capability.Result{Data: map[string]any{"ok": true}}},
	})
	record := installAndEnablePlugin(t, h, buildRPCFixturePackage(t))

	listed, err := h.ListPluginInventory(hostTestContext())
	if err != nil {
		t.Fatalf("ListPluginInventory() error = %v", err)
	}
	if len(listed) != 1 || listed[0].Plugin.PluginInstanceID != record.PluginInstanceID {
		t.Fatalf("ListPluginInventory() = %#v", listed)
	}
	if state := listed[0].ActionState; state.CanOpen || state.BlockedReason != PluginActionBlockedPermission {
		t.Fatalf("action state without required grant = %#v, want permission_required", state)
	}
}

func TestListPluginInventoryBlocksOpenWhenSecurityPolicyDeniesMethod(t *testing.T) {
	h, _, _ := newTestHostWithOptions(t, testHostOptions{
		capabilityID:      "example.capability.echo",
		capabilityAdapter: &recordingCapabilityAdapter{result: capability.Result{Data: map[string]any{"ok": true}}},
	})
	record := installAndEnablePlugin(t, h, buildRPCFixturePackage(t))
	grantDeclaredPermissions(t, h, record)
	revisions := mustAuthorizationRevisions(t, h, record.PluginInstanceID)
	if _, err := h.PutSecurityPolicy(hostTestContext(), PutSecurityPolicyRequest{
		PluginInstanceID:           record.PluginInstanceID,
		ExpectedPolicyRevision:     revisions.PolicyRevision,
		ExpectedManagementRevision: revisions.ManagementRevision,
		ExpectedRevokeEpoch:        revisions.RevokeEpoch,
		DeniedMethods:              []string{"echo.ping"},
	}); err != nil {
		t.Fatalf("PutSecurityPolicy() error = %v", err)
	}

	listed, err := h.ListPluginInventory(hostTestContext())
	if err != nil {
		t.Fatalf("ListPluginInventory() error = %v", err)
	}
	if len(listed) != 1 || listed[0].Plugin.PluginInstanceID != record.PluginInstanceID {
		t.Fatalf("ListPluginInventory() = %#v", listed)
	}
	if state := listed[0].ActionState; state.CanOpen || state.BlockedReason != PluginActionBlockedPolicy {
		t.Fatalf("action state with denied method = %#v, want policy_restricted", state)
	}
}

func TestRecoverEnabledIsIdempotentAndDoesNotRepublishStartupInventory(t *testing.T) {
	h, surfaces, _ := newTestHost(t)
	record := installAndEnablePlugin(t, h, buildFixturePackage(t))
	surfaces.snapshots = nil

	first, err := h.RecoverEnabled(hostTestContext())
	if err != nil {
		t.Fatalf("RecoverEnabled() error = %v", err)
	}
	if !first.Complete || first.Revision != 1 || len(first.Results) != 1 ||
		first.Results[0].PluginInstanceID != record.PluginInstanceID ||
		first.Results[0].Status != PluginRecoveryReady {
		t.Fatalf("first recovery snapshot = %#v", first)
	}
	if len(surfaces.snapshots) != 0 {
		t.Fatalf("runtime recovery republished startup surfaces: %d", len(surfaces.snapshots))
	}

	second, err := h.RecoverEnabled(hostTestContext())
	if err != nil {
		t.Fatalf("second RecoverEnabled() error = %v", err)
	}
	if !reflect.DeepEqual(second, first) {
		t.Fatalf("second recovery snapshot = %#v, want %#v", second, first)
	}
	if len(surfaces.snapshots) != 0 {
		t.Fatalf("idempotent recovery republished surfaces: %d", len(surfaces.snapshots))
	}
}

func TestRecoverEnabledDoesNotCacheCanceledAttempt(t *testing.T) {
	runtime := &cancelingRecoveryRuntimeManager{
		recordingRuntimeManager: newRecordingRuntimeManager(),
		started:                 make(chan struct{}),
	}
	h, _, _ := newTestHostWithOptions(t, testHostOptions{
		runtimeManager: runtime,
	})
	defer h.Close()
	installed := installAndEnablePlugin(t, h, buildWorkerFixturePackage(t))
	runtime.blockRecovery.Store(true)

	ctx, cancel := context.WithCancel(hostTestContext())
	resultCh := make(chan struct {
		snapshot RecoverySnapshot
		err      error
	}, 1)
	go func() {
		snapshot, err := h.RecoverEnabled(ctx)
		resultCh <- struct {
			snapshot RecoverySnapshot
			err      error
		}{snapshot: snapshot, err: err}
	}()
	select {
	case <-runtime.started:
		cancel()
	case <-time.After(time.Second):
		t.Fatal("canceled recovery did not start")
	}
	result := <-resultCh
	if !errors.Is(result.err, context.Canceled) {
		t.Fatalf("canceled recovery error = %v, want context.Canceled", result.err)
	}
	if result.snapshot.Results != nil {
		t.Fatalf("canceled recovery returned a snapshot: %#v", result.snapshot)
	}

	runtime.blockRecovery.Store(false)
	recovered, err := h.RecoverEnabled(hostTestContext())
	if err != nil {
		t.Fatalf("retry after canceled recovery error = %v", err)
	}
	if !recovered.Complete || len(recovered.Results) != 1 || recovered.Results[0].PluginInstanceID != installed.PluginInstanceID || recovered.Results[0].Status != PluginRecoveryReady {
		t.Fatalf("retry after canceled recovery = %#v", recovered)
	}
}

func TestRetryPluginRecoveryRejectsDisabledPluginWithoutChangingStoredObservation(t *testing.T) {
	h, _, _ := newTestHost(t)
	record := installAndEnablePlugin(t, h, buildFixturePackage(t))

	first, err := h.RecoverEnabled(hostTestContext())
	if err != nil {
		t.Fatalf("RecoverEnabled() error = %v", err)
	}
	disabled, err := h.DisablePlugin(hostTestContext(), DisableRequest{
		PluginInstanceID:           record.PluginInstanceID,
		ExpectedManagementRevision: record.ManagementRevision,
	})
	if err != nil {
		t.Fatalf("DisablePlugin() error = %v", err)
	}
	if _, err := h.RetryPluginRecovery(hostTestContext(), disabled.PluginInstanceID); !errors.Is(err, ErrPluginRecoveryNotEnabled) {
		t.Fatalf("RetryPluginRecovery() error = %v, want ErrPluginRecoveryNotEnabled", err)
	}
	after, err := h.RecoverEnabled(hostTestContext())
	if err != nil {
		t.Fatalf("RecoverEnabled() after rejected retry error = %v", err)
	}
	if len(after.Results) != 0 || !after.Complete {
		t.Fatalf("disabled plugin kept current recovery observation: %#v", after)
	}
	if !reflect.DeepEqual(*h.recoverySnapshot, first) {
		t.Fatal("rejected retry changed stored startup observation")
	}
}

// A catalog instance ID can be reused by reinstall; a startup result belongs to
// the installation it examined, not every future installation with that ID.
func TestRecoverEnabledDoesNotCarryFailureAcrossReinstall(t *testing.T) {
	manager := newRecordingRuntimeManager()
	h, _, _ := newTestHostWithOptions(t, testHostOptions{runtimeManager: manager})
	ctx := hostTestContext()
	packageBytes := buildWorkerFixturePackage(t)
	record := installAndEnablePlugin(t, h, packageBytes)
	sibling := installAndEnablePlugin(t, h, buildFixturePackage(t))
	manager.bindErr = errors.New("temporary runtime binding failure")
	first, err := h.RecoverEnabled(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first.Complete || len(first.Results) != 2 {
		t.Fatalf("failed recovery: %#v", first)
	}
	failed := first.Results[0]
	if failed.PluginInstanceID != record.PluginInstanceID || failed.Status != PluginRecoveryFailed || !failed.matches(record) {
		t.Fatalf("wrong failure identity: %#v", failed)
	}
	manager.bindErr = nil
	if _, err := h.UninstallPlugin(ctx, UninstallRequest{PluginInstanceID: record.PluginInstanceID, DeleteData: true, ExpectedManagementRevision: record.ManagementRevision}); err != nil {
		t.Fatal(err)
	}
	replacement, err := ImportLocalPackageBytes(ctx, h, record.PluginInstanceID, packageBytes)
	if err != nil {
		t.Fatal(err)
	}
	if replacement.ActiveFingerprint != record.ActiveFingerprint || replacement.InstalledAt.Equal(record.InstalledAt) {
		t.Fatal("fixture must reinstall identical bytes with a new installation identity")
	}
	snapshot, err := h.RecoverEnabled(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Results) != 1 || !snapshot.Complete || snapshot.Results[0].PluginInstanceID != sibling.PluginInstanceID {
		t.Fatalf("old recovery attached to reinstallation or affected sibling: %#v", snapshot)
	}
	retried, err := h.RetryPluginRecovery(ctx, record.PluginInstanceID)
	if err != nil {
		t.Fatal(err)
	}
	if retried.Status != PluginRecoveryReady || !retried.matches(replacement) {
		t.Fatalf("retry did not bind current installation: %#v", retried)
	}
}

func TestRecoveryIdentityRejectsReplacementAndManagementChanges(t *testing.T) {
	h, _, _ := newTestHost(t)
	record := installAndEnablePlugin(t, h, buildFixturePackage(t))
	result := recoveryResultForRecord(record)
	for _, field := range []string{"instance", "fingerprint", "installed", "revision", "disabled", "deleted"} {
		t.Run(field, func(t *testing.T) {
			changed := record
			switch field {
			case "instance":
				changed.PluginInstanceID += "_other"
			case "fingerprint":
				changed.ActiveFingerprint += "_other"
			case "installed":
				changed.InstalledAt = changed.InstalledAt.Add(time.Second)
			case "revision":
				changed.ManagementRevision++
			case "disabled":
				changed.EnableState = "disabled_by_user"
			case "deleted":
				now := time.Now()
				changed.DeletedAt = &now
			}
			if result.matches(changed) {
				t.Fatal("stale observation matched current record")
			}
		})
	}
}
