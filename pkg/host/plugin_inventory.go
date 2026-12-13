package host

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/floegence/redevplugin/v3/pkg/manifest"
	"github.com/floegence/redevplugin/v3/pkg/permissions"
	"github.com/floegence/redevplugin/v3/pkg/registry"
	"github.com/floegence/redevplugin/v3/pkg/security"
	"github.com/floegence/redevplugin/v3/pkg/sessionctx"
)

// PluginActionBlockedReason is the closed set of reasons an installed plugin
// cannot be opened. The Host computes this once from authoritative state.
type PluginActionBlockedReason string

const (
	PluginActionBlockedDisabled           PluginActionBlockedReason = "disabled"
	PluginActionBlockedPermission         PluginActionBlockedReason = "permission_required"
	PluginActionBlockedPolicy             PluginActionBlockedReason = "policy_restricted"
	PluginActionBlockedPackageInvalid     PluginActionBlockedReason = "package_invalid"
	PluginActionBlockedRuntimeUnavailable PluginActionBlockedReason = "runtime_unavailable"
	PluginActionBlockedIncompatible       PluginActionBlockedReason = "incompatible"
)

// PluginActionState is the only Host-owned action projection consumed by host
// products. UI clients may present it, but must not recompute it.
type PluginActionState struct {
	Surfaces           []PluginSurfaceActionState `json:"surfaces,omitempty"`
	CanOpen            bool                       `json:"can_open"`
	CanEnable          bool                       `json:"can_enable"`
	CanDisable         bool                       `json:"can_disable"`
	CanUninstall       bool                       `json:"can_uninstall"`
	CanCheckForUpdate  bool                       `json:"can_check_for_update"`
	BlockedReason      PluginActionBlockedReason  `json:"blocked_reason,omitempty"`
	MissingPermissions []string                   `json:"missing_permissions,omitempty"`
	RecoveryAction     string                     `json:"recovery_action,omitempty"`
}

// PluginSurfaceActionState projects startup requirements, not a method allowlist.
// Every invocation still authorizes the exact method independently.
type PluginSurfaceActionState struct {
	SurfaceID          string                    `json:"surface_id"`
	CanOpen            bool                      `json:"can_open"`
	BlockedReason      PluginActionBlockedReason `json:"blocked_reason,omitempty"`
	MissingPermissions []string                  `json:"missing_permissions,omitempty"`
}

type PluginInventoryRecord struct {
	Plugin             registry.PluginRecord     `json:"plugin"`
	ActionState        PluginActionState         `json:"action_state"`
	BackgroundInterval *BackgroundIntervalStatus `json:"background_interval,omitempty"`
}

const (
	PluginRecoveryReady  = "ready"
	PluginRecoveryFailed = "failed"
)

type RecoverySnapshot struct {
	Revision int64                  `json:"revision"`
	Complete bool                   `json:"complete"`
	Results  []PluginRecoveryResult `json:"results"`
}

// PluginRecoveryResult is an observation of one exact installed revision.
// It never grants readiness or execution authority to a replacement record.
type PluginRecoveryResult struct {
	ActiveFingerprint  string    `json:"active_fingerprint"`
	InstalledAt        time.Time `json:"installed_at"`
	ManagementRevision uint64    `json:"management_revision"`
	PluginInstanceID   string    `json:"plugin_instance_id"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason,omitempty"`
	Action             string    `json:"action,omitempty"`
}

func recoveryResultForRecord(record registry.PluginRecord) PluginRecoveryResult {
	return PluginRecoveryResult{PluginInstanceID: record.PluginInstanceID,
		ActiveFingerprint: record.ActiveFingerprint, InstalledAt: record.InstalledAt,
		ManagementRevision: record.ManagementRevision}
}

func (result PluginRecoveryResult) matches(record registry.PluginRecord) bool {
	return record.EnableState == registry.EnableEnabled && record.DeletedAt == nil &&
		result.PluginInstanceID == record.PluginInstanceID && result.ActiveFingerprint == record.ActiveFingerprint &&
		result.InstalledAt.Equal(record.InstalledAt) && result.ManagementRevision == record.ManagementRevision
}

// A cached startup observation never reruns recovery or promotes a replacement
// installation to ready. Superseded observations simply cease to describe it.
func (h *Host) currentRecoverySnapshot(ctx context.Context, snapshot RecoverySnapshot) (RecoverySnapshot, error) {
	records, err := h.listPluginRecords(ctx)
	if err != nil {
		return RecoverySnapshot{}, err
	}
	byID := make(map[string]registry.PluginRecord, len(records))
	for _, record := range records {
		byID[record.PluginInstanceID] = record
	}
	current := RecoverySnapshot{Revision: snapshot.Revision, Complete: true, Results: []PluginRecoveryResult{}}
	for _, result := range snapshot.Results {
		record, ok := byID[result.PluginInstanceID]
		if !ok || !result.matches(record) {
			continue
		}
		current.Results = append(current.Results, result)
		if result.Status != PluginRecoveryReady {
			current.Complete = false
		}
	}
	return current, nil
}

func cloneRecoverySnapshot(value RecoverySnapshot) RecoverySnapshot {
	results := make([]PluginRecoveryResult, len(value.Results))
	copy(results, value.Results)
	value.Results = results
	return value
}

func (h *Host) ListPluginInventory(ctx context.Context) ([]PluginInventoryRecord, error) {
	records, err := h.ListPlugins(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]PluginInventoryRecord, len(records))
	session, err := h.requireUserSession(ctx)
	if err != nil {
		return nil, err
	}
	plans, err := h.controlStore.OwnerIntervalPlans(ctx, session.OwnerEnvHash)
	if err != nil {
		return nil, err
	}
	for index, record := range records {
		result[index] = PluginInventoryRecord{Plugin: record, ActionState: h.pluginActionState(ctx, record), BackgroundInterval: h.intervalStatus(record, plans)}
	}
	return result, nil
}

func (h *Host) publishStartupInventory(ctx context.Context) (bool, error) {
	if _, ok := sessionctx.FromContext(ctx); !ok {
		return false, nil
	}
	records, err := h.listPluginRecords(ctx)
	if err != nil {
		return false, err
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].PluginInstanceID < records[j].PluginInstanceID
	})
	hasEnabled := false
	for _, record := range records {
		if record.EnableState == registry.EnableEnabled && registry.RunnablePluginRecord(record) {
			hasEnabled = true
			if err := h.publishEnabledSurfaces(ctx, record); err != nil {
				return false, err
			}
		}
	}
	return hasEnabled, nil
}

func (h *Host) pluginActionState(ctx context.Context, record registry.PluginRecord) PluginActionState {
	admission := registry.ValidateRunnablePluginRecord(record)
	state := pluginActionStateWithAuthorization(record, admission, func() error { return h.pluginAuthorizationError(ctx, record) })
	scoped := false
	for _, surface := range record.Manifest.Surfaces {
		scoped = scoped || surface.RequiredMethods != nil
	}
	if !scoped {
		return state
	}
	state.Surfaces = make([]PluginSurfaceActionState, 0, len(record.Manifest.Surfaces))
	canOpen := false
	for _, surface := range record.Manifest.Surfaces {
		surfaceState := pluginActionStateWithAuthorization(record, admission, func() error { return h.surfaceAuthorizationError(ctx, record, surface) })
		state.Surfaces = append(state.Surfaces, PluginSurfaceActionState{SurfaceID: surface.SurfaceID, CanOpen: surfaceState.CanOpen, BlockedReason: surfaceState.BlockedReason, MissingPermissions: surfaceState.MissingPermissions})
		canOpen = canOpen || surfaceState.CanOpen
	}
	state.CanOpen = canOpen
	if canOpen {
		state.BlockedReason = ""
		state.RecoveryAction = ""
		state.MissingPermissions = nil
	}
	return state
}

func pluginActionStateWithAuthorization(record registry.PluginRecord, admission error, authorize func() error) PluginActionState {
	state := PluginActionState{CanUninstall: true}
	if record.DeletedAt != nil {
		state.CanUninstall = false
		state.BlockedReason = PluginActionBlockedPackageInvalid
		return state
	}
	state.CanCheckForUpdate = retrievableUpdateSource(record.PackageSourceProvenance)
	switch {
	case errors.Is(admission, registry.ErrInvalidPackageSource):
		state.BlockedReason = PluginActionBlockedPackageInvalid
		state.RecoveryAction = "update"
		state.CanCheckForUpdate = false
	case errors.Is(admission, security.ErrPolicyDenied):
		state.BlockedReason = PluginActionBlockedPolicy
	case admission != nil:
		state.BlockedReason = PluginActionBlockedIncompatible
		state.RecoveryAction = "update"
	}
	if state.BlockedReason == "" && record.EnableState == registry.EnableEnabled {
		err := authorize()
		state.BlockedReason = authorizationBlockedReason(err)
		var missing *missingPermissionGrantsError
		if errors.As(err, &missing) {
			state.MissingPermissions = append([]string(nil), missing.permissions...)
		}
	}
	if state.BlockedReason == "" && record.EnableState == registry.EnableEnabled {
		state.CanOpen = true
		state.CanDisable = true
		return state
	}
	if record.EnableState == registry.EnableEnabled {
		state.CanDisable = true
	} else {
		if state.BlockedReason == "" {
			state.BlockedReason = PluginActionBlockedDisabled
		}
		state.CanEnable = record.EnableState == registry.EnableDisabledByUser && state.BlockedReason == PluginActionBlockedDisabled
	}
	if state.BlockedReason == PluginActionBlockedRuntimeUnavailable {
		state.RecoveryAction = "retry"
	}
	return state
}

func authorizationBlockedReason(err error) PluginActionBlockedReason {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, permissions.ErrPermissionDenied):
		return PluginActionBlockedPermission
	case errors.Is(err, security.ErrPolicyDenied):
		return PluginActionBlockedPolicy
	default:
		return PluginActionBlockedIncompatible
	}
}

func (h *Host) pluginAuthorizationError(ctx context.Context, record registry.PluginRecord) error {
	requirements, err := h.resolvePluginPermissionRequirements(record)
	if err != nil {
		return err
	}
	return h.authorizePermissionRequirements(ctx, record, requirements)
}

func (h *Host) surfaceAuthorizationError(ctx context.Context, record registry.PluginRecord, surface manifest.SurfaceSpec) error {
	if surface.RequiredMethods == nil {
		return h.pluginAuthorizationError(ctx, record)
	}
	requirements := pluginPermissionRequirementProjection{}
	for _, name := range surface.RequiredMethods {
		method, ok := manifestMethod(record.Manifest, name)
		if !ok {
			return fmt.Errorf("surface required method %q is not declared", name)
		}
		required, err := h.requiredPermissionsForMethod(record, method)
		if err != nil {
			return err
		}
		requirements.methods = append(requirements.methods, pluginMethodRequirement{method: name, permissions: required})
		requirements.requiredPermissions = append(requirements.requiredPermissions, required...)
	}
	requirements.requiredPermissions = normalizeStringSet(requirements.requiredPermissions)
	return h.authorizePermissionRequirements(ctx, record, requirements)
}

func (h *Host) authorizePermissionRequirements(ctx context.Context, record registry.PluginRecord, requirements pluginPermissionRequirementProjection) error {
	if len(requirements.methods) == 0 {
		return nil
	}
	snapshot, err := h.getAuthorizationSnapshot(ctx, record.PluginInstanceID)
	if err != nil {
		return err
	}
	// A policy denial cannot be repaired by consent. Evaluate it before grants
	// so inventory never invites users to grant an already prohibited action.
	for _, method := range requirements.methods {
		evaluation, err := security.Evaluate(snapshot.Policy, security.EvaluatePolicyRequest{
			PluginInstanceID:    record.PluginInstanceID,
			Method:              method.method,
			RequiredPermissions: method.permissions,
		})
		if err != nil || !evaluation.Allowed {
			if err != nil {
				return err
			}
			return fmt.Errorf("%w: method %q", security.ErrPolicyDenied, method.method)
		}
	}
	granted, missing, err := h.checkAccess(snapshot, requirements.requiredPermissions)
	if err != nil {
		return err
	}
	if !granted {
		return &missingPermissionGrantsError{permissions: missing}
	}
	return nil
}

// The same admission result supplies inventory evidence and the OpenSurface
// error classification. Permission IDs are never recovered from error text.
type missingPermissionGrantsError struct{ permissions []string }

func (e *missingPermissionGrantsError) Error() string {
	return fmt.Sprintf("%s: %s", permissions.ErrPermissionDenied, strings.Join(e.permissions, ", "))
}
func (e *missingPermissionGrantsError) Unwrap() error { return permissions.ErrPermissionDenied }

// RecoverEnabled reconciles enabled plugin runtime state once per Host startup
// revision. Repeated calls project that observation onto the current inventory
// without repeating recovery for new or changed installations.
func (h *Host) RecoverEnabled(ctx context.Context) (RecoverySnapshot, error) {
	if _, err := h.authorizeManagement(ctx, ManagementActionRecoverEnabledPlugins, authorizationCollectionTarget(ResourceRuntime)); err != nil {
		return RecoverySnapshot{}, err
	}
	return h.recoverEnabled(ctx)
}

func (h *Host) recoverEnabled(ctx context.Context) (RecoverySnapshot, error) {
	h.recoveryMu.Lock()
	defer h.recoveryMu.Unlock()
	if h.recoverySnapshot != nil {
		return h.currentRecoverySnapshot(ctx, *h.recoverySnapshot)
	}
	results, err := h.refreshEnabledPlugins(ctx)
	if err != nil {
		return RecoverySnapshot{}, err
	}
	if err := ctx.Err(); err != nil {
		return RecoverySnapshot{}, err
	}
	snapshot := RecoverySnapshot{Revision: h.recoveryRevision, Complete: true, Results: make([]PluginRecoveryResult, len(results))}
	for index, result := range results {
		mapped := recoveryResultForRecord(result.record)
		if result.Status == refreshEnabledPluginStatusRefreshed {
			mapped.Status = PluginRecoveryReady
		} else {
			snapshot.Complete = false
			mapped.Status = PluginRecoveryFailed
			if result.Error != nil {
				mapped.Reason = string(result.Error.Reason)
				mapped.Action = string(result.Error.Action)
			}
		}
		snapshot.Results[index] = mapped
	}
	copy := cloneRecoverySnapshot(snapshot)
	h.recoverySnapshot = &copy
	return h.currentRecoverySnapshot(ctx, *h.recoverySnapshot)
}

func (h *Host) RetryPluginRecovery(ctx context.Context, pluginInstanceID string) (PluginRecoveryResult, error) {
	pluginInstanceID = strings.TrimSpace(pluginInstanceID)
	if pluginInstanceID == "" {
		return PluginRecoveryResult{}, fmt.Errorf("plugin_instance_id is required")
	}
	if _, err := h.authorizeManagement(ctx, ManagementActionRecoverEnabledPlugins, authorizationCollectionTarget(ResourceRuntime)); err != nil {
		return PluginRecoveryResult{}, err
	}
	record, err := h.getPluginRecord(ctx, pluginInstanceID)
	if err != nil {
		return PluginRecoveryResult{}, err
	}
	if record.EnableState != registry.EnableEnabled {
		return PluginRecoveryResult{}, ErrPluginRecoveryNotEnabled
	}
	result := recoveryResultForRecord(record)
	result.Status = PluginRecoveryReady
	if err := h.refreshEnabledRuntimeState(ctx, record); err != nil {
		if errors.Is(err, context.Canceled) {
			return PluginRecoveryResult{}, err
		}
		reason, action, _ := classifyRefreshFailure(err)
		result.Status = PluginRecoveryFailed
		result.Reason = string(reason)
		result.Action = string(action)
	}
	h.recoveryMu.Lock()
	if h.recoverySnapshot != nil {
		for index := range h.recoverySnapshot.Results {
			if h.recoverySnapshot.Results[index].PluginInstanceID == pluginInstanceID {
				h.recoverySnapshot.Results[index] = result
			}
		}
		h.recoverySnapshot.Complete = true
		for _, item := range h.recoverySnapshot.Results {
			if item.Status != PluginRecoveryReady {
				h.recoverySnapshot.Complete = false
				break
			}
		}
	}
	h.recoveryMu.Unlock()
	return result, nil
}
