package host

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/floegence/redevplugin/v3/internal/controlstore"
	"github.com/floegence/redevplugin/v3/pkg/execution"
	"github.com/floegence/redevplugin/v3/pkg/mutation"
	"github.com/floegence/redevplugin/v3/pkg/observability"
	"github.com/floegence/redevplugin/v3/pkg/registry"
	"github.com/floegence/redevplugin/v3/pkg/sessionctx"
)

// ErrInspectedInstallNotFound identifies an absent owner-scoped operation.
// Hosts may reconcile this outcome without depending on the internal store.
var ErrInspectedInstallNotFound = errors.New("inspected installation operation not found")

type StartInspectedInstallRequest struct {
	ApprovedPermissions   []string `json:"approved_permissions,omitempty"`
	Automatic             bool     `json:"automatic,omitempty"`
	RequestID             string   `json:"request_id"`
	InspectionID          string   `json:"inspection_id"`
	ExpectedPackageSHA256 string   `json:"expected_package_sha256"`
}
type InspectedInstallOperation struct {
	ApprovedPermissions []string            `json:"approved_permissions,omitempty"`
	Execution           execution.Execution `json:"execution"`
	RequestID           string              `json:"request_id"`
	InspectionID        string              `json:"inspection_id"`
	PackageSHA256       string              `json:"package_sha256"`
	PluginID            string              `json:"plugin_id"`
	Version             string              `json:"version"`
	MutationOutcome     mutation.Outcome    `json:"mutation_outcome"`
}
type ListInspectedInstallsRequest struct {
	PluginInstanceID string `json:"plugin_instance_id,omitempty"`
	Cursor           uint64 `json:"cursor,omitempty"`
	Limit            int    `json:"limit,omitempty"`
}
type InspectedInstallList struct {
	Operations []InspectedInstallOperation `json:"operations"`
	NextCursor uint64                      `json:"next_cursor"`
}

// ListInspectedInstalls restores installation identity without relying on an
// installed catalog record or client-local request storage.
func (h *Host) ListInspectedInstalls(ctx context.Context, req ListInspectedInstallsRequest) (InspectedInstallList, error) {
	release, err := h.ensureOpen()
	if err != nil {
		return InspectedInstallList{}, err
	}
	defer release()
	if err = h.requireFeature(FeatureExternalPackage); err != nil {
		return InspectedInstallList{}, err
	}
	if strings.TrimSpace(req.PluginInstanceID) != req.PluginInstanceID || req.Limit < 0 || req.Limit > 500 || req.Cursor > 9007199254740991 {
		return InspectedInstallList{}, ErrExternalPackageRequestInvalid
	}
	authorization, err := h.authorizeManagement(ctx, ManagementActionListExecutions, authorizationCollectionTarget(ResourceExecution), relatedAuthorizationTargets(authorizationTarget(ResourcePlugin, req.PluginInstanceID))...)
	if err != nil {
		return InspectedInstallList{}, err
	}
	operations, next, err := h.controlStore.Executions().ListInspectedInstalls(ctx, executionOwner(authorization.session), req.PluginInstanceID, req.Cursor, req.Limit)
	if err != nil {
		return InspectedInstallList{}, err
	}
	result := InspectedInstallList{Operations: make([]InspectedInstallOperation, 0, len(operations)), NextCursor: next}
	for _, operation := range operations {
		result.Operations = append(result.Operations, inspectedInstallProjection(operation))
	}
	return result, nil
}

func inspectedInstallProjection(op controlstore.InspectedInstall) InspectedInstallOperation {
	return InspectedInstallOperation{ApprovedPermissions: slices.Clone(op.ApprovedPermissions), Execution: op.Execution, RequestID: op.RequestID, InspectionID: op.InspectionID, PackageSHA256: op.PackageSHA256, PluginID: op.PluginID, Version: op.Version, MutationOutcome: op.Outcome}
}

// StartInspectedInstall accepts the exact reviewed bytes once. A repeated request
// returns its original Execution, including after session renewal or Host restart.
// It never resurrects an expired inspection or implicitly retries a failed effect.
func (h *Host) StartInspectedInstall(ctx context.Context, req StartInspectedInstallRequest) (InspectedInstallOperation, error) {
	release, err := h.ensureOpen()
	if err != nil {
		return InspectedInstallOperation{}, err
	}
	defer release()
	if err = h.requireFeature(FeatureExternalPackage); err != nil {
		return InspectedInstallOperation{}, err
	}
	session, err := h.requireUserSession(ctx)
	if err != nil {
		return InspectedInstallOperation{}, err
	}
	h.inspectedInstallMu.Lock()
	defer h.inspectedInstallMu.Unlock()
	owner := executionOwner(session)
	req.ApprovedPermissions, err = normalizeInstallPermissions(req.ApprovedPermissions)
	if err != nil || req.Automatic && len(req.ApprovedPermissions) != 0 {
		return InspectedInstallOperation{}, ErrExternalPackageRequestInvalid
	}
	if strings.TrimSpace(req.RequestID) != req.RequestID || req.RequestID == "" || len(req.RequestID) > 160 {
		return InspectedInstallOperation{}, ErrExternalPackageRequestInvalid
	}
	old, err := h.controlStore.Executions().GetInspectedInstall(ctx, owner, req.RequestID)
	if err == nil {
		if _, err = h.authorizeManagementSession(ctx, session, ManagementActionInstallInspectedPackage, scopedAuthorizationTarget(ResourcePlugin, old.Execution.PluginInstanceID, sessionctx.ScopeEnvironment)); err != nil {
			return InspectedInstallOperation{}, err
		}
		if old.InspectionID != req.InspectionID || old.PackageSHA256 != req.ExpectedPackageSHA256 || old.Automatic != req.Automatic || !slices.Equal(old.ApprovedPermissions, req.ApprovedPermissions) {
			return InspectedInstallOperation{}, ErrExternalPackageConfirmation
		}
		return inspectedInstallProjection(old), nil
	}
	if !errors.Is(err, controlstore.ErrRecordNotFound) {
		return InspectedInstallOperation{}, err
	}
	scope, err := session.SessionScope()
	if err != nil {
		return InspectedInstallOperation{}, err
	}
	pending, err := h.externalInspections.get(req.InspectionID, scope)
	if err != nil {
		return InspectedInstallOperation{}, err
	}
	if _, err = h.authorizeManagementSession(ctx, session, ManagementActionInstallInspectedPackage, scopedAuthorizationTarget(ResourcePlugin, pending.Record.PluginInstanceID, sessionctx.ScopeEnvironment)); err != nil {
		return InspectedInstallOperation{}, err
	}
	if pending.State != externalPackagePending {
		return InspectedInstallOperation{}, ErrExternalPackageInstallInProgress
	}
	if pending.Inspection.InspectedHashes.PackageSHA256 != req.ExpectedPackageSHA256 {
		return InspectedInstallOperation{}, ErrExternalPackageConfirmation
	}
	if !time.Now().Before(pending.Inspection.ExpiresAt) {
		return InspectedInstallOperation{}, ErrExternalPackageInspectionExpired
	}
	if _, err = h.reviewedInstallGrants(ctx, session, pending.Inspection, req.ApprovedPermissions, time.Now().UTC()); err != nil {
		return InspectedInstallOperation{}, err
	}
	if req.Automatic {
		if pending.Inspection.Intent.Action != "update" || pending.Inspection.Intent.AllowSourceChange {
			return InspectedInstallOperation{}, ErrExternalPackageRequestInvalid
		}
		current, e := h.getPluginRecord(ctx, pending.Record.PluginInstanceID)
		if e != nil {
			return InspectedInstallOperation{}, e
		}
		if e = validateAutomaticUpdate(current, pending.Record); e != nil {
			return InspectedInstallOperation{}, e
		}
	}
	if _, err = h.externalInspections.begin(req.InspectionID, scope, req.ExpectedPackageSHA256, time.Now().UTC()); err != nil {
		return InspectedInstallOperation{}, err
	}
	accepted := false
	defer func() {
		if !accepted {
			h.externalInspections.finish(req.InspectionID, externalPackagePending)
		}
	}()
	op, created, err := h.controlStore.Executions().StartInspectedInstall(ctx, owner, controlstore.InspectedInstall{ApprovedPermissions: req.ApprovedPermissions, Automatic: req.Automatic, RequestID: req.RequestID, InspectionID: req.InspectionID, PackageSHA256: req.ExpectedPackageSHA256, PluginID: pending.Record.PluginID, Version: pending.Record.Version, Execution: execution.Execution{PluginInstanceID: pending.Record.PluginInstanceID, Kind: execution.KindOperation}})
	if errors.Is(err, controlstore.ErrStateConflict) {
		return InspectedInstallOperation{}, ErrExternalPackageInstallInProgress
	}
	if err != nil {
		return InspectedInstallOperation{}, err
	}
	if !created {
		return inspectedInstallProjection(op), nil
	}
	accepted = true
	if !h.startLifecycleJob(func(job context.Context) {
		job = sessionctx.WithContext(job, session)
		job, cancel := context.WithTimeout(job, 5*time.Minute)
		defer cancel()
		stage := "verify"
		progress := func(next, status string) error {
			stage = next
			return h.reportInstallProgress(job, owner, req.RequestID, next, status, "")
		}
		_, failure := h.installInspectedPackage(job, installInspectedPackageRequest{ApprovedPermissions: req.ApprovedPermissions, InspectionID: req.InspectionID, ExpectedPackageSHA256: req.ExpectedPackageSHA256, operationEvidence: op.Execution.ID, progress: progress, automatic: req.Automatic, claimed: true})
		outcome := mutation.OutcomeCommitted
		code := ""
		if failure != nil {
			h.externalInspections.finish(req.InspectionID, externalPackageFailed)
			failure = errors.Join(failure, h.removeExternalPackageInspectionArtifact(req.InspectionID, true))
			outcome = mutation.ForError(failure)
			code = installFailureCode(failure)
		}
		status := "completed"
		if failure != nil {
			status = "failed"
		}
		if progressErr := h.reportInstallProgress(context.WithoutCancel(job), owner, req.RequestID, stage, status, code); progressErr != nil {
			h.diagnostic(context.WithoutCancel(job), observability.DiagnosticEvent{Type: "plugin.execution.failed", PluginInstanceID: op.Execution.PluginInstanceID, Severity: observability.DiagnosticSeverityWarning, Message: "Installation progress persistence failed", Details: observability.DiagnosticDetails{Operation: "inspected_install_progress"}})
		}
		if _, finishErr := h.controlStore.Executions().FinishInspectedInstall(context.WithoutCancel(job), owner, req.RequestID, outcome, code); finishErr != nil {
			h.diagnostic(context.WithoutCancel(job), observability.DiagnosticEvent{Type: "plugin.execution.failed", PluginInstanceID: op.Execution.PluginInstanceID, Severity: observability.DiagnosticSeverityWarning, Message: "Installation result persistence requires restart reconciliation", Details: observability.DiagnosticDetails{Operation: "inspected_install_finish"}, Failure: observability.FailureFromError(observability.FailureOwner, observability.FailureComponentLifecycle, observability.FailureOperationLifecycle, finishErr)})
		}
	}) {
		h.externalInspections.finish(req.InspectionID, externalPackagePending)
		op, err = h.controlStore.Executions().FinishInspectedInstall(context.WithoutCancel(ctx), owner, req.RequestID, mutation.OutcomeNotCommitted, installFailureInterrupted)
	}
	return inspectedInstallProjection(op), err
}
func (h *Host) GetInspectedInstall(ctx context.Context, requestID string) (InspectedInstallOperation, error) {
	release, err := h.ensureOpen()
	if err != nil {
		return InspectedInstallOperation{}, err
	}
	defer release()
	if err = h.requireFeature(FeatureExternalPackage); err != nil {
		return InspectedInstallOperation{}, err
	}
	session, err := h.requireUserSession(ctx)
	if err != nil {
		return InspectedInstallOperation{}, err
	}
	op, err := h.controlStore.Executions().GetInspectedInstall(ctx, executionOwner(session), requestID)
	if errors.Is(err, controlstore.ErrRecordNotFound) {
		return InspectedInstallOperation{}, ErrInspectedInstallNotFound
	}
	if err != nil {
		return InspectedInstallOperation{}, err
	}
	if _, err = h.authorizeManagementSession(ctx, session, ManagementActionGetExecution, authorizationTarget(ResourceExecution, op.Execution.ID)); err != nil {
		return InspectedInstallOperation{}, err
	}
	return inspectedInstallProjection(op), nil
}
func (h *Host) reconcileInspectedInstalls(ctx context.Context) error {
	candidates, err := h.controlStore.Executions().InspectedInstallRecovery(ctx)
	if err != nil {
		return err
	}
	for _, c := range candidates {
		outcome := mutation.OutcomeUnknown
		code := installFailureInterrupted
		record, failure := h.controlStore.Registry().GetPlugin(ctx, c.Owner.OwnerEnvHash, c.Operation.Execution.PluginInstanceID)
		if failure == nil && inspectedInstallCommitted(c.Operation, record) {
			outcome = mutation.OutcomeCommitted
			code = ""
		}
		if _, err = h.controlStore.Executions().FinishInspectedInstall(ctx, c.Owner, c.Operation.RequestID, outcome, code); err != nil {
			return err
		}
	}
	return nil
}
func inspectedInstallCommitted(op controlstore.InspectedInstall, record registry.PluginRecord) bool {
	match := func(hash string, approval registry.ExecutionApproval) bool {
		return hash == op.PackageSHA256 && approval.EvidenceReference == op.Execution.ID && (approval.Status == registry.ExecutionApprovalUserApproved || approval.Status == registry.ExecutionApprovalPolicyApproved)
	}
	if match(record.PackageHash, record.ExecutionApproval) {
		return true
	}
	for _, v := range record.VersionHistory {
		if match(v.PackageHash, v.ExecutionApproval) {
			return true
		}
	}
	return false
}
