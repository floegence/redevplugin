package host

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/floegence/redevplugin/v3/pkg/sessionctx"
)

var ErrActionDenied = errors.New("host platform action is denied")

// ManagementAction identifies one direct Host platform operation. The set is
// closed so embedding products can implement exhaustive authorization policy.
type ManagementAction string

const (
	ManagementActionSurfaceMethods             ManagementAction = "surface.methods"
	ManagementActionPrepareIntentConfirmation  ManagementAction = "intent.prepare_confirmation"
	ManagementActionReviewConnection           ManagementAction = "connection.review"
	ManagementActionApproveConnection          ManagementAction = "connection.approve"
	ManagementActionCancelConnectionReview     ManagementAction = "connection.cancel_review"
	ManagementActionListConnections            ManagementAction = "connection.list"
	ManagementActionRevokeConnection           ManagementAction = "connection.revoke"
	ManagementActionSurfaceFile                ManagementAction = "file_resource.surface_io"
	ManagementActionSelectFileResource         ManagementAction = "file_resource.select"
	ManagementActionApproveFileResource        ManagementAction = "file_resource.approve"
	ManagementActionCancelFileResource         ManagementAction = "file_resource.cancel"
	ManagementActionListFileResources          ManagementAction = "file_resource.list"
	ManagementActionRevokeFileResource         ManagementAction = "file_resource.revoke"
	ManagementActionOpenSurface                ManagementAction = "surface.open"
	ManagementActionPrepareSurface             ManagementAction = "surface.prepare"
	ManagementActionMintBridgeToken            ManagementAction = "surface.mint_bridge_token"
	ManagementActionRejectSurfaceConfirmation  ManagementAction = "surface.reject_confirmation"
	ManagementActionDisposeSurface             ManagementAction = "surface.dispose"
	ManagementActionRevokeSessionScope         ManagementAction = "session.revoke_scope"
	ManagementActionFinalizeSessionScope       ManagementAction = "session.finalize_scope"
	ManagementActionCallPluginMethod           ManagementAction = "plugin.call_method"
	ManagementActionPrepareMethodConfirmation  ManagementAction = "plugin.prepare_method_confirmation"
	ManagementActionListIntents                ManagementAction = "intent.list"
	ManagementActionInvokeIntent               ManagementAction = "intent.invoke"
	ManagementActionImportLocalPackage         ManagementAction = "plugin.import_local_package"
	ManagementActionSetAutomaticUpdates        ManagementAction = "plugin.set_automatic_updates"
	ManagementActionListRepositoryPlugins      ManagementAction = "plugin.list_repository_plugins"
	ManagementActionInspectExternalPackage     ManagementAction = "plugin.inspect_external_package"
	ManagementActionInstallInspectedPackage    ManagementAction = "plugin.install_inspected_package"
	ManagementActionUpdateLocalPackage         ManagementAction = "plugin.update_local_package"
	ManagementActionDowngradePlugin            ManagementAction = "plugin.downgrade"
	ManagementActionListPlugins                ManagementAction = "plugin.list"
	ManagementActionListFeatures               ManagementAction = "platform.list_features"
	ManagementActionRecoverEnabledPlugins      ManagementAction = "runtime.recover_enabled"
	ManagementActionGrantPermission            ManagementAction = "permission.grant"
	ManagementActionRevokePermission           ManagementAction = "permission.revoke"
	ManagementActionListPermissionGrants       ManagementAction = "permission.list"
	ManagementActionGetPermissionRequirements  ManagementAction = "permission.requirements.get"
	ManagementActionPutSecurityPolicy          ManagementAction = "security_policy.put"
	ManagementActionGetSecurityPolicy          ManagementAction = "security_policy.get"
	ManagementActionListSecurityPolicies       ManagementAction = "security_policy.list"
	ManagementActionDeleteSecurityPolicy       ManagementAction = "security_policy.delete"
	ManagementActionListDiagnosticEvents       ManagementAction = "diagnostic.list"
	ManagementActionListExecutions             ManagementAction = "execution.list"
	ManagementActionGetExecution               ManagementAction = "execution.get"
	ManagementActionCancelExecution            ManagementAction = "execution.cancel"
	ManagementActionListExecutionEvents        ManagementAction = "execution.events"
	ManagementActionStartRuntime               ManagementAction = "runtime.start"
	ManagementActionStopRuntime                ManagementAction = "runtime.stop"
	ManagementActionGetRuntimeHealth           ManagementAction = "runtime.get_health"
	ManagementActionMintConnectionGrant        ManagementAction = "connectivity.mint_grant"
	ManagementActionMintNetworkHandleGrant     ManagementAction = "connectivity.mint_handle_grant"
	ManagementActionMintStorageHandleGrant     ManagementAction = "storage.mint_handle_grant"
	ManagementActionEnablePlugin               ManagementAction = "plugin.enable"
	ManagementActionDisablePlugin              ManagementAction = "plugin.disable"
	ManagementActionUninstallPlugin            ManagementAction = "plugin.uninstall"
	ManagementActionInspectRetainedRecovery    ManagementAction = "retained_data.inspect_recovery"
	ManagementActionCommitRetainedRecovery     ManagementAction = "retained_data.commit_recovery"
	ManagementActionGetRetainedRecoveryStatus  ManagementAction = "retained_data.recovery_status"
	ManagementActionListRetainedData           ManagementAction = "retained_data.list"
	ManagementActionDeleteRetainedData         ManagementAction = "retained_data.delete"
	ManagementActionCleanupExpiredRetainedData ManagementAction = "retained_data.cleanup_expired"
	ManagementActionExportPluginData           ManagementAction = "data.export"
	ManagementActionDeleteExportedPluginData   ManagementAction = "data.delete_export"
	ManagementActionImportPluginData           ManagementAction = "data.import"
	ManagementActionInspectPluginData          ManagementAction = "data.inspect"
	ManagementActionReadPluginDataFile         ManagementAction = "data.file.read"
	ManagementActionWritePluginDataFile        ManagementAction = "data.file.write"
	ManagementActionGetSettingsSchema          ManagementAction = "settings.get_schema"
	ManagementActionGetPluginSettings          ManagementAction = "settings.get"
	ManagementActionPatchPluginSettings        ManagementAction = "settings.patch"
	ManagementActionBindSecretRef              ManagementAction = "secret.bind"
	ManagementActionTestSecretRef              ManagementAction = "secret.test"
	ManagementActionDeleteSecretRef            ManagementAction = "secret.delete"
)

func (action ManagementAction) Valid() bool {
	return action.Resource().Valid()
}

func (action ManagementAction) Resource() ResourceRef {
	switch action {
	case ManagementActionReviewConnection, ManagementActionApproveConnection, ManagementActionCancelConnectionReview, ManagementActionListConnections, ManagementActionRevokeConnection, ManagementActionSurfaceFile, ManagementActionSelectFileResource, ManagementActionApproveFileResource, ManagementActionCancelFileResource, ManagementActionListFileResources, ManagementActionRevokeFileResource:
		return ResourcePlugin
	case ManagementActionSurfaceMethods, ManagementActionOpenSurface, ManagementActionPrepareSurface,
		ManagementActionMintBridgeToken,
		ManagementActionDisposeSurface:
		return ResourceSurface
	case ManagementActionRevokeSessionScope, ManagementActionFinalizeSessionScope:
		return ResourceSessionScope
	case ManagementActionRejectSurfaceConfirmation:
		return ResourceConfirmation
	case ManagementActionCallPluginMethod, ManagementActionPrepareMethodConfirmation:
		return ResourceMethod
	case ManagementActionListIntents, ManagementActionInvokeIntent, ManagementActionPrepareIntentConfirmation:
		return ResourceIntent
	case ManagementActionImportLocalPackage,
		ManagementActionInspectExternalPackage, ManagementActionListRepositoryPlugins, ManagementActionInstallInspectedPackage, ManagementActionSetAutomaticUpdates,
		ManagementActionUpdateLocalPackage,
		ManagementActionDowngradePlugin, ManagementActionListPlugins,
		ManagementActionEnablePlugin,
		ManagementActionDisablePlugin, ManagementActionUninstallPlugin:
		return ResourcePlugin
	case ManagementActionListFeatures:
		return ResourcePlatform
	case ManagementActionGrantPermission, ManagementActionRevokePermission, ManagementActionListPermissionGrants, ManagementActionGetPermissionRequirements:
		return ResourcePermission
	case ManagementActionPutSecurityPolicy, ManagementActionGetSecurityPolicy,
		ManagementActionListSecurityPolicies, ManagementActionDeleteSecurityPolicy:
		return ResourceSecurityPolicy
	case ManagementActionListDiagnosticEvents:
		return ResourceDiagnostic
	case ManagementActionListExecutions, ManagementActionGetExecution, ManagementActionCancelExecution, ManagementActionListExecutionEvents:
		return ResourceExecution
	case ManagementActionStartRuntime, ManagementActionStopRuntime, ManagementActionGetRuntimeHealth,
		ManagementActionRecoverEnabledPlugins:
		return ResourceRuntime
	case ManagementActionMintConnectionGrant, ManagementActionMintNetworkHandleGrant:
		return ResourceConnector
	case ManagementActionMintStorageHandleGrant:
		return ResourceStore
	case ManagementActionInspectRetainedRecovery, ManagementActionCommitRetainedRecovery, ManagementActionGetRetainedRecoveryStatus, ManagementActionListRetainedData, ManagementActionDeleteRetainedData,
		ManagementActionCleanupExpiredRetainedData:
		return ResourceRetainedData
	case ManagementActionExportPluginData, ManagementActionImportPluginData,
		ManagementActionInspectPluginData, ManagementActionReadPluginDataFile, ManagementActionWritePluginDataFile:
		return ResourcePluginData
	case ManagementActionDeleteExportedPluginData:
		return ResourceDataExport
	case ManagementActionGetSettingsSchema, ManagementActionGetPluginSettings, ManagementActionPatchPluginSettings:
		return ResourceSettings
	case ManagementActionBindSecretRef, ManagementActionTestSecretRef, ManagementActionDeleteSecretRef:
		return ResourceSecret
	default:
		return ""
	}
}

// ResourceRef identifies one closed host-neutral resource family.
type ResourceRef string

const (
	ResourcePlugin            ResourceRef = "plugin"
	ResourcePlatform          ResourceRef = "platform"
	ResourceSurface           ResourceRef = "surface"
	ResourceSurfaceDefinition ResourceRef = "surface_definition"
	ResourceBridgeChannel     ResourceRef = "bridge_channel"
	ResourceConfirmation      ResourceRef = "confirmation"
	ResourceMethod            ResourceRef = "method"
	ResourceIntent            ResourceRef = "intent"
	ResourcePermission        ResourceRef = "permission"
	ResourceSecurityPolicy    ResourceRef = "security_policy"
	ResourceDiagnostic        ResourceRef = "diagnostic"
	ResourceExecution         ResourceRef = "execution"
	ResourceRuntime           ResourceRef = "runtime"
	ResourceConnector         ResourceRef = "connector"
	ResourceStore             ResourceRef = "store"
	ResourceRetainedData      ResourceRef = "retained_data"
	ResourcePluginData        ResourceRef = "plugin_data"
	ResourceDataExport        ResourceRef = "data_export"
	ResourceSettings          ResourceRef = "settings"
	ResourceSecret            ResourceRef = "secret"
	ResourceSessionScope      ResourceRef = "session_scope"
)

func (resource ResourceRef) Valid() bool {
	switch resource {
	case ResourcePlugin, ResourcePlatform, ResourceSurface,
		ResourceSurfaceDefinition, ResourceBridgeChannel,
		ResourceConfirmation, ResourceMethod, ResourceIntent, ResourcePermission,
		ResourceSecurityPolicy, ResourceDiagnostic, ResourceExecution,
		ResourceRuntime, ResourceConnector, ResourceStore,
		ResourceRetainedData, ResourcePluginData, ResourceDataExport,
		ResourceSettings, ResourceSecret, ResourceSessionScope:
		return true
	default:
		return false
	}
}

// AuthorizationTarget is one canonical resource presented to an embedding
// product's authorization policy. ResourceScope is always derived by Host from
// the authenticated session and is never accepted from wire or plugin input.
type AuthorizationTarget struct {
	Kind       ResourceRef               `json:"kind"`
	ID         string                    `json:"id,omitempty"`
	Collection bool                      `json:"collection,omitempty"`
	Scope      *sessionctx.ResourceScope `json:"-"`
}

type AuthorizationRequest struct {
	// Session is derived from the authenticated context by Host and is never
	// accepted from a command, HTTP payload, or plugin IPC request.
	Session        sessionctx.Context    `json:"-"`
	Action         ManagementAction      `json:"action"`
	Target         AuthorizationTarget   `json:"target"`
	RelatedTargets []AuthorizationTarget `json:"related_targets,omitempty"`
}

type AuthorizationAdapter interface {
	// Authorize returns ErrActionDenied only for an explicit policy denial.
	// Any other error is treated as an operational adapter failure.
	Authorize(ctx context.Context, req AuthorizationRequest) error
}

type authorizedAction struct {
	session sessionctx.Context
}

type sessionReservationContextKey struct{}

type sessionReservationContext struct {
	host  *Host
	scope sessionctx.SessionScope
}

func (h *Host) reserveAuthorizedAction(ctx context.Context, authorization authorizedAction) (context.Context, func(), error) {
	scope, err := authorization.session.SessionScope()
	if err != nil {
		return ctx, nil, err
	}
	if held, ok := ctx.Value(sessionReservationContextKey{}).(sessionReservationContext); ok && held.host == h && held.scope == scope {
		return ctx, func() {}, nil
	}
	reservation, err := h.sessionScopes.Reserve(ctx, scope)
	if err != nil {
		return ctx, nil, err
	}
	reserved := context.WithValue(ctx, sessionReservationContextKey{}, sessionReservationContext{host: h, scope: scope})
	return reserved, reservation.Release, nil
}

type authorizationTargetSpec struct {
	kind       ResourceRef
	id         string
	collection bool
	scopeKind  sessionctx.ScopeKind
}

func authorizationTarget(kind ResourceRef, id string) authorizationTargetSpec {
	return authorizationTargetSpec{kind: kind, id: id}
}

func scopedAuthorizationTarget(kind ResourceRef, id string, scopeKind sessionctx.ScopeKind) authorizationTargetSpec {
	return authorizationTargetSpec{kind: kind, id: id, scopeKind: scopeKind}
}

func authorizationCollectionTarget(kind ResourceRef) authorizationTargetSpec {
	return authorizationTargetSpec{kind: kind, collection: true}
}

func scopedAuthorizationCollectionTarget(kind ResourceRef, scopeKind sessionctx.ScopeKind) authorizationTargetSpec {
	return authorizationTargetSpec{kind: kind, collection: true, scopeKind: scopeKind}
}

func authorizationTargetOrCollection(kind ResourceRef, id string) authorizationTargetSpec {
	if strings.TrimSpace(id) == "" {
		return authorizationCollectionTarget(kind)
	}
	return authorizationTarget(kind, id)
}

func scopedAuthorizationTargetOrCollection(kind ResourceRef, id string, scopeKind sessionctx.ScopeKind) authorizationTargetSpec {
	if strings.TrimSpace(id) == "" {
		return scopedAuthorizationCollectionTarget(kind, scopeKind)
	}
	return scopedAuthorizationTarget(kind, id, scopeKind)
}

func relatedAuthorizationTargets(specs ...authorizationTargetSpec) []authorizationTargetSpec {
	result := make([]authorizationTargetSpec, 0, len(specs))
	for _, spec := range specs {
		if strings.TrimSpace(spec.id) != "" {
			result = append(result, spec)
		}
	}
	return result
}

type ActionDeniedError struct {
	Action ManagementAction
	Target AuthorizationTarget
}

func (e ActionDeniedError) Error() string {
	return fmt.Sprintf("%s: %s on %s", ErrActionDenied, e.Action, e.Target.Kind)
}

func (e ActionDeniedError) Unwrap() error { return ErrActionDenied }

func (h *Host) authorizeManagement(ctx context.Context, action ManagementAction, target authorizationTargetSpec, related ...authorizationTargetSpec) (authorizedAction, error) {
	session, err := h.requireUserSession(ctx)
	if err != nil {
		return authorizedAction{}, err
	}
	return h.authorizeManagementSession(ctx, session, action, target, related...)
}

func (h *Host) authorizeManagementSession(ctx context.Context, session sessionctx.Context, action ManagementAction, target authorizationTargetSpec, related ...authorizationTargetSpec) (authorizedAction, error) {
	authorization, err := h.authorizeManagementSessionWithoutFence(ctx, session, action, target, related...)
	if err != nil {
		return authorizedAction{}, err
	}
	scope, err := session.SessionScope()
	if err != nil {
		return authorizedAction{}, err
	}
	if held, ok := ctx.Value(sessionReservationContextKey{}).(sessionReservationContext); ok && held.host == h && held.scope == scope {
		return authorization, nil
	}
	reservation, err := h.sessionScopes.Reserve(ctx, scope)
	if err != nil {
		return authorizedAction{}, err
	}
	reservation.Release()
	return authorization, nil
}

func (h *Host) authorizeManagementSessionWithoutFence(ctx context.Context, session sessionctx.Context, action ManagementAction, target authorizationTargetSpec, related ...authorizationTargetSpec) (authorizedAction, error) {
	resource := action.Resource()
	if h.storageOwnerHash != "" && h.storageOwnerHash != session.OwnerEnvHash || !action.Valid() || !resource.Valid() || isNilInterfaceValue(h.adapters.Authorization) {
		return authorizedAction{}, ActionDeniedError{Action: action, Target: AuthorizationTarget{Kind: resource}}
	}
	canonicalTarget, err := canonicalAuthorizationTarget(session, target)
	if err != nil || canonicalTarget.Kind != resource ||
		(canonicalTarget.Collection && !action.allowsCollectionTarget()) ||
		(!canonicalTarget.Collection && canonicalTarget.ID == "") {
		return authorizedAction{}, ActionDeniedError{Action: action, Target: canonicalTarget}
	}
	relatedTargets := make([]AuthorizationTarget, len(related))
	for i := range related {
		relatedTargets[i], err = canonicalAuthorizationTarget(session, related[i])
		if err != nil || relatedTargets[i].ID == "" {
			return authorizedAction{}, ActionDeniedError{Action: action, Target: canonicalTarget}
		}
	}
	req := AuthorizationRequest{
		Session:        session,
		Action:         action,
		Target:         canonicalTarget,
		RelatedTargets: relatedTargets,
	}
	if err := h.adapters.Authorization.Authorize(ctx, req); err != nil {
		if errors.Is(err, ErrActionDenied) {
			return authorizedAction{}, ActionDeniedError{Action: action, Target: canonicalTarget}
		}
		return authorizedAction{}, fmt.Errorf("%w: authorization", ErrAdapterFailure)
	}
	return authorizedAction{session: session}, nil
}

func canonicalAuthorizationTarget(session sessionctx.Context, spec authorizationTargetSpec) (AuthorizationTarget, error) {
	target := AuthorizationTarget{Kind: spec.kind, ID: strings.TrimSpace(spec.id), Collection: spec.collection}
	if !target.Kind.Valid() {
		return target, errors.New("authorization target kind is invalid")
	}
	if target.Collection && target.ID != "" {
		return target, errors.New("authorization collection target must not include an ID")
	}
	if spec.scopeKind != "" {
		scope, err := session.ResourceScope(spec.scopeKind)
		if err != nil {
			return target, err
		}
		target.Scope = &scope
	}
	return target, nil
}

func (action ManagementAction) allowsCollectionTarget() bool {
	switch action {
	case ManagementActionRevokeSessionScope,
		ManagementActionInspectExternalPackage, ManagementActionListRepositoryPlugins,
		ManagementActionListIntents,
		ManagementActionListPlugins,
		ManagementActionRecoverEnabledPlugins,
		ManagementActionListPermissionGrants,
		ManagementActionGetPermissionRequirements,
		ManagementActionListSecurityPolicies,
		ManagementActionListDiagnosticEvents,
		ManagementActionListExecutions,
		ManagementActionListRetainedData,
		ManagementActionCleanupExpiredRetainedData:
		return true
	case ManagementActionInspectPluginData:
		return true
	default:
		return false
	}
}

// resourceAction reserves one authenticated action for the Host lifetime.
func (h *Host) resourceAction(ctx context.Context, action ManagementAction, target authorizationTargetSpec, related ...authorizationTargetSpec) (context.Context, sessionctx.Context, func(), error) {
	release, err := h.ensureOpen()
	if err != nil {
		return ctx, sessionctx.Context{}, nil, err
	}
	authorized, err := h.authorizeManagement(ctx, action, target, related...)
	if err != nil {
		release()
		return ctx, sessionctx.Context{}, nil, err
	}
	ctx, unreserve, err := h.reserveAuthorizedAction(ctx, authorized)
	if err != nil {
		release()
		return ctx, sessionctx.Context{}, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(h.lifecycleCtx, cancel)
	return ctx, authorized.session, func() { stop(); cancel(); unreserve(); release() }, nil
}
