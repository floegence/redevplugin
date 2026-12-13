package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/floegence/redevplugin/v3/pkg/capabilitycontract"
	"github.com/floegence/redevplugin/v3/pkg/manifest"
	"github.com/floegence/redevplugin/v3/pkg/permissions"
	"github.com/floegence/redevplugin/v3/pkg/plugindata"
	"github.com/floegence/redevplugin/v3/pkg/pluginpkg"
	"github.com/floegence/redevplugin/v3/pkg/security"
)

type EnableState string

const (
	EnableEnabled        EnableState = "enabled"
	EnableDisabledByUser EnableState = "disabled_by_user"
)

func ValidateEnableState(state EnableState) error {
	if state != EnableEnabled && state != EnableDisabledByUser {
		return fmt.Errorf("%w: %q", ErrInvalidEnableState, state)
	}
	return nil
}

type PluginRecord struct {
	AutomaticUpdates          bool                      `json:"automatic_updates"`
	OwnerEnvHash              string                    `json:"-"`
	PluginInstanceID          string                    `json:"plugin_instance_id"`
	PublisherID               string                    `json:"publisher_id"`
	PluginID                  string                    `json:"plugin_id"`
	Version                   string                    `json:"version"`
	ActiveFingerprint         string                    `json:"active_fingerprint"`
	PackageHash               string                    `json:"package_hash"`
	ManifestHash              string                    `json:"manifest_hash"`
	EntriesHash               string                    `json:"entries_hash"`
	PackageSourceProvenance   PackageSourceProvenance   `json:"source_provenance"`
	ExecutionApproval         ExecutionApproval         `json:"execution_approval"`
	UpdateEligibility         UpdateEligibility         `json:"update_eligibility"`
	SecurityCapabilitySummary SecurityCapabilitySummary `json:"security_summary"`
	CapabilityContracts       []capabilitycontract.Pin  `json:"capability_contracts,omitempty"`
	EnableState               EnableState               `json:"enable_state"`
	DisabledReason            string                    `json:"disabled_reason,omitempty"`
	PolicyRevision            uint64                    `json:"policy_revision"`
	ManagementRevision        uint64                    `json:"management_revision"`
	RevokeEpoch               uint64                    `json:"revoke_epoch"`
	Manifest                  manifest.Manifest         `json:"manifest"`
	CanonicalManifest         string                    `json:"-"`
	PackageEntries            []pluginpkg.Entry         `json:"package_entries"`
	VersionHistory            []PluginVersion           `json:"version_history,omitempty"`
	InstalledAt               time.Time                 `json:"installed_at"`
	EnabledAt                 *time.Time                `json:"enabled_at,omitempty"`
	UpdatedAt                 time.Time                 `json:"updated_at"`
	DeletedAt                 *time.Time                `json:"deleted_at,omitempty"`
	Metadata                  map[string]string         `json:"metadata,omitempty"`
}

type PluginVersion struct {
	DataGenerationID          string                    `json:"data_generation_id,omitempty"`
	Version                   string                    `json:"version"`
	ActiveFingerprint         string                    `json:"active_fingerprint"`
	PackageHash               string                    `json:"package_hash"`
	ManifestHash              string                    `json:"manifest_hash"`
	EntriesHash               string                    `json:"entries_hash"`
	PackageSourceProvenance   PackageSourceProvenance   `json:"source_provenance"`
	ExecutionApproval         ExecutionApproval         `json:"execution_approval"`
	UpdateEligibility         UpdateEligibility         `json:"update_eligibility"`
	SecurityCapabilitySummary SecurityCapabilitySummary `json:"security_summary"`
	CapabilityContracts       []capabilitycontract.Pin  `json:"capability_contracts,omitempty"`
	Manifest                  manifest.Manifest         `json:"manifest"`
	CanonicalManifest         string                    `json:"-"`
	PackageEntries            []pluginpkg.Entry         `json:"package_entries"`
	ActivatedAt               time.Time                 `json:"activated_at"`
	Metadata                  map[string]string         `json:"metadata,omitempty"`
}

type PutOptions struct {
	Now time.Time `json:"-"`
}

type AuthorizationStore interface {
	GrantPermission(ctx context.Context, req permissions.GrantRequest, expected AuthorizationRevisions) (AuthorizationSnapshot, error)
	RevokePermission(ctx context.Context, req permissions.RevokeRequest, expected AuthorizationRevisions) (AuthorizationSnapshot, error)
	PutSecurityPolicy(ctx context.Context, req security.PutPolicyRequest, expected AuthorizationRevisions) (AuthorizationSnapshot, error)
	DeleteSecurityPolicy(ctx context.Context, pluginInstanceID string, now time.Time, expected AuthorizationRevisions) (AuthorizationSnapshot, error)
	GetAuthorization(ctx context.Context, pluginInstanceID string) (AuthorizationSnapshot, error)
	ListAuthorization(ctx context.Context) ([]AuthorizationSnapshot, error)
	Authorize(ctx context.Context, req AuthorizeRequest) (AuthorizationDecision, error)
}

type Store interface {
	Durable() bool
	AuthorizationStore
	plugindata.Catalog
	PutPlugin(ctx context.Context, record PluginRecord, opts PutOptions) (PluginRecord, error)
	GetPlugin(ctx context.Context, pluginInstanceID string) (PluginRecord, error)
	ListPlugins(ctx context.Context) ([]PluginRecord, error)
	SetEnableState(ctx context.Context, pluginInstanceID string, state EnableState, reason string, now time.Time) (PluginRecord, error)
	CommitUninstall(ctx context.Context, req plugindata.CommitUninstallRequest) (plugindata.CommitUninstallResult, error)
	AbortInstall(ctx context.Context, pluginInstanceID string) error
}

var (
	ErrNotFound           = errors.New("plugin record not found")
	ErrInvalidEnableState = errors.New("invalid plugin enable state")
)

type MemoryStore struct {
	mu               sync.RWMutex
	records          map[string]PluginRecord
	permissionGrants map[string]map[string]permissions.Record
	securityPolicies map[string]security.PolicyRecord
	dataBindings     map[string]plugindata.Binding
	dataObjects      map[string]plugindata.Object
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		records:          map[string]PluginRecord{},
		permissionGrants: map[string]map[string]permissions.Record{},
		securityPolicies: map[string]security.PolicyRecord{},
		dataBindings:     map[string]plugindata.Binding{},
		dataObjects:      map[string]plugindata.Object{},
	}
}

func (*MemoryStore) Durable() bool { return false }

func (s *MemoryStore) PutPlugin(ctx context.Context, record PluginRecord, opts PutOptions) (PluginRecord, error) {
	ownerEnvHash, err := environmentOwner(ctx)
	if err != nil {
		return PluginRecord{}, err
	}
	if record.OwnerEnvHash != "" && record.OwnerEnvHash != ownerEnvHash {
		return PluginRecord{}, ErrOwnerScopeMismatch
	}
	record.OwnerEnvHash = ownerEnvHash
	s.mu.Lock()
	defer s.mu.Unlock()

	key := environmentRecordKey(ownerEnvHash, record.PluginInstanceID)
	existing, exists := s.records[key]
	var current *PluginRecord
	if exists {
		current = &existing
	}
	record, err = PreparePluginPut(ownerEnvHash, record, current, opts.Now)
	if err != nil {
		return PluginRecord{}, err
	}
	s.records[key] = record
	return clonePluginRecord(record)
}

func PreparePluginPut(ownerEnvHash string, record PluginRecord, existing *PluginRecord, now time.Time) (PluginRecord, error) {
	if record.OwnerEnvHash != "" && record.OwnerEnvHash != ownerEnvHash {
		return PluginRecord{}, ErrOwnerScopeMismatch
	}
	if strings.TrimSpace(record.PluginInstanceID) == "" {
		return PluginRecord{}, errors.New("plugin_instance_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cloned, err := clonePluginRecord(record)
	if err != nil {
		return PluginRecord{}, fmt.Errorf("clone plugin record: %w", err)
	}
	record = cloned
	record.OwnerEnvHash = ownerEnvHash
	if err := ValidateEnableState(record.EnableState); err != nil {
		return PluginRecord{}, err
	}
	if record.Manifest.AppID() != "" {
		if validateErr := manifest.Validate(record.Manifest); validateErr != nil {
			return PluginRecord{}, validateErr
		}
	}
	if existing != nil {
		record.InstalledAt = existing.InstalledAt
		record.ManagementRevision = existing.ManagementRevision + 1
		record.PolicyRevision = existing.PolicyRevision
		record.RevokeEpoch = existing.RevokeEpoch + 1
	} else {
		record.InstalledAt = now
		if record.PolicyRevision == 0 {
			record.PolicyRevision = 1
		}
		if record.ManagementRevision == 0 {
			record.ManagementRevision = 1
		}
	}
	record.UpdatedAt = now
	record = normalizePluginSecurityFacts(record)
	if err := validatePersistedPluginSecurityFacts(record); err != nil {
		return PluginRecord{}, err
	}
	return record, nil
}

func PrepareEnableState(record PluginRecord, state EnableState, reason string, now time.Time) (PluginRecord, error) {
	if err := ValidateEnableState(state); err != nil {
		return PluginRecord{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	record.EnableState = state
	record.DisabledReason = reason
	record.ManagementRevision++
	record.RevokeEpoch++
	record.UpdatedAt = now
	if state == EnableEnabled {
		record.EnabledAt = &now
	} else {
		record.EnabledAt = nil
	}
	return record, nil
}

func (s *MemoryStore) GetPlugin(ctx context.Context, pluginInstanceID string) (PluginRecord, error) {
	ownerEnvHash, err := environmentOwner(ctx)
	if err != nil {
		return PluginRecord{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	record, ok := s.records[environmentRecordKey(ownerEnvHash, pluginInstanceID)]
	if !ok || record.DeletedAt != nil {
		return PluginRecord{}, ErrNotFound
	}
	return clonePluginRecord(record)
}

func (s *MemoryStore) ListPlugins(ctx context.Context) ([]PluginRecord, error) {
	ownerEnvHash, err := environmentOwner(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	records := make([]PluginRecord, 0, len(s.records))
	for _, record := range s.records {
		if record.OwnerEnvHash == ownerEnvHash && record.DeletedAt == nil {
			cloned, err := clonePluginRecord(record)
			if err != nil {
				return nil, fmt.Errorf("clone plugin record: %w", err)
			}
			records = append(records, cloned)
		}
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].PluginID == records[j].PluginID {
			return records[i].PluginInstanceID < records[j].PluginInstanceID
		}
		return records[i].PluginID < records[j].PluginID
	})
	return records, nil
}

func (s *MemoryStore) SetEnableState(ctx context.Context, pluginInstanceID string, state EnableState, reason string, now time.Time) (PluginRecord, error) {
	if err := ValidateEnableState(state); err != nil {
		return PluginRecord{}, err
	}
	ownerEnvHash, err := environmentOwner(ctx)
	if err != nil {
		return PluginRecord{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := environmentRecordKey(ownerEnvHash, pluginInstanceID)
	record, ok := s.records[key]
	if !ok || record.DeletedAt != nil {
		return PluginRecord{}, ErrNotFound
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	record, err = PrepareEnableState(record, state, reason, now)
	if err != nil {
		return PluginRecord{}, err
	}
	s.records[key] = record
	return clonePluginRecord(record)
}

func (s *MemoryStore) CommitUninstall(ctx context.Context, req plugindata.CommitUninstallRequest) (plugindata.CommitUninstallResult, error) {
	ownerEnvHash, err := environmentOwner(ctx)
	if err != nil {
		return plugindata.CommitUninstallResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := environmentRecordKey(ownerEnvHash, req.PluginInstanceID)
	record, ok := s.records[key]
	if !ok || record.DeletedAt != nil {
		return plugindata.CommitUninstallResult{}, ErrNotFound
	}
	if req.ExpectedManagementRevision == 0 || record.ManagementRevision != req.ExpectedManagementRevision {
		return plugindata.CommitUninstallResult{}, &ManagementRevisionConflictError{PluginInstanceID: req.PluginInstanceID, Expected: req.ExpectedManagementRevision, Actual: record.ManagementRevision}
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	binding, hasBinding := s.dataBindings[key]
	record.ManagementRevision++
	record.RevokeEpoch++
	record.UpdatedAt = now
	record.DeletedAt = &now
	record.EnabledAt = nil
	s.records[key] = record
	delete(s.permissionGrants, key)
	delete(s.securityPolicies, key)
	if hasBinding {
		if req.DeleteData {
			delete(s.dataBindings, key)
		} else {
			binding.State = plugindata.BindingRetained
			binding.Revision++
			binding.RetainedAt = &now
			binding.ExpiresAt = cloneRegistryTime(req.RetainUntil)
			s.dataBindings[key] = binding
		}
	}
	return plugindata.CommitUninstallResult{ManagementRevision: record.ManagementRevision, RevokeEpoch: record.RevokeEpoch, DeletedAt: now}, nil
}

func (s *MemoryStore) AbortInstall(ctx context.Context, pluginInstanceID string) error {
	ownerEnvHash, err := environmentOwner(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := environmentRecordKey(ownerEnvHash, pluginInstanceID)
	if _, ok := s.records[key]; !ok {
		return ErrNotFound
	}
	delete(s.records, key)
	delete(s.permissionGrants, key)
	delete(s.securityPolicies, key)
	delete(s.dataBindings, key)
	return nil
}

func clonePluginRecord(record PluginRecord) (PluginRecord, error) {
	ownerEnvHash := record.OwnerEnvHash
	canonicalManifest := record.CanonicalManifest
	versionCanonicalManifests := make([]string, len(record.VersionHistory))
	for index := range record.VersionHistory {
		versionCanonicalManifests[index] = record.VersionHistory[index].CanonicalManifest
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return PluginRecord{}, err
	}
	var cloned PluginRecord
	if err := json.Unmarshal(raw, &cloned); err != nil {
		return PluginRecord{}, err
	}
	cloned.OwnerEnvHash = ownerEnvHash
	cloned.CanonicalManifest = canonicalManifest
	for index := range cloned.VersionHistory {
		cloned.VersionHistory[index].CanonicalManifest = versionCanonicalManifests[index]
	}
	return cloned, nil
}

func RunnablePluginRecord(record PluginRecord) bool {
	return ValidateRunnablePluginRecord(record) == nil
}

var ErrInvalidPackageSource = errors.New("invalid installed package source")

func ValidateRunnablePluginRecord(record PluginRecord) error {
	if err := manifest.Validate(record.Manifest); err != nil {
		return err
	}
	if !validPackageSourceProvenance(record.PackageSourceProvenance) {
		return ErrInvalidPackageSource
	}
	if record.DeletedAt != nil || !RunnableAuthorizationState(authorizationStateFromRecord(record)) {
		return fmt.Errorf("%w: installation is not authorized", security.ErrPolicyDenied)
	}
	return nil
}
