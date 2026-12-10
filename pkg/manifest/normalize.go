package manifest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/floegence/redevplugin/v3/internal/canonicaljson"
)

func decodeCurrent(r io.Reader) (Manifest, []byte, error) {
	return decodeManifest(r, false)
}

// DecodeStoredCanonical reads exact persisted package identity, including the
// pre-Web v9 surface declarations released before 3.3. It never invents Web
// authority. Use DecodeCanonical for every package installation or execution.
// This data-retention reader is required while those installed records or their
// version/data history exist; it does not support the retired surface renderer.
func DecodeStoredCanonical(r io.Reader) (Manifest, []byte, error) {
	return decodeManifest(r, true)
}

func decodeManifest(r io.Reader, stored bool) (Manifest, []byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 1<<20+1))
	if err != nil {
		return Manifest{}, nil, err
	}
	if len(raw) == 0 || len(raw) > 1<<20 {
		return Manifest{}, nil, fmt.Errorf("manifest exceeds 1 MiB")
	}
	if stored {
		var header struct {
			SchemaVersion string `json:"schema_version"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			return Manifest{}, nil, err
		}
		if header.SchemaVersion == SchemaVersionV9 {
			canonical, err := canonicaljson.CanonicalJSON(raw)
			if err != nil {
				return Manifest{}, nil, err
			}
			decoded, err := decodeV9Stored(raw)
			if err != nil {
				return Manifest{}, nil, err
			}
			return decoded, canonical, nil
		}
	}
	canonical, err := canonicalManifestJSON(raw)
	if err != nil {
		return Manifest{}, nil, err
	}
	decoded, err := decodeV10(raw)
	if err != nil {
		return Manifest{}, nil, err
	}
	return decoded, canonical, nil
}

func canonicalManifestJSON(raw []byte) ([]byte, error) {
	var header struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, err
	}
	if header.SchemaVersion != SchemaVersionV10 {
		return nil, ValidationError{Field: "schema_version", Message: "unsupported manifest schema"}
	}
	return canonicaljson.CanonicalJSON(raw)
}

// CanonicalJSON returns the exact hash input for the current manifest.
func CanonicalJSON(raw []byte) ([]byte, error) { return canonicalManifestJSON(raw) }

// MarshalCanonical returns the current manifest wire representation. Package
// installation should retain the original canonical bytes; this encoder is for
// current in-memory records and deterministic tests only.
func MarshalCanonical(current Manifest) ([]byte, error) {
	if err := Validate(current); err != nil {
		return nil, err
	}
	document := v10Document{
		DataUpgrade:        current.DataUpgrade,
		SchemaVersion:      current.SchemaVersion,
		Publisher:          current.Publisher,
		App:                v10App{AppID: current.App.AppID, DisplayName: current.App.DisplayName, Version: current.App.Version},
		API:                current.API,
		Permissions:        append([]PermissionID{}, current.Permissions...),
		Surfaces:           append([]SurfaceSpec{}, current.Surfaces...),
		CapabilityBindings: append([]CapabilityBinding(nil), current.CapabilityBindings...),
		Workers:            []v9Worker{},
		Methods:            append([]MethodSpec{}, current.Methods...),
		Storage:            current.Storage,
		NetworkAccess:      current.NetworkAccess,
		Process:            current.Process,
		Background:         current.Background,
		Settings:           current.Settings,
		Intents:            append([]IntentSpec(nil), current.Intents...),
	}
	document.Presentation.Category = current.Presentation.Category
	document.Presentation.Icon = current.Presentation.Icon
	document.Presentation.Locales.Default = current.Presentation.DefaultLocale
	for _, worker := range current.Workers {
		document.Workers = append(document.Workers, v9Worker{WorkerID: worker.WorkerID, Artifact: worker.Artifact, Mode: worker.Mode, Scope: worker.Scope, MemoryLimitBytes: worker.MemoryLimitBytes})
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	return canonicalManifestJSON(raw)
}

type v10Document struct {
	DataUpgrade        *DataUpgradeSpec     `json:"data_upgrade,omitempty"`
	SchemaVersion      string               `json:"schema_version"`
	Publisher          Publisher            `json:"publisher"`
	App                v10App               `json:"app"`
	API                PublicAPIRequirement `json:"api"`
	Permissions        []PermissionID       `json:"permissions"`
	Presentation       v10Presentation      `json:"presentation"`
	Surfaces           []SurfaceSpec        `json:"surfaces"`
	CapabilityBindings []CapabilityBinding  `json:"capability_bindings,omitempty"`
	Workers            []v9Worker           `json:"workers"`
	Methods            []MethodSpec         `json:"methods"`
	Storage            *StorageSpec         `json:"storage,omitempty"`
	NetworkAccess      *NetworkAccessSpec   `json:"network_access,omitempty"`
	Process            *ProcessSpec         `json:"process,omitempty"`
	Background         *BackgroundSpec      `json:"background,omitempty"`
	Settings           *SettingsSpec        `json:"settings,omitempty"`
	Intents            []IntentSpec         `json:"intents,omitempty"`
}

type v9StoredDocument struct {
	DataUpgrade        *DataUpgradeSpec     `json:"data_upgrade,omitempty"`
	SchemaVersion      string               `json:"schema_version"`
	Publisher          Publisher            `json:"publisher"`
	Plugin             v9Plugin             `json:"plugin"`
	API                PublicAPIRequirement `json:"api"`
	Permissions        []PermissionID       `json:"permissions"`
	Presentation       v9Presentation       `json:"presentation"`
	Surfaces           []SurfaceSpec        `json:"surfaces"`
	CapabilityBindings []CapabilityBinding  `json:"capability_bindings,omitempty"`
	Workers            []v9Worker           `json:"workers"`
	Methods            []MethodSpec         `json:"methods"`
	Storage            *StorageSpec         `json:"storage,omitempty"`
	NetworkAccess      *NetworkAccessSpec   `json:"network_access,omitempty"`
	Process            *ProcessSpec         `json:"process,omitempty"`
	Background         *BackgroundSpec      `json:"background,omitempty"`
	Settings           *SettingsSpec        `json:"settings,omitempty"`
	Intents            []IntentSpec         `json:"intents,omitempty"`
}

type v9Plugin struct {
	PluginID    string `json:"plugin_id"`
	DisplayName string `json:"display_name"`
	Version     string `json:"version"`
}

type v10App struct {
	AppID       string `json:"app_id"`
	DisplayName string `json:"display_name"`
	Version     string `json:"version"`
}

func decodeV9Stored(raw []byte) (Manifest, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Manifest{}, err
	}
	if value, present := fields["data_upgrade"]; present && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return Manifest{}, ValidationError{Field: "data_upgrade", Message: "must be an object when present"}
	}
	var document v9StoredDocument
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return Manifest{}, err
	}
	if document.SchemaVersion != SchemaVersionV9 {
		return Manifest{}, ValidationError{Field: "schema_version", Message: "stored reader only accepts redevplugin.manifest.v9"}
	}
	for _, required := range []struct {
		field   string
		present bool
	}{
		{field: "permissions", present: document.Permissions != nil},
		{field: "surfaces", present: document.Surfaces != nil},
		{field: "workers", present: document.Workers != nil},
		{field: "methods", present: document.Methods != nil},
	} {
		if !required.present {
			return Manifest{}, ValidationError{Field: required.field, Message: "is required"}
		}
	}
	normalizedAPI, err := normalizePublicAPI(document.API)
	if err != nil {
		return Manifest{}, err
	}
	permissions, err := normalizePermissions(document.Permissions)
	if err != nil {
		return Manifest{}, err
	}
	current := Manifest{
		DataUpgrade:        document.DataUpgrade,
		SchemaVersion:      SchemaVersionV9,
		Publisher:          document.Publisher,
		App:                App{AppID: document.Plugin.PluginID, DisplayName: document.Plugin.DisplayName, Version: document.Plugin.Version},
		API:                normalizedAPI,
		Permissions:        permissions,
		Presentation:       PresentationSpec{Category: document.Presentation.Category, DefaultLocale: document.Presentation.Locales.Default, Summary: document.Plugin.DisplayName, Description: []string{document.Plugin.DisplayName}, Highlights: []string{}, Keywords: []string{document.Plugin.DisplayName}, Localizations: []PresentationLocalizationSpec{}, Icon: document.Presentation.Icon},
		Surfaces:           document.Surfaces,
		CapabilityBindings: document.CapabilityBindings,
		Methods:            document.Methods,
		Storage:            document.Storage,
		NetworkAccess:      document.NetworkAccess,
		Process:            document.Process,
		Background:         document.Background,
		Settings:           document.Settings,
		Intents:            document.Intents,
	}
	for _, worker := range document.Workers {
		current.Workers = append(current.Workers, WorkerSpec{WorkerID: worker.WorkerID, Artifact: worker.Artifact, Mode: worker.Mode, Scope: worker.Scope, MemoryLimitBytes: worker.MemoryLimitBytes})
	}
	preWeb := false
	if len(current.Surfaces) > 0 && current.Surfaces[0].Web.Root == "" {
		var surfaces []map[string]json.RawMessage
		if err := json.Unmarshal(fields["surfaces"], &surfaces); err != nil {
			return Manifest{}, err
		}
		preWeb = true
		for _, surface := range surfaces {
			if _, present := surface["web"]; present {
				preWeb = false
			}
		}
	}
	validation := current
	validation.SchemaVersion = SchemaVersionV10
	if err := validate(validation, preWeb); err != nil {
		return Manifest{}, err
	}
	return current, nil
}

type v9Presentation struct {
	Category AppCategory           `json:"category,omitempty"`
	Icon     *PresentationIconSpec `json:"icon,omitempty"`
	Locales  struct {
		Default string `json:"default"`
	} `json:"locales"`
}

type v10Presentation struct {
	Category AppCategory           `json:"category,omitempty"`
	Icon     *PresentationIconSpec `json:"icon,omitempty"`
	Locales  struct {
		Default string `json:"default"`
	} `json:"locales"`
}

type v9Worker struct {
	WorkerID         string     `json:"worker_id"`
	Artifact         string     `json:"artifact"`
	Mode             WorkerMode `json:"mode"`
	Scope            string     `json:"scope"`
	MemoryLimitBytes int64      `json:"memory_limit_bytes"`
}

func decodeV10(raw []byte) (Manifest, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Manifest{}, err
	}
	if value, present := fields["data_upgrade"]; present && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return Manifest{}, ValidationError{Field: "data_upgrade", Message: "must be an object when present"}
	}
	var document v10Document
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return Manifest{}, err
	}
	if document.SchemaVersion != SchemaVersionV10 {
		return Manifest{}, ValidationError{Field: "schema_version", Message: "must be redevplugin.manifest.v10"}
	}
	for _, required := range []struct {
		field   string
		present bool
	}{
		{field: "permissions", present: document.Permissions != nil},
		{field: "surfaces", present: document.Surfaces != nil},
		{field: "workers", present: document.Workers != nil},
		{field: "methods", present: document.Methods != nil},
	} {
		if !required.present {
			return Manifest{}, ValidationError{Field: required.field, Message: "is required"}
		}
	}
	normalizedAPI, err := normalizePublicAPI(document.API)
	if err != nil {
		return Manifest{}, err
	}
	permissions, err := normalizePermissions(document.Permissions)
	if err != nil {
		return Manifest{}, err
	}
	current := Manifest{
		DataUpgrade:        document.DataUpgrade,
		SchemaVersion:      SchemaVersionV10,
		Publisher:          document.Publisher,
		App:                App{AppID: document.App.AppID, DisplayName: document.App.DisplayName, Version: document.App.Version},
		API:                normalizedAPI,
		Permissions:        permissions,
		Presentation:       PresentationSpec{Category: document.Presentation.Category, DefaultLocale: document.Presentation.Locales.Default, Summary: document.App.DisplayName, Description: []string{document.App.DisplayName}, Highlights: []string{}, Keywords: []string{document.App.DisplayName}, Localizations: []PresentationLocalizationSpec{}, Icon: document.Presentation.Icon},
		Surfaces:           document.Surfaces,
		CapabilityBindings: document.CapabilityBindings,
		Methods:            document.Methods,
		Storage:            document.Storage,
		NetworkAccess:      document.NetworkAccess,
		Process:            document.Process,
		Background:         document.Background,
		Settings:           document.Settings,
		Intents:            document.Intents,
	}
	for _, worker := range document.Workers {
		current.Workers = append(current.Workers, WorkerSpec{WorkerID: worker.WorkerID, Artifact: worker.Artifact, Mode: worker.Mode, Scope: worker.Scope, MemoryLimitBytes: worker.MemoryLimitBytes})
	}
	if err := validate(current, false); err != nil {
		return Manifest{}, err
	}
	return current, nil
}

func normalizePublicAPI(api PublicAPIRequirement) (PublicAPIRequirement, error) {
	if api.Major != PluginAPIMajor {
		return PublicAPIRequirement{}, ValidationError{Field: "api.major", Message: "must be 1"}
	}
	normalized := PublicAPIRequirement{Major: api.Major}
	seen := map[FeatureID]string{}
	for _, feature := range api.RequiredFeatures {
		if !knownFeature(feature) {
			return PublicAPIRequirement{}, fmt.Errorf("%w: %s", ErrUnsupportedFeature, feature)
		}
		if prior := seen[feature]; prior != "" {
			return PublicAPIRequirement{}, ValidationError{Field: "api.required_features", Message: "must not contain duplicates"}
		}
		seen[feature] = "required"
		normalized.RequiredFeatures = append(normalized.RequiredFeatures, feature)
	}
	for _, feature := range api.OptionalFeatures {
		if !knownFeature(feature) {
			continue
		}
		if prior := seen[feature]; prior != "" {
			return PublicAPIRequirement{}, ValidationError{Field: "api.optional_features", Message: "must not duplicate required or optional features"}
		}
		seen[feature] = "optional"
		normalized.OptionalFeatures = append(normalized.OptionalFeatures, feature)
	}
	sort.Slice(normalized.RequiredFeatures, func(i, j int) bool { return normalized.RequiredFeatures[i] < normalized.RequiredFeatures[j] })
	sort.Slice(normalized.OptionalFeatures, func(i, j int) bool { return normalized.OptionalFeatures[i] < normalized.OptionalFeatures[j] })
	return normalized, nil
}

func knownFeature(feature FeatureID) bool {
	switch feature {
	case FeatureBackgroundInterval, FeatureSurfaceResources, FeatureSurfacePresentation, FeatureStorageTransactions:
		return true
	case FeatureIOStream, FeatureFSWorkspace, FeatureFSHome, FeatureFSEnvironment, FeatureFSWatch, FeatureFSSelected, FeatureNetHTTP, FeatureNetWebSocket, FeatureNetTCP, FeatureNetUDP, FeatureProcessLocal, FeatureScopedAuthorization, FeatureBackgroundMethod, FeatureDataUpgrade:
		return true
	default:
		return false
	}
}

func normalizePermissions(values []PermissionID) ([]PermissionID, error) {
	seen := map[PermissionID]struct{}{}
	result := make([]PermissionID, 0, len(values))
	for _, value := range values {
		if !knownPermission(value) {
			return nil, fmt.Errorf("%w: %s", ErrUnsupportedPermission, value)
		}
		if _, ok := seen[value]; ok {
			return nil, ValidationError{Field: "permissions", Message: "must not contain duplicates"}
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result, nil
}

func knownPermission(value PermissionID) bool {
	switch value {
	case PermissionFSWorkspaceRead, PermissionFSWorkspaceWrite, PermissionFSHomeRead, PermissionFSHomeWrite, PermissionFSEnvironmentRead, PermissionFSEnvironmentWrite, PermissionFSSelectedRead, PermissionFSSelectedWrite, PermissionNetworkClient, PermissionNetworkListen, PermissionProcessLocal:
		return true
	default:
		return false
	}
}
