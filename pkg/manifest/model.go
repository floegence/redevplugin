package manifest

import "errors"

const (
	SchemaVersionV9  = "redevplugin.manifest.v9"
	SchemaVersionV10 = "redevplugin.manifest.v10"
)

type FeatureID string
type PermissionID string

const (
	FeatureStorageTransactions FeatureID = "storage.transactions.v1"
	FeatureSurfaceResources    FeatureID = "surface.resources.v1"
	FeatureSurfacePresentation FeatureID = "surface.presentation.v1"
	FeatureIOStream            FeatureID = "io.stream.v1"
	FeatureFSWorkspace         FeatureID = "fs.workspace.v1"
	FeatureFSHome              FeatureID = "fs.home.v1"
	FeatureFSEnvironment       FeatureID = "fs.environment.v1"
	FeatureFSWatch             FeatureID = "fs.watch.v1"
	FeatureFSSelected          FeatureID = "fs.selected.v1"
	FeatureNetHTTP             FeatureID = "net.http.v1"
	FeatureNetWebSocket        FeatureID = "net.websocket.v1"
	FeatureNetTCP              FeatureID = "net.tcp.v1"
	FeatureNetUDP              FeatureID = "net.udp.v1"
	FeatureProcessLocal        FeatureID = "process.local.v1"
	FeatureScopedAuthorization FeatureID = "authorization.scoped.v1"
	FeatureDataUpgrade         FeatureID = "data.upgrade.v1"
	FeatureBackgroundMethod    FeatureID = "background.method.v1"
	FeatureBackgroundInterval  FeatureID = "background.interval.v1"
)

const (
	PermissionFSWorkspaceRead    PermissionID = "fs.workspace.read"
	PermissionFSWorkspaceWrite   PermissionID = "fs.workspace.write"
	PermissionFSHomeRead         PermissionID = "fs.home.read"
	PermissionFSHomeWrite        PermissionID = "fs.home.write"
	PermissionFSEnvironmentRead  PermissionID = "fs.environment.read"
	PermissionFSEnvironmentWrite PermissionID = "fs.environment.write"
	PermissionFSSelectedRead     PermissionID = "fs.selected.read"
	PermissionFSSelectedWrite    PermissionID = "fs.selected.write"
	PermissionNetworkClient      PermissionID = "network.client"
	PermissionNetworkListen      PermissionID = "network.listen"
	PermissionProcessLocal       PermissionID = "process.local"
)

var ErrUnsupportedFeature = errors.New("UNSUPPORTED_FEATURE")
var ErrUnsupportedPermission = errors.New("UNSUPPORTED_PERMISSION")

type PublicAPIRequirement struct {
	Major            uint16      `json:"major"`
	RequiredFeatures []FeatureID `json:"required_features,omitempty"`
	OptionalFeatures []FeatureID `json:"optional_features,omitempty"`
}

func (m Manifest) RequiredFeatureIDs() []FeatureID {
	return append([]FeatureID(nil), m.API.RequiredFeatures...)
}

func (m Manifest) OptionalFeatureIDs() []FeatureID {
	return append([]FeatureID(nil), m.API.OptionalFeatures...)
}

func (m Manifest) PermissionIDs() []PermissionID {
	return append([]PermissionID(nil), m.Permissions...)
}
