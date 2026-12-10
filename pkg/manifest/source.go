package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/floegence/redevplugin/v3/internal/canonicaljson"
	"github.com/floegence/redevplugin/v3/pkg/pluginidentity"
)

// SourceSchemaVersion identifies author input, never an installable package.
const SourceSchemaVersion = "redevplugin.source.v2"

// CompileSource generates the package manifest before bindings, build and hashing.
// Identity is provided by the publishing context, never by the source document.
// All other fields retain their exact authored presence and array order.
func CompileSource(raw []byte, identity pluginidentity.Identity) (Manifest, []byte, error) {
	canonical, err := canonicaljson.CanonicalJSON(raw)
	if err != nil {
		return Manifest{}, nil, err
	}
	var doc map[string]json.RawMessage
	if err = json.Unmarshal(canonical, &doc); err != nil {
		return Manifest{}, nil, err
	}
	var schema string
	if err = json.Unmarshal(doc["schema_version"], &schema); err != nil || schema != SourceSchemaVersion {
		return Manifest{}, nil, errors.New("expected redevplugin.source.v2 author manifest")
	}
	var app map[string]json.RawMessage
	if err = json.Unmarshal(doc["app"], &app); err != nil || app == nil {
		return Manifest{}, nil, errors.New("source app must be an object")
	}
	for key := range app {
		switch key {
		case "slug", "display_name", "version":
		default:
			return Manifest{}, nil, errors.New("source app accepts only slug, display_name and version")
		}
	}
	var slug string
	if err = json.Unmarshal(app["slug"], &slug); err != nil {
		return Manifest{}, nil, errors.New("app.slug is required")
	}
	if err = pluginidentity.ValidateSlug(slug); err != nil {
		return Manifest{}, nil, err
	}
	publisher := map[string]json.RawMessage{}
	if value, exists := doc["publisher"]; exists {
		if err = json.Unmarshal(value, &publisher); err != nil || publisher == nil {
			return Manifest{}, nil, errors.New("source publisher must be an object")
		}
	}
	for key := range publisher {
		if key != "display_name" {
			return Manifest{}, nil, errors.New("source publisher accepts display_name only; identity is generated")
		}
	}
	if identity.AppID == "" && identity.PublisherID == "" {
		identity = pluginidentity.Identity{PublisherID: "local.generated", AppID: slug}
	}
	if identity.AppID == "" || identity.PublisherID == "" {
		return Manifest{}, nil, errors.New("complete generated identity is required")
	}
	// The only supported publication namespace is the verified GitHub repository.
	if identity.PublisherID != "local.generated" || identity.AppID != slug {
		expectedSuffix := "." + slug
		if !bytes.HasSuffix([]byte(identity.AppID), []byte(expectedSuffix)) {
			return Manifest{}, nil, errors.New("generated identity does not match app.slug")
		}
		if err = pluginidentity.Validate(identity); err != nil {
			return Manifest{}, nil, err
		}
	}
	delete(app, "slug")
	app["app_id"], _ = json.Marshal(identity.AppID)
	publisher["publisher_id"], _ = json.Marshal(identity.PublisherID)
	doc["schema_version"], _ = json.Marshal(SchemaVersionV10)
	doc["app"], _ = json.Marshal(app)
	doc["publisher"], _ = json.Marshal(publisher)
	built, err := json.Marshal(doc)
	if err != nil {
		return Manifest{}, nil, err
	}
	return DecodeCanonical(bytes.NewReader(built))
}

// DecodeAuthorCanonical accepts author source or a complete package manifest for
// binding generation and local inspection. Package admission uses DecodeCanonical.
func DecodeAuthorCanonical(r io.Reader) (Manifest, []byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, (1<<20)+1))
	if err != nil {
		return Manifest{}, nil, err
	}
	var header struct {
		Schema string `json:"schema_version"`
	}
	if err = json.Unmarshal(raw, &header); err != nil {
		return Manifest{}, nil, err
	}
	if header.Schema == SourceSchemaVersion {
		return CompileSource(raw, pluginidentity.Identity{})
	}
	return DecodeCanonical(bytes.NewReader(raw))
}

// AuthorSource creates editable author input from a validated package manifest.
// It removes generated identifiers without changing unrelated declarations.
func AuthorSource(raw []byte, slug string) ([]byte, error) {
	if err := pluginidentity.ValidateSlug(slug); err != nil {
		return nil, err
	}
	_, canonical, err := DecodeCanonical(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	var doc map[string]json.RawMessage
	if err = json.Unmarshal(canonical, &doc); err != nil {
		return nil, err
	}
	var app, publisher map[string]json.RawMessage
	if err = json.Unmarshal(doc["app"], &app); err != nil {
		return nil, err
	}
	if err = json.Unmarshal(doc["publisher"], &publisher); err != nil {
		return nil, err
	}
	delete(app, "app_id")
	delete(publisher, "publisher_id")
	app["slug"], _ = json.Marshal(slug)
	doc["schema_version"], _ = json.Marshal(SourceSchemaVersion)
	doc["app"], _ = json.Marshal(app)
	doc["publisher"], _ = json.Marshal(publisher)
	source, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if _, _, err = CompileSource(source, pluginidentity.Identity{}); err != nil {
		return nil, err
	}
	return canonicaljson.CanonicalJSON(source)
}
