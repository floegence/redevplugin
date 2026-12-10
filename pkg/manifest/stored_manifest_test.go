package manifest

import (
	"bytes"
	"strings"
	"testing"
)

func TestDecodeStoredCanonicalProjectsV9WithoutChangingSignedBytes(t *testing.T) {
	raw := []byte(`{"schema_version":"redevplugin.manifest.v9","publisher":{"publisher_id":"example"},"plugin":{"plugin_id":"com.example.retained","display_name":"Retained","version":"1.0.0"},"api":{"major":1,"optional_features":[]},"permissions":[],"presentation":{"locales":{"default":"en-US"}},"surfaces":[{"surface_id":"old.view","kind":"view","label":"Old","entry":"ui/index.html"}],"workers":[],"methods":[]}`)
	decoded, canonical, err := DecodeStoredCanonical(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.SchemaVersion != SchemaVersionV9 || decoded.App.AppID != "com.example.retained" || decoded.App.DisplayName != "Retained" {
		t.Fatalf("stored identity projection = %#v", decoded)
	}
	if !strings.Contains(string(canonical), `"plugin":{"display_name":"Retained","plugin_id":"com.example.retained"`) || strings.Contains(string(canonical), `"app"`) {
		t.Fatalf("stored canonical bytes were rewritten: %s", canonical)
	}
	if _, err := Decode(bytes.NewReader(canonical)); err == nil {
		t.Fatal("stored v9 package became current admission input")
	}
}

func TestDecodeStoredCanonicalDoesNotAdmitPreWebV10(t *testing.T) {
	raw := []byte(strings.Replace(string(currentOnlyManifestJSON("")), `"surfaces":[]`, `"surfaces":[{"surface_id":"old.view","kind":"view","label":"Old","entry":"ui/index.html"}]`, 1))
	if _, _, err := DecodeStoredCanonical(bytes.NewReader(raw)); err == nil {
		t.Fatal("stored reader accepted a pre-Web v10 manifest")
	}
}
