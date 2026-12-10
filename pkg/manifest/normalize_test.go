package manifest

import (
	"bytes"
	"strings"
	"testing"
)

func v10TestManifest(extra string) []byte {
	return []byte(`{"schema_version":"redevplugin.manifest.v10","publisher":{"publisher_id":"example","display_name":"Example"},"app":{"app_id":"com.example.v10","display_name":"V10","version":"1.0.0"},"api":{"major":1,"optional_features":[]},"permissions":[],"presentation":{"locales":{"default":"en-US"}},"surfaces":[],"workers":[],"methods":[],"storage":{"stores":[]}` + extra + `}`)
}

func TestV10UnknownFieldIsRejected(t *testing.T) {
	withUnknown := v10TestManifest(`,"future":{"nested":true}`)
	if _, err := Decode(bytes.NewReader(withUnknown)); err == nil {
		t.Fatal("Decode() accepted unknown field")
	}
}

func TestV9ProcessDeclarationRequiresFeatureAndPermission(t *testing.T) {
	raw := []byte(`{"schema_version":"redevplugin.manifest.v10","publisher":{"publisher_id":"example"},"app":{"app_id":"com.example.process","display_name":"Process","version":"1.0.0"},"api":{"major":1,"required_features":["process.local.v1"]},"permissions":["process.local"],"presentation":{"locales":{"default":"en-US"}},"surfaces":[],"workers":[],"methods":[],"process":{"resource_limits":{"output_buffer_bytes":1024,"max_runtime_ms":1000}}}`)
	decoded, err := Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Process == nil || decoded.RequiredFeatureIDs()[0] != FeatureProcessLocal || decoded.Permissions[0] != PermissionProcessLocal {
		t.Fatalf("process declaration was not normalized: %#v", decoded)
	}
	missingFeature := bytes.Replace(raw, []byte(`"required_features":["process.local.v1"]`), []byte(`"required_features":[]`), 1)
	if _, err := Decode(bytes.NewReader(missingFeature)); err == nil {
		t.Fatal("process declaration without feature was accepted")
	}
}

func TestV10RejectsDuplicateKeysAndNonCanonicalNumbers(t *testing.T) {
	duplicate := bytes.Replace(v10TestManifest(""), []byte(`"app_id":"com.example.v10"`), []byte(`"app_id":"com.example.v10","app_id":"duplicate"`), 1)
	if _, err := Decode(bytes.NewReader(duplicate)); err == nil || !strings.Contains(err.Error(), "duplicate JSON field") {
		t.Fatalf("duplicate key error = %v", err)
	}
	nonCanonical := bytes.Replace(v10TestManifest(""), []byte(`"major":1`), []byte(`"major":1e0`), 1)
	if _, err := Decode(bytes.NewReader(nonCanonical)); err == nil || !strings.Contains(err.Error(), "non-canonical JSON number") {
		t.Fatalf("non-canonical number error = %v", err)
	}
}

func TestDecodeCanonicalPreservesSignedWireRepresentation(t *testing.T) {
	raw := bytes.Replace(v10TestManifest(""), []byte(`"permissions":[]`), []byte(`"permissions":["fs.workspace.write","fs.workspace.read"]`), 1)
	decoded, canonical, err := DecodeCanonical(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Permissions[0] != PermissionFSWorkspaceRead {
		t.Fatal("decoded permissions must retain their normalized order")
	}
	if !bytes.Contains(canonical, []byte(`"permissions":["fs.workspace.write","fs.workspace.read"]`)) {
		t.Fatal("canonical bytes must retain signed array order")
	}
	if bytes.Contains(canonical, []byte(`"capability_bindings"`)) {
		t.Fatal("canonical bytes must not add omitted fields from normalized values")
	}
	_, repeated, err := DecodeCanonical(bytes.NewReader(canonical))
	if err != nil || !bytes.Equal(repeated, canonical) {
		t.Fatalf("canonical decode is not stable: %v", err)
	}
}

func TestDecodeCanonicalNeverReturnsBytesForInvalidManifest(t *testing.T) {
	for name, raw := range map[string][]byte{
		"unknown field":    v10TestManifest(`,"unknown":true`),
		"duplicate key":    bytes.Replace(v10TestManifest(""), []byte(`"app_id":"com.example.v10"`), []byte(`"app_id":"com.example.v10","app_id":"duplicate"`), 1),
		"invalid number":   bytes.Replace(v10TestManifest(""), []byte(`"major":1`), []byte(`"major":1e0`), 1),
		"invalid contract": bytes.Replace(v10TestManifest(""), []byte(`"major":1`), []byte(`"major":2`), 1),
		"trailing value":   append(v10TestManifest(""), []byte(`{}`)...),
		"oversized":        bytes.Repeat([]byte(" "), (1<<20)+1),
	} {
		t.Run(name, func(t *testing.T) {
			_, canonical, err := DecodeCanonical(bytes.NewReader(raw))
			if err == nil || canonical != nil {
				t.Fatalf("invalid manifest returned canonical bytes: %q, error: %v", canonical, err)
			}
		})
	}
}

func TestFirstPresentationFeatureIsExplicitAndClosed(t *testing.T) {
	for _, feature := range []string{"surface.presentation.v1", "surface.presentation.v2"} {
		raw := bytes.Replace(v10TestManifest(""), []byte(`"optional_features":[]`), []byte(`"required_features":["`+feature+`"]`), 1)
		decoded, err := Decode(bytes.NewReader(raw))
		if feature == "surface.presentation.v1" {
			if err != nil || len(decoded.RequiredFeatureIDs()) != 1 || string(decoded.RequiredFeatureIDs()[0]) != feature {
				t.Fatalf("explicit first presentation requirement = %#v, %v", decoded, err)
			}
		} else if err == nil {
			t.Fatal("unknown first presentation feature was accepted")
		}
	}
}
