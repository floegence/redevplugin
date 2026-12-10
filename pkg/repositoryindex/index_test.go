package repositoryindex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validIndex() Index {
	return Index{SchemaVersion: SchemaVersion, Targets: []Target{{Ecosystem: "redevplugin", Host: "redeven", Apps: []App{{Slug: "weather", Path: "apps/weather", Manifest: "manifest.json", Release: &Release{TagTemplate: "weather-v{version}", PackageAssetTemplate: "weather-{version}.redevplugin"}}}}}}
}

func TestDecodeAndRender(t *testing.T) {
	raw, err := json.Marshal(validIndex())
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Targets[0].Apps[0].Slug != "weather" {
		t.Fatalf("unexpected app: %#v", got)
	}
	if value, err := Render("redeven-weather-v{version}", "1.2.3"); err != nil || value != "redeven-weather-v1.2.3" {
		t.Fatalf("render=%q err=%v", value, err)
	}
}

func TestIndependentReleaseAssetsAndPackageOnlyIndex(t *testing.T) {
	raw := []byte(`{"schema_version":"redevplugin.repository-index.v2","targets":[{"ecosystem":"redevplugin","host":"redeven","apps":[{"slug":"alpha","path":"alpha","manifest":"manifest.json","release":{"tag_template":"alpha-v{version}","package_asset_template":"app-{version}.redevplugin"}},{"slug":"beta","path":"beta","manifest":"manifest.json","release":{"tag_template":"beta-v{version}","package_asset_template":"app-{version}.redevplugin"}}]}]}`)
	index, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	index.Targets[0].Apps[1].Release.TagTemplate = "alpha-v{version}"
	if err := Validate(index); err == nil {
		t.Fatal("accepted two apps sharing a release namespace")
	}
}

func TestDecodeRejectsAmbiguousOrUnsafeInput(t *testing.T) {
	cases := []string{
		`{"schema_version":"redevplugin.repository-index.v2","schema_version":"redevplugin.repository-index.v2","targets":[]}`,
		`{"schema_version":"redevplugin.repository-index.v2","targets":[]}`,
		`{"schema_version":"redevplugin.repository-index.v2","targets":[{"ecosystem":"redevplugin","host":"redeven","apps":[{"slug":"x","path":"../outside","manifest":"manifest.json","release":{"tag_template":"v{version}","package_asset_template":"x-{version}.redevplugin"}}]}]}`,
		`{"schema_version":"redevplugin.repository-index.v2","targets":[{"ecosystem":"redevplugin","host":"redeven","apps":[{"slug":"x","app_id":"github.repo.42.x","path":"x","manifest":"manifest.json","release":{"tag_template":"x-v{version}","package_asset_template":"x-{version}.redevplugin"}}]}]}`,
	}
	for _, raw := range cases {
		if _, err := Decode([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid input: %s", raw)
		}
	}
}

func TestStrictShapeAndStableVersion(t *testing.T) {
	raw, _ := json.Marshal(validIndex())
	for _, invalid := range []string{
		strings.Replace(string(raw), `"host":"redeven"`, `"Host":"redeven"`, 1),
		strings.Replace(string(raw), `"host":"redeven"`, `"host":null`, 1),
		strings.Replace(string(raw), `"ecosystem":"redevplugin"`, `"ecosystem":"other"`, 1),
		strings.Replace(string(raw), `"manifest":"manifest.json"`, `"manifest":"."`, 1),
	} {
		if _, err := Decode([]byte(invalid)); err == nil {
			t.Fatalf("accepted %s", invalid)
		}
	}
	for _, value := range []string{"1.0", "01.0.0", "1.0.0-rc.1", "1.0.0+build", "1.0.0/other"} {
		if _, err := Render("v{version}", value); err == nil {
			t.Fatalf("accepted version %q", value)
		}
	}
	if got, err := VersionFromTag("plugin-v{version}", "plugin-v1.2.3"); err != nil || got != "1.2.3" {
		t.Fatalf("tag version %q: %v", got, err)
	}
	if _, err := VersionFromTag("plugin-v{version}", "other-plugin-v1.2.3"); err == nil {
		t.Fatal("accepted unanchored tag")
	}
}

func TestEntryDigestIndependentOfSiblings(t *testing.T) {
	index := validIndex()
	app := index.Targets[0].Apps[0]
	first, err := EntryDigest("redeven", app)
	if err != nil {
		t.Fatal(err)
	}
	index.Targets[0].Apps = append(index.Targets[0].Apps, App{Slug: "other"})
	second, err := EntryDigest("redeven", index.Targets[0].Apps[0])
	if err != nil || first != second {
		t.Fatalf("digest changed: %q %q %v", first, second, err)
	}
	app.Path = "other"
	third, err := EntryDigest("redeven", app)
	if err != nil || third == first {
		t.Fatalf("changed policy did not change digest: %v", err)
	}
}

func TestRejectCollidingReleaseNamespaces(t *testing.T) {
	index := validIndex()
	other := index.Targets[0].Apps[0]
	other.Slug = "other"
	index.Targets[0].Apps = append(index.Targets[0].Apps, other)
	if err := Validate(index); err == nil {
		t.Fatal("accepted colliding release assets")
	}
	other.Release = &Release{TagTemplate: "other-v{version}", PackageAssetTemplate: "other-{version}.redevplugin"}
	index.Targets[0].Apps[1] = other
	if err := Validate(index); err != nil {
		t.Fatal(err)
	}
}

func TestSharedTemplateFixtures(t *testing.T) {
	raw, err := os.ReadFile("../../spec/plugin/repository-index-fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Templates       []struct{ Template, Version, Tag string } `json:"templates"`
		InvalidVersions []string                                  `json:"invalid_versions"`
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	for _, item := range fixtures.Templates {
		if got, err := Render(item.Template, item.Version); err != nil || got != item.Tag {
			t.Fatalf("render %q: %q %v", item.Template, got, err)
		}
		if got, err := VersionFromTag(item.Template, item.Tag); err != nil || got != item.Version {
			t.Fatalf("match %q: %q %v", item.Tag, got, err)
		}
	}
	for _, value := range fixtures.InvalidVersions {
		if _, err := Render("v{version}", value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}

func TestRepositoryRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".redevplugin"), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(validIndex())
	outside := filepath.Join(t.TempDir(), "index.json")
	if err := os.WriteFile(outside, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, IndexPath)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root); err == nil {
		t.Fatal("accepted symlink index")
	}
}

func TestValidateRepositoryChecksManifestIdentity(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "apps", "weather"), 0o755); err != nil {
		t.Fatal(err)
	}
	index := validIndex()
	index.Targets[0].Apps[0].Path = "apps/weather"
	index.Targets[0].Apps[0].Manifest = "manifest.json"
	raw, _ := json.Marshal(index)
	if err := os.MkdirAll(filepath.Dir(filepath.Join(root, IndexPath)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, IndexPath), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := `{"schema_version":"redevplugin.source.v2","publisher":{"display_name":"Example"},"app":{"slug":"weather","display_name":"Weather","version":"1.0.0"},"api":{"major":1,"optional_features":[]},"permissions":[],"presentation":{"locales":{"default":"en-US"}},"surfaces":[],"workers":[],"methods":[]}`
	if err := os.WriteFile(filepath.Join(root, "apps/weather/manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateRepository(root); err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(manifest, "weather", "other", 1)
	if err := os.WriteFile(filepath.Join(root, "apps/weather/manifest.json"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateRepository(root); err == nil {
		t.Fatal("accepted mismatched manifest identity")
	}
}

func TestResolveGitHubIdentityDoesNotMutateAuthorIndex(t *testing.T) {
	raw := validIndex()
	for _, id := range []int64{42, 43} {
		resolved, err := ResolveGitHub(raw, id)
		if err != nil {
			t.Fatal(err)
		}
		if resolved.RepositoryID != id || resolved.Targets[0].Apps[0].AppID == "" {
			t.Fatal(resolved)
		}
		if raw.Targets[0].Apps[0].AppID != "" || raw.RepositoryID != 0 {
			t.Fatal("source index changed")
		}
		resolved.Targets[0].Apps[0].AppID = "github.repo.99.weather"
		if err := Validate(resolved); err == nil {
			t.Fatal("foreign generated identity accepted")
		}
	}
	source, _ := json.Marshal(raw)
	malicious := strings.Replace(string(source), `"slug":"weather"`, `"slug":"weather","app_id":"github.repo.42.weather"`, 1)
	if _, err := Decode([]byte(malicious)); err == nil {
		t.Fatal("author supplied identity accepted")
	}
}
