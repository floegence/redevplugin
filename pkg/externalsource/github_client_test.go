package externalsource

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type githubRoundTripFunc func(*http.Request) (*http.Response, error)

func (function githubRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type githubAPIRequestSnapshot struct {
	Scheme      string
	Host        string
	EscapedPath string
	Header      http.Header
}

func githubJSONResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json; charset=utf-8"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestGitHubRepositoryIdentityUsesObservedRepository(t *testing.T) {
	for _, item := range []struct {
		name, body string
		valid      bool
	}{
		{"valid", `{"id":42,"name":"Plugin","owner":{"login":"Example"}}`, true},
		{"missing", `{"name":"plugin","owner":{"login":"example"}}`, false},
		{"unsafe", `{"id":9007199254740992,"name":"plugin","owner":{"login":"example"}}`, false},
		{"owner", `{"id":42,"name":"plugin","owner":{"login":"impostor"}}`, false},
		{"repository", `{"id":42,"name":"other","owner":{"login":"example"}}`, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: githubRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.URL.String() != "https://api.github.com/repos/example/plugin" {
					t.Fatalf("unexpected endpoint: %s", request.URL)
				}
				return githubJSONResponse(item.body), nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			id, err := client.RepositoryID(context.Background(), "https://github.com/example/plugin")
			if item.valid {
				if err != nil || id != 42 {
					t.Fatalf("identity: %d %v", id, err)
				}
			} else if err == nil {
				t.Fatal("accepted invalid repository response")
			}
		})
	}
}

func TestGitHubRESTReleaseClientResolvesTaggedReleaseAndStableIdentity(t *testing.T) {
	const resolvedSHA = "0123456789abcdef0123456789abcdef01234567"
	var mu sync.Mutex
	var requests []githubAPIRequestSnapshot
	transport := githubRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		mu.Lock()
		requests = append(requests, githubAPIRequestSnapshot{
			Scheme: request.URL.Scheme, Host: request.URL.Host, EscapedPath: request.URL.EscapedPath(), Header: request.Header.Clone(),
		})
		mu.Unlock()
		switch request.URL.EscapedPath() {
		case "/repos/example/plugin":
			return githubJSONResponse(`{"id":101,"name":"Plugin","owner":{"login":"Example"},"ignored_by_projection":true}`), nil
		case "/repos/example/plugin/releases/tags/v2.0.1":
			return githubJSONResponse(`{
  "id":202,
  "tag_name":"v2.0.1",
  "target_commitish":"main",
  "assets":[
    {"id":303,"name":"plugin.redevplugin","browser_download_url":"https://github.com/example/plugin/releases/download/v2.0.1/plugin.redevplugin","size":4096,"content_type":"application/octet-stream"},
    {"id":304,"name":"checksums.txt","browser_download_url":"https://github.com/example/plugin/releases/download/v2.0.1/checksums.txt","size":128}
  ]
}`), nil
		case "/repos/example/plugin/commits/v2.0.1":
			return githubJSONResponse(`{"sha":"` + resolvedSHA + `","commit":{"message":"release"}}`), nil
		default:
			t.Fatalf("unexpected GitHub API path %q", request.URL.EscapedPath())
			return nil, errors.New("unexpected request")
		}
	})
	client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{
		Token: "github_pat_example", UserAgent: "redeven-test/1.0", Transport: transport,
	})
	if err != nil {
		t.Fatal(err)
	}

	release, err := client.ReleaseByTag(context.Background(), "Example", "Plugin", "v2.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if release.RepositoryID != 101 || release.ReleaseID != 202 || release.Tag != "v2.0.1" || release.ResolvedCommitSHA != resolvedSHA {
		t.Fatalf("release identity = %#v", release)
	}
	if len(release.Assets) != 2 || release.Assets[0] != (GitHubReleaseAsset{
		AssetID: 303, Name: "plugin.redevplugin",
		DownloadURL: "https://github.com/example/plugin/releases/download/v2.0.1/plugin.redevplugin", Size: 4096,
	}) {
		t.Fatalf("release assets = %#v", release.Assets)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 3 {
		t.Fatalf("GitHub API requests = %#v", requests)
	}
	for _, request := range requests {
		if request.Scheme != "https" || request.Host != "api.github.com" {
			t.Fatalf("GitHub API request escaped fixed origin: %#v", request)
		}
		if request.Header.Get("Authorization") != "Bearer github_pat_example" || request.Header.Get("User-Agent") != "redeven-test/1.0" ||
			request.Header.Get("Accept") != "application/vnd.github+json" || request.Header.Get("Accept-Encoding") != "identity" ||
			request.Header.Get("X-GitHub-Api-Version") != githubAPIVersion {
			t.Fatalf("GitHub API request headers = %#v", request.Header)
		}
	}
}

func TestGitHubRESTReleaseClientEscapesTagAndRevalidatesCommitSHA(t *testing.T) {
	const requestedSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	var paths []string
	transport := githubRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		paths = append(paths, request.URL.EscapedPath())
		switch request.URL.EscapedPath() {
		case "/repos/example/plugin":
			return githubJSONResponse(`{"id":1,"name":"plugin","owner":{"login":"example"}}`), nil
		case "/repos/example/plugin/releases/tags/v2.0%2Fstable":
			return githubJSONResponse(`{"id":2,"tag_name":"v2.0/stable","target_commitish":"` + requestedSHA + `","assets":[]}`), nil
		case "/repos/example/plugin/commits/v2.0%2Fstable":
			return githubJSONResponse(`{"sha":"` + requestedSHA + `"}`), nil
		default:
			t.Fatalf("unexpected GitHub API path %q", request.URL.EscapedPath())
			return nil, errors.New("unexpected request")
		}
	})
	client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}

	release, err := client.ReleaseByTag(context.Background(), "example", "plugin", "v2.0/stable")
	if err != nil {
		t.Fatal(err)
	}
	if release.ResolvedCommitSHA != requestedSHA || len(paths) != 3 || paths[2] != "/repos/example/plugin/commits/v2.0%2Fstable" {
		t.Fatalf("release=%#v paths=%#v", release, paths)
	}
}

func TestGitHubRESTReleaseClientRejectsRedirectWithoutCredentialLeak(t *testing.T) {
	var requests []*http.Request
	transport := githubRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests = append(requests, request.Clone(request.Context()))
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": {"https://attacker.example/steal"}},
			Body:       io.NopCloser(strings.NewReader("redirect")),
		}, nil
	})
	client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Token: "github_pat_secret", Transport: transport})
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.ReleaseByTag(context.Background(), "example", "plugin", "v2.0.1")
	if CodeOf(err) != ErrorGitHubRelease {
		t.Fatalf("redirect error code=%q err=%v", CodeOf(err), err)
	}
	if len(requests) != 1 || requests[0].URL.Host != "api.github.com" || requests[0].Header.Get("Authorization") != "Bearer github_pat_secret" {
		t.Fatalf("redirect requests = %#v", requests)
	}
	if strings.Contains(err.Error(), "github_pat_secret") || strings.Contains(err.Error(), "attacker.example") {
		t.Fatalf("redirect error leaked credential or target: %v", err)
	}
}

func TestGitHubRateLimitPausesOnlyTheAffectedClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		options := GitHubRESTReleaseClientOptions{Transport: githubRoundTripFunc(func(*http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				response := githubJSONResponse(`{}`)
				response.StatusCode = 429
				response.Header.Set("Retry-After", "10")
				return response, nil
			}
			return githubJSONResponse(`{"id":1,"name":"apps","owner":{"login":"example"}}`), nil
		})}
		client, err := NewGitHubRESTReleaseClient(options)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.RepositoryIndex(t.Context(), "example", "apps")
		if RetryAfterOf(err) != 10*time.Second {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Second)
		_, err = client.ReleaseTags(t.Context(), "another", "repo")
		if calls != 1 || RetryAfterOf(err) != 7*time.Second {
			t.Fatalf("unexpected request or delay: calls=%d delay=%s", calls, RetryAfterOf(err))
		}
		other, err := NewGitHubRESTReleaseClient(options)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := other.RepositoryID(t.Context(), "https://github.com/example/apps"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(7 * time.Second)
		if _, err := client.RepositoryID(t.Context(), "https://github.com/example/apps"); err != nil || calls != 3 {
			t.Fatalf("resume: calls=%d err=%v", calls, err)
		}
	})
}

func TestGitHubRESTReleaseFailureEvidence(t *testing.T) {
	for _, test := range []struct {
		name                    string
		status                  int
		remaining, reset, retry string
		code                    ErrorCode
		delay                   time.Duration
	}{
		{"primary", 403, "0", "1797216911", "", "external_source_github_rate_limited", 111 * time.Second},
		{"secondary", 403, "5", "1797216911", "12", "external_source_github_rate_limited", 12 * time.Second},
		{"both", 429, "0", "1797216911", "15", "external_source_github_rate_limited", 111 * time.Second},
		{"date", 429, "", "", time.Unix(1797216807, 0).UTC().Format(http.TimeFormat), "external_source_github_rate_limited", 7 * time.Second},
		{"no hint", 429, "", "", "", "external_source_github_rate_limited", time.Minute},
		{"overflow", 429, "0", "9223372036854775807", "9223372036854775807", "external_source_github_rate_limited", time.Minute},
		{"private", 403, "9", "1797216911", "", ErrorHTTPStatus, 0},
		{"bad hint", 403, "", "", "-1", ErrorHTTPStatus, 0},
		{"missing", 404, "0", "", "", ErrorHTTPStatus, 0},
		{"outage", 503, "0", "", "", ErrorHTTPStatus, 0},
		{"offline", 0, "", "", "", ErrorTransport, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: githubRoundTripFunc(func(*http.Request) (*http.Response, error) {
				if test.status == 0 {
					return nil, errors.New("must-not-surface")
				}
				response := githubJSONResponse(`{"message":"must-not-surface"}`)
				response.StatusCode = test.status
				response.Header.Set("Date", time.Unix(1797216800, 0).UTC().Format(http.TimeFormat))
				response.Header.Set("X-RateLimit-Remaining", test.remaining)
				response.Header.Set("X-RateLimit-Reset", test.reset)
				response.Header.Set("Retry-After", test.retry)
				return response, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.ReleaseByTag(t.Context(), "example", "plugin", "v1.0.0")
			if CodeOf(err) != test.code || HTTPStatusOf(err) != test.status || RetryAfterOf(err) != test.delay || strings.Contains(err.Error(), "must-not-surface") {
				t.Fatalf("code=%s status=%d delay=%v error=%v", CodeOf(err), HTTPStatusOf(err), RetryAfterOf(err), err)
			}
		})
	}
}

func TestGitHubRESTReleaseClientBoundsAndClassifiesResponses(t *testing.T) {
	tests := []struct {
		name     string
		response func() *http.Response
	}{
		{
			name: "oversized",
			response: func() *http.Response {
				return githubJSONResponse(`{"padding":"` + strings.Repeat("x", githubAPIMaxResponseBytes) + `"}`)
			},
		},
		{
			name:     "trailing JSON",
			response: func() *http.Response { return githubJSONResponse(`{"id":1} {"id":2}`) },
		},
		{
			name:     "duplicate field",
			response: func() *http.Response { return githubJSONResponse(`{"id":1,"id":2}`) },
		},
		{
			name: "excessive nesting",
			response: func() *http.Response {
				return githubJSONResponse(strings.Repeat(`{"nested":`, githubAPIMaxJSONDepth+1) + `null` + strings.Repeat(`}`, githubAPIMaxJSONDepth+1))
			},
		},
		{
			name: "invalid content type",
			response: func() *http.Response {
				response := githubJSONResponse(`{"id":1}`)
				response.Header.Set("Content-Type", "text/html")
				return response
			},
		},
		{
			name: "compressed",
			response: func() *http.Response {
				response := githubJSONResponse(`{"id":1}`)
				response.Header.Set("Content-Encoding", "gzip")
				return response
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: githubRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return tt.response(), nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.ReleaseByTag(context.Background(), "example", "plugin", "v2.0.1")
			if CodeOf(err) != ErrorGitHubRelease {
				t.Fatalf("error code=%q err=%v", CodeOf(err), err)
			}
			if strings.Contains(err.Error(), "must-not-surface") {
				t.Fatalf("error leaked response body: %v", err)
			}
		})
	}
}

func TestGitHubRESTReleaseClientRejectsIdentityDriftAndUnsafeOptions(t *testing.T) {
	tests := []GitHubRESTReleaseClientOptions{
		{Token: " token"},
		{Token: "token\nvalue"},
		{UserAgent: " agent"},
		{UserAgent: "agent\r\nheader"},
	}
	for _, options := range tests {
		if _, err := NewGitHubRESTReleaseClient(options); CodeOf(err) != ErrorInvalidSource {
			t.Fatalf("options %#v: code=%q err=%v", options, CodeOf(err), err)
		}
	}

	const requestedSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const differentSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	transport := githubRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch request.URL.EscapedPath() {
		case "/repos/example/plugin":
			return githubJSONResponse(`{"id":1,"name":"plugin","owner":{"login":"example"}}`), nil
		case "/repos/example/plugin/releases/tags/v2.0.1":
			return githubJSONResponse(`{"id":2,"tag_name":"v1","target_commitish":"` + requestedSHA + `","assets":[]}`), nil
		case "/repos/example/plugin/commits/v2.0%2Fstable":
			return githubJSONResponse(`{"sha":"` + differentSHA + `"}`), nil
		default:
			return nil, errors.New("unexpected request")
		}
	})
	client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReleaseByTag(context.Background(), "example", "plugin", "v2.0.1"); CodeOf(err) != ErrorGitHubRelease {
		t.Fatalf("commit drift code=%q err=%v", CodeOf(err), err)
	}
	if _, err := client.ReleaseByTag(context.Background(), "../escape", "plugin", "v2.0.1"); CodeOf(err) != ErrorInvalidSource {
		t.Fatalf("invalid repository code=%q err=%v", CodeOf(err), err)
	}
}

func TestGitHubRESTReleaseClientPreservesHostProxyAndProvidesResolverConstructor(t *testing.T) {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.Proxy = http.ProxyFromEnvironment
	base.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS10}
	client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: base})
	if err != nil {
		t.Fatal(err)
	}
	configured, ok := client.http.Transport.(*http.Transport)
	if !ok || configured == base || configured.Proxy == nil || configured.TLSClientConfig == nil || configured.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("configured transport = %#v", client.http.Transport)
	}
	if base.Proxy == nil || base.TLSClientConfig.MinVersion != tls.VersionTLS10 {
		t.Fatal("constructor mutated the caller-owned transport")
	}

	fetcher, _ := newTestFetcher(t, staticResolver{"objects.githubusercontent.com": {netip.MustParseAddr("1.1.1.1")}})
	resolver, err := NewGitHubRESTReleaseResolver(GitHubRESTReleaseClientOptions{Transport: githubRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("unused")
	})}, fetcher)
	if err != nil {
		t.Fatal(err)
	}
	if resolver == nil || resolver.fetcher != fetcher {
		t.Fatalf("resolver = %#v", resolver)
	}
	if _, ok := resolver.client.(*GitHubRESTReleaseClient); !ok {
		t.Fatalf("resolver client = %T", resolver.client)
	}
}

func TestGitHubRESTIndexPinsContentsToResolvedCommit(t *testing.T) {
	raw := `{"schema_version":"redevplugin.repository-index.v2","targets":[{"ecosystem":"redevplugin","host":"redeven","apps":[{"slug":"alpha","path":"alpha","manifest":"manifest.json","release":{"tag_template":"alpha-v{version}","package_asset_template":"plugin.redevplugin"}}]}]}`
	sha := strings.Repeat("a", 40)
	transport := githubRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch request.URL.EscapedPath() {
		case "/repos/example/plugin":
			return githubJSONResponse(`{"id":1,"name":"plugin","owner":{"login":"example"},"default_branch":"main"}`), nil
		case "/repos/example/plugin/commits/main":
			return githubJSONResponse(`{"sha":"` + sha + `"}`), nil
		case "/repos/example/plugin/contents/.redevplugin/index.json":
			if request.URL.Query().Get("ref") != sha {
				t.Fatal("contents not commit bound")
			}
			content, _ := json.Marshal(map[string]any{"type": "file", "encoding": "base64", "path": ".redevplugin/index.json", "size": len(raw), "content": base64.StdEncoding.EncodeToString([]byte(raw))})
			return githubJSONResponse(string(content)), nil
		}
		t.Fatalf("unexpected request %s", request.URL)
		return nil, errors.New("unexpected request")
	})
	client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	index, err := client.RepositoryIndex(context.Background(), "example", "plugin")
	if err != nil || len(index.Targets) != 1 || index.Targets[0].Apps[0].AppID != "github.repo.1.alpha" {
		t.Fatalf("index: %+v %v", index, err)
	}
	raw = strings.ReplaceAll(raw, `"slug":"alpha"`, `"slug":"alpha","app_id":"github.repo.2.alpha"`)
	if _, err := client.RepositoryIndex(context.Background(), "example", "plugin"); err == nil {
		t.Fatal("foreign repository namespace was exposed as a selectable app")
	}
}

func TestGitHubRESTRejectsDraftAndPrereleaseExactTags(t *testing.T) {
	for _, flag := range []string{"draft", "prerelease"} {
		t.Run(flag, func(t *testing.T) {
			transport := githubRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				if strings.HasSuffix(request.URL.Path, "/releases/tags/alpha-v1.0.0") {
					return githubJSONResponse(`{"id":2,"tag_name":"alpha-v1.0.0","target_commitish":"main","assets":[],"` + flag + `":true}`), nil
				}
				if request.URL.Path == "/repos/example/plugin" {
					return githubJSONResponse(`{"id":1,"name":"plugin","owner":{"login":"example"}}`), nil
				}
				t.Fatalf("unstable release proceeded to %s", request.URL.Path)
				return nil, errors.New("unexpected")
			})
			client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: transport})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ReleaseByTag(context.Background(), "example", "plugin", "alpha-v1.0.0"); err == nil {
				t.Fatal("unstable release accepted")
			}
		})
	}
}

func TestGitHubRESTRejectsUnknownQueriesBeforeTransport(t *testing.T) {
	client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: githubRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid query reached network"); return nil, nil })})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/repos/example/plugin?token=secret", "/repos/example/plugin/releases?page=1&page=2&per_page=100", "/repos/example/plugin/releases?page=11&per_page=100", "/repos/example/plugin/contents/.redevplugin/index.json?ref=main"} {
		if err := client.getJSON(context.Background(), path, new(any)); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
}
func TestGitHubRESTRejectsRepositoryIdentityMismatch(t *testing.T) {
	client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: githubRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return githubJSONResponse(`{"id":1,"name":"other","owner":{"login":"example"},"default_branch":"main"}`), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.RepositoryIndex(context.Background(), "example", "plugin"); err == nil {
		t.Fatal("accepted unrelated repository")
	}
}

func TestGitHubReleasePaginationRejectsRepeatedTags(t *testing.T) {
	calls := 0
	client, err := NewGitHubRESTReleaseClient(GitHubRESTReleaseClientOptions{Transport: githubRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		batch := make([]GitHubReleaseTag, 100)
		for i := range batch {
			batch[i].Tag = fmt.Sprintf("plugin-v1.0.%d", i)
		}
		if calls > 1 {
			batch = batch[:1]
		}
		raw, e := json.Marshal(batch)
		if e != nil {
			t.Fatal(e)
		}
		return githubJSONResponse(string(raw)), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReleaseTags(context.Background(), "example", "plugin"); err == nil {
		t.Fatal("changed pagination reported an authoritative latest release")
	}
	if calls != 2 {
		t.Fatalf("unexpected page count %d", calls)
	}
}
