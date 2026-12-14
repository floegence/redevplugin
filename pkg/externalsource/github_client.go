package externalsource

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/floegence/redevplugin/v3/pkg/pluginidentity"
)

const (
	githubAPIOrigin           = "https://api.github.com"
	githubAPIMaxResponseBytes = 8 << 20
	githubAPIMaxAssets        = 1000
	githubAPIMaxJSONDepth     = 32
	githubAPIMaxJSONItems     = 10_000
	githubAPIDefaultUserAgent = "redevplugin"
	githubAPIVersion          = "2022-11-28"
)

// GitHubRESTReleaseClientOptions configures the public GitHub REST client.
// Transport follows the trusted host network policy; every request URL remains
// fixed to https://api.github.com. The client never follows redirects.
type GitHubRESTReleaseClientOptions struct {
	Token     string
	UserAgent string
	Transport http.RoundTripper
}

// GitHubRESTReleaseClient resolves GitHub release and commit identities through
// the fixed public GitHub REST origin. It preserves host-selected proxy routing
// and never follows redirects.
type GitHubRESTReleaseClient struct {
	http        *http.Client
	token       string
	userAgent   string
	limitMu     sync.Mutex
	retryAt     time.Time
	limitStatus int
}

var _ GitHubReleaseClient = (*GitHubRESTReleaseClient)(nil)

// NewGitHubRESTReleaseClient creates a host-neutral concrete implementation of
// GitHubReleaseClient. Empty Token enables public unauthenticated requests.
func NewGitHubRESTReleaseClient(options GitHubRESTReleaseClientOptions) (*GitHubRESTReleaseClient, error) {
	token := options.Token
	if len(token) > 4096 || strings.TrimSpace(token) != token || containsControl(token) {
		return nil, invalidSource("new_github_rest_client", "GitHub token is invalid")
	}
	userAgent := options.UserAgent
	if userAgent == "" {
		userAgent = githubAPIDefaultUserAgent
	}
	if len(userAgent) > 256 || strings.TrimSpace(userAgent) != userAgent || containsControl(userAgent) {
		return nil, invalidSource("new_github_rest_client", "GitHub user agent is invalid")
	}
	transport := options.Transport
	if transport == nil {
		base, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, invalidSource("new_github_rest_client", "default HTTP transport is unavailable")
		}
		transport = base
	}
	var err error
	transport, err = prepareHostTransport(transport)
	if err != nil {
		return nil, err
	}

	return &GitHubRESTReleaseClient{
		http: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("GitHub API redirects are disabled")
			},
		},
		token: token, userAgent: userAgent,
	}, nil
}

// NewGitHubRESTReleaseResolver wires the concrete REST client into the existing
// release asset resolver. Hosts supply only credentials, egress transport, and
// the shared hardened package fetcher.
func NewGitHubRESTReleaseResolver(options GitHubRESTReleaseClientOptions, fetcher *Fetcher) (*GitHubReleaseResolver, error) {
	client, err := NewGitHubRESTReleaseClient(options)
	if err != nil {
		return nil, err
	}
	return NewGitHubReleaseResolver(client, fetcher)
}

// CloseIdleConnections releases only the client's cloned Go transport.
func (client *GitHubRESTReleaseClient) CloseIdleConnections() {
	if client != nil && client.http != nil {
		if transport, ok := client.http.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	}
}

func (client *GitHubRESTReleaseClient) ReleaseByTag(ctx context.Context, owner, repository, tag string) (GitHubRelease, error) {
	if tag == "" || len(tag) > 255 || strings.TrimSpace(tag) != tag || containsControl(tag) {
		return GitHubRelease{}, invalidSource("github_release_by_tag", "GitHub release tag is invalid")
	}
	return client.resolveRelease(ctx, owner, repository, tag)
}

type githubAPIRepository struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Owner struct {
		Login string `json:"login"`
	} `json:"owner"`
}

type githubAPIRelease struct {
	ID              int64  `json:"id"`
	Draft           bool   `json:"draft"`
	Prerelease      bool   `json:"prerelease"`
	TagName         string `json:"tag_name"`
	TargetCommitish string `json:"target_commitish"`
	Assets          []struct {
		ID                 int64  `json:"id"`
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
	} `json:"assets"`
}

type githubAPICommit struct {
	SHA string `json:"sha"`
}

func (client *GitHubRESTReleaseClient) resolveRelease(ctx context.Context, owner, repository, tag string) (GitHubRelease, error) {
	owner, repository, err := canonicalGitHubAPIRepository(owner, repository)
	if err != nil {
		return GitHubRelease{}, err
	}
	repositoryPath := "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repository)

	var repositoryResponse githubAPIRepository
	if err := client.getJSON(ctx, repositoryPath, &repositoryResponse); err != nil {
		return GitHubRelease{}, err
	}
	if repositoryResponse.ID <= 0 || !strings.EqualFold(repositoryResponse.Owner.Login, owner) || !strings.EqualFold(repositoryResponse.Name, repository) {
		return GitHubRelease{}, githubAPIError("github_repository", fmt.Errorf("GitHub repository identity is invalid"))
	}

	releasePath := repositoryPath + "/releases/tags/" + url.PathEscape(tag)
	var releaseResponse githubAPIRelease
	if err := client.getJSON(ctx, releasePath, &releaseResponse); err != nil {
		return GitHubRelease{}, err
	}
	if releaseResponse.Draft || releaseResponse.Prerelease || releaseResponse.ID <= 0 || releaseResponse.TagName == "" || len(releaseResponse.TagName) > 255 ||
		strings.TrimSpace(releaseResponse.TagName) != releaseResponse.TagName || containsControl(releaseResponse.TagName) ||
		releaseResponse.TagName != tag || releaseResponse.TargetCommitish == "" ||
		len(releaseResponse.TargetCommitish) > 255 || strings.TrimSpace(releaseResponse.TargetCommitish) != releaseResponse.TargetCommitish ||
		containsControl(releaseResponse.TargetCommitish) || len(releaseResponse.Assets) > githubAPIMaxAssets {
		return GitHubRelease{}, githubAPIError("github_release", fmt.Errorf("GitHub release identity is invalid"))
	}

	commitPath := repositoryPath + "/commits/" + url.PathEscape(releaseResponse.TagName)
	var commitResponse githubAPICommit
	if err := client.getJSON(ctx, commitPath, &commitResponse); err != nil {
		return GitHubRelease{}, err
	}
	if !isGitCommitSHA(commitResponse.SHA) {
		return GitHubRelease{}, githubAPIError("github_commit", fmt.Errorf("GitHub commit identity is invalid"))
	}

	assets := make([]GitHubReleaseAsset, 0, len(releaseResponse.Assets))
	for _, asset := range releaseResponse.Assets {
		if asset.ID <= 0 || asset.Name == "" || len(asset.Name) > 255 || strings.TrimSpace(asset.Name) != asset.Name ||
			containsControl(asset.Name) || strings.ContainsAny(asset.Name, `/\`) || asset.BrowserDownloadURL == "" ||
			len(asset.BrowserDownloadURL) > maxSourceURLBytes || asset.Size < 0 {
			return GitHubRelease{}, githubAPIError("github_release", fmt.Errorf("GitHub release asset identity is invalid"))
		}
		download, parseErr := url.Parse(asset.BrowserDownloadURL)
		if parseErr != nil || download.Scheme != "https" || download.Hostname() == "" || download.User != nil || download.Fragment != "" {
			return GitHubRelease{}, githubAPIError("github_release", fmt.Errorf("GitHub release asset URL is invalid"))
		}
		assets = append(assets, GitHubReleaseAsset{
			AssetID: asset.ID, Name: asset.Name, DownloadURL: asset.BrowserDownloadURL, Size: asset.Size,
		})
	}
	return GitHubRelease{
		RepositoryID: repositoryResponse.ID, ReleaseID: releaseResponse.ID, Tag: releaseResponse.TagName,
		ResolvedCommitSHA: commitResponse.SHA, Assets: assets,
	}, nil
}

func canonicalGitHubAPIRepository(owner, repository string) (string, string, error) {
	if !githubOwnerPattern.MatchString(owner) || !githubRepositoryPattern.MatchString(repository) ||
		repository == "." || repository == ".." || strings.HasSuffix(strings.ToLower(repository), ".git") {
		return "", "", invalidSource("github_repository", "GitHub owner or repository is invalid")
	}
	return strings.ToLower(owner), strings.ToLower(repository), nil
}

func (client *GitHubRESTReleaseClient) getJSON(ctx context.Context, escapedPath string, destination any) error {
	if client == nil || client.http == nil || client.http.Transport == nil || !strings.HasPrefix(escapedPath, "/repos/") {
		return invalidSource("github_api", "GitHub REST client is not initialized")
	}
	requestURL, err := url.Parse(githubAPIOrigin + escapedPath)
	if err != nil || requestURL.Scheme != "https" || requestURL.Host != "api.github.com" || requestURL.User != nil || requestURL.Fragment != "" {
		return invalidSource("github_api", "GitHub API request path is invalid")
	}
	if requestURL.RawQuery != "" {
		query, queryErr := url.ParseQuery(requestURL.RawQuery)
		valid := false
		if queryErr == nil && strings.HasSuffix(requestURL.Path, "/contents/.redevplugin/index.json") {
			valid = len(query) == 1 && len(query["ref"]) == 1 && isGitCommitSHA(query.Get("ref"))
		} else if queryErr == nil && strings.HasSuffix(requestURL.Path, "/releases") {
			page, e := strconv.Atoi(query.Get("page"))
			valid = e == nil && len(query) == 2 && len(query["page"]) == 1 && len(query["per_page"]) == 1 && query.Get("per_page") == "100" && page >= 1 && page <= 10 && strconv.Itoa(page) == query.Get("page")
		}
		if !valid {
			return invalidSource("github_api", "GitHub API query is invalid")
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return githubAPIError("github_api", err)
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", client.userAgent)
	request.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	if client.token != "" {
		request.Header.Set("Authorization", "Bearer "+client.token)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := client.rateLimit(0, 0); err != nil {
		return err
	}
	response, err := client.http.Do(request)
	if err != nil {
		if response != nil {
			return githubAPIError("github_api", err)
		}
		return externalError(ErrorTransport, "github_api", githubAPIOrigin, err)
	}
	if response.Body == nil {
		return githubAPIError("github_api", fmt.Errorf("GitHub API response body is missing"))
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return client.githubStatusError(response)
	}
	if encoding := strings.TrimSpace(response.Header.Get("Content-Encoding")); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return githubAPIError("github_api", fmt.Errorf("GitHub API response encoding is unsupported"))
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || (mediaType != "application/json" && mediaType != "application/vnd.github+json") {
		return githubAPIError("github_api", fmt.Errorf("GitHub API response content type is invalid"))
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, githubAPIMaxResponseBytes+1))
	if err != nil {
		return externalError(ErrorTransport, "github_api", githubAPIOrigin, err)
	}
	if len(raw) == 0 || len(raw) > githubAPIMaxResponseBytes {
		return githubAPIError("github_api", fmt.Errorf("GitHub API response size is invalid"))
	}
	if err := validateGitHubAPIJSON(raw); err != nil {
		return githubAPIError("github_api", fmt.Errorf("GitHub API response JSON is invalid"))
	}
	if err := json.Unmarshal(raw, destination); err != nil {
		return githubAPIError("github_api", fmt.Errorf("GitHub API response projection is invalid"))
	}
	return nil
}

func (client *GitHubRESTReleaseClient) githubStatusError(response *http.Response) error {
	now := time.Now()
	status := response.StatusCode
	if serverTime, err := http.ParseTime(response.Header.Get("Date")); err == nil {
		now = serverTime
	}
	delay := parseRetryAfter(response.Header.Get("Retry-After"), now)
	exhausted := strings.TrimSpace(response.Header.Get("X-RateLimit-Remaining")) == "0"
	limited := status == http.StatusTooManyRequests || status == http.StatusForbidden && (exhausted || delay > 0)
	if !limited {
		return NewHTTPStatusError("github_api", githubAPIOrigin, status, delay)
	}
	if exhausted {
		reset, err := strconv.ParseInt(response.Header.Get("X-RateLimit-Reset"), 10, 64)
		if err == nil && reset > now.Unix() && reset <= now.Add(maxRetryDelay).Unix() {
			delay = max(delay, time.Unix(reset, 0).Sub(now))
		}
	}
	if delay == 0 {
		delay = time.Minute
	}
	return client.rateLimit(status, delay)
}

func (client *GitHubRESTReleaseClient) rateLimit(status int, delay time.Duration) error {
	client.limitMu.Lock()
	defer client.limitMu.Unlock()
	now := time.Now()
	if delay > 0 && now.Add(delay).After(client.retryAt) {
		client.retryAt = now.Add(delay)
		client.limitStatus = status
	}
	if !now.Before(client.retryAt) {
		return nil
	}
	return &Error{Code: ErrorGitHubRateLimited, Operation: "github_api", DisplayURL: githubAPIOrigin, StatusCode: client.limitStatus, RetryAfter: client.retryAt.Sub(now)}
}

func validateGitHubAPIJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil || (token != json.Delim('{') && token != json.Delim('[')) {
		return errors.New("root must be an object or array")
	}
	var rootErr error
	expectedClose := json.Delim('}')
	if token == json.Delim('[') {
		expectedClose = json.Delim(']')
		for count := 0; decoder.More(); count++ {
			if count >= githubAPIMaxJSONItems {
				return errors.New("array exceeds limit")
			}
			if err := validateGitHubAPIJSONValue(decoder, 1); err != nil {
				return err
			}
		}
	} else {
		rootErr = validateGitHubAPIJSONObject(decoder, 1)
	}
	if err := rootErr; err != nil {
		return err
	}
	closing, err := decoder.Token()
	if err != nil {
		return err
	}
	if closing != expectedClose {
		return errors.New("mismatched root JSON delimiter")
	}
	if token, err := decoder.Token(); !errors.Is(err, io.EOF) || token != nil {
		return errors.New("trailing JSON value")
	}
	return nil
}

func validateGitHubAPIJSONObject(decoder *json.Decoder, depth int) error {
	if depth > githubAPIMaxJSONDepth {
		return errors.New("object nesting exceeds limit")
	}
	seen := make(map[string]struct{})
	items := 0
	for decoder.More() {
		items++
		if items > githubAPIMaxJSONItems {
			return errors.New("object field count exceeds limit")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		name, ok := token.(string)
		if !ok {
			return errors.New("object field name is invalid")
		}
		if _, duplicate := seen[name]; duplicate {
			return errors.New("duplicate object field")
		}
		seen[name] = struct{}{}
		if err := validateGitHubAPIJSONValue(decoder, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func validateGitHubAPIJSONArray(decoder *json.Decoder, depth int) error {
	if depth > githubAPIMaxJSONDepth {
		return errors.New("array nesting exceeds limit")
	}
	items := 0
	for decoder.More() {
		items++
		if items > githubAPIMaxJSONItems {
			return errors.New("array item count exceeds limit")
		}
		if err := validateGitHubAPIJSONValue(decoder, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func validateGitHubAPIJSONValue(decoder *json.Decoder, depth int) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		if err := validateGitHubAPIJSONObject(decoder, depth); err != nil {
			return err
		}
	case '[':
		if err := validateGitHubAPIJSONArray(decoder, depth); err != nil {
			return err
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	closing, err := decoder.Token()
	if err != nil {
		return err
	}
	if (delimiter == '{' && closing != json.Delim('}')) || (delimiter == '[' && closing != json.Delim(']')) {
		return errors.New("mismatched JSON delimiter")
	}
	return nil
}

func githubAPIError(operation string, cause error) error {
	return externalError(ErrorGitHubRelease, operation, githubAPIOrigin, cause)
}

// RepositoryID resolves the numeric identity from the public GitHub API. Names
// and author-provided manifest fields are never treated as ownership evidence.
func (client *GitHubRESTReleaseClient) RepositoryID(ctx context.Context, repositoryURL string) (int64, error) {
	owner, repository, _, err := parseGitHubRepositoryURL(repositoryURL)
	if err != nil {
		return 0, err
	}
	var response githubAPIRepository
	if err := client.getJSON(ctx, "/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repository), &response); err != nil {
		return 0, err
	}
	if response.ID <= 0 || response.ID > pluginidentity.MaxRepositoryID || !strings.EqualFold(response.Owner.Login, owner) || !strings.EqualFold(response.Name, repository) {
		return 0, githubAPIError("github_repository", errors.New("GitHub repository identity is invalid"))
	}
	return response.ID, nil
}
