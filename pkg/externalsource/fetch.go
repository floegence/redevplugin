package externalsource

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"
)

const (
	defaultMaxRedirects        = 5
	defaultConnectTimeout      = 10 * time.Second
	defaultTLSHandshakeTimeout = 10 * time.Second
	defaultResponseTimeout     = 20 * time.Second
	defaultTotalTimeout        = 2 * time.Minute
	maxCredentialHeaders       = 32
	maxCredentialHeaderBytes   = 16 << 10
	maxPinnedTransports        = 32
	pinnedTransportIdleTimeout = 30 * time.Second
)

// CredentialRequest scopes credentials to one exact origin and source.
type CredentialRequest struct {
	SourceID string
	Origin   Origin
}

// CredentialProvider is called independently for every validated hop. A
// returned header is never forwarded to a different origin.
type CredentialProvider interface {
	CredentialFor(ctx context.Context, request CredentialRequest) (http.Header, error)
}

type FetcherOptions struct {
	Stage *StageStore
	// Transport is a trusted host-owned, single-hop download transport. It follows
	// host network policy (including system proxies, VPN routing, DNS and private
	// sources), not plugin execution grants. Nil uses public-address pinning.
	// Implementations must verify TLS, honor cancellation, avoid ambient cookies
	// and return redirects without following them. A *http.Transport is cloned;
	// other implementations remain caller-owned. CloseIdleConnections releases
	// only the fetcher's own connections.
	Transport    http.RoundTripper
	Resolver     AddressResolver
	Credentials  CredentialProvider
	SourceID     string
	TotalTimeout time.Duration
}

type RedirectHop struct {
	StatusCode int
	From       string
	To         string
}

type FetchRequest struct {
	URL          string
	QuotaKey     string
	Progress     func(completed, total int64)
	Reconnecting func(completed, total int64)
}

type FetchResult struct {
	Artifact  StagedArtifact
	Source    string
	Final     string
	Redirects []RedirectHop
}

// ArtifactFetchRequest binds a remote read to exact source hosts, byte length,
// and content digest. It is intended for signed release documents and package
// artifacts whose identity was resolved before the download starts.
type ArtifactFetchRequest struct {
	URL            string
	QuotaKey       string
	MaxBytes       int64
	AllowedHosts   []string
	ExpectedSize   int64
	ExpectedSHA256 string
	Progress       func(completed, total int64)
}

type ArtifactFetchResult struct {
	Bytes     []byte
	Source    string
	Final     string
	Redirects []RedirectHop
}

type hopRoundTrip func(context.Context, PackageURL, []netip.Addr, http.Header) (*http.Response, error)

type Fetcher struct {
	stage         *StageStore
	transport     http.RoundTripper
	resolver      AddressResolver
	credentials   CredentialProvider
	sourceID      string
	totalTimeout  time.Duration
	maxRedirects  int
	maxBytes      int64
	roundTrip     hopRoundTrip
	rootCAs       *x509.CertPool
	transportMu   sync.Mutex
	transports    map[string]*http.Transport
	transportFIFO []string
}

func NewFetcher(options FetcherOptions) (*Fetcher, error) {
	if options.Stage == nil {
		return nil, invalidSource("new_fetcher", "stage store is required")
	}
	totalTimeout := options.TotalTimeout
	if totalTimeout < 0 {
		return nil, invalidSource("new_fetcher", "total timeout cannot be negative")
	}
	transport, err := prepareHostTransport(options.Transport)
	if err != nil {
		return nil, err
	}
	fetcher := &Fetcher{
		stage:        options.Stage,
		transport:    transport,
		resolver:     options.Resolver,
		credentials:  options.Credentials,
		sourceID:     strings.TrimSpace(options.SourceID),
		totalTimeout: totalTimeout,
		maxRedirects: defaultMaxRedirects,
		maxBytes:     maxStreamBytes,
		transports:   make(map[string]*http.Transport),
	}
	fetcher.roundTrip = fetcher.secureRoundTrip
	return fetcher, nil
}

func (fetcher *Fetcher) FetchPackage(ctx context.Context, request FetchRequest) (FetchResult, error) {
	return fetcher.fetchPackage(ctx, request.URL, request.QuotaKey, false, 0, request.Progress, request.Reconnecting)
}

// CloseIdleConnections releases connections owned by this fetcher without
// interrupting active requests or closing a caller-owned custom transport.
func (fetcher *Fetcher) CloseIdleConnections() {
	if fetcher == nil {
		return
	}
	if transport, ok := fetcher.transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
	fetcher.transportMu.Lock()
	defer fetcher.transportMu.Unlock()
	for _, transport := range fetcher.transports {
		transport.CloseIdleConnections()
	}
}

// FetchArtifact downloads one content-addressed artifact through the same
// hardened network and staging boundary as FetchPackage. Every redirect host
// must be explicitly allowed and returned bytes are rehashed before use.
func (fetcher *Fetcher) FetchArtifact(ctx context.Context, request ArtifactFetchRequest) (result ArtifactFetchResult, returnErr error) {
	if request.MaxBytes <= 0 || request.MaxBytes > MaxArtifactBytes || request.ExpectedSize <= 0 || request.ExpectedSize > request.MaxBytes ||
		len(request.ExpectedSHA256) != sha256.Size*2 || strings.ToLower(request.ExpectedSHA256) != request.ExpectedSHA256 {
		return ArtifactFetchResult{}, invalidSource("fetch_artifact", "artifact bounds or digest are invalid")
	}
	if _, err := hex.DecodeString(request.ExpectedSHA256); err != nil {
		return ArtifactFetchResult{}, invalidSource("fetch_artifact", "artifact digest is invalid")
	}
	allowed, err := canonicalAllowedHosts(request.AllowedHosts)
	if err != nil {
		return ArtifactFetchResult{}, err
	}
	fetched, err := fetcher.fetchStaged(ctx, request.URL, request.QuotaKey, false, request.MaxBytes, allowed, request.ExpectedSize, request.Progress, nil)
	if err != nil {
		return ArtifactFetchResult{}, err
	}
	defer func() {
		if cleanupErr := fetcher.stage.Remove(fetched.Artifact); cleanupErr != nil && returnErr == nil {
			result = ArtifactFetchResult{}
			returnErr = cleanupErr
		}
	}()
	if fetched.Artifact.Size != request.ExpectedSize || fetched.Artifact.SHA256 != request.ExpectedSHA256 {
		return ArtifactFetchResult{}, externalError(ErrorStageIntegrity, "fetch_artifact", fetched.Final, fmt.Errorf("downloaded artifact identity does not match expectation"))
	}
	value, err := fetcher.stage.ReadArtifact(ctx, fetched.Artifact, request.MaxBytes)
	if err != nil {
		return ArtifactFetchResult{}, err
	}
	digest := sha256.Sum256(value)
	if int64(len(value)) != request.ExpectedSize || hex.EncodeToString(digest[:]) != request.ExpectedSHA256 {
		return ArtifactFetchResult{}, externalError(ErrorStageIntegrity, "fetch_artifact", fetched.Final, fmt.Errorf("readback artifact identity does not match expectation"))
	}
	return ArtifactFetchResult{Bytes: value, Source: fetched.Source, Final: fetched.Final, Redirects: fetched.Redirects}, nil
}

func (fetcher *Fetcher) fetchPackage(ctx context.Context, rawURL, quotaKey string, allowInitialQuery bool, expectedSize int64, progress, reconnecting func(completed, total int64)) (FetchResult, error) {
	if fetcher == nil {
		return FetchResult{}, invalidSource("fetch", "fetcher is not initialized")
	}
	return fetcher.fetchStaged(ctx, rawURL, quotaKey, allowInitialQuery, fetcher.maxBytes, nil, expectedSize, progress, reconnecting)
}

func (fetcher *Fetcher) fetchStaged(ctx context.Context, rawURL, quotaKey string, allowInitialQuery bool, maxBytes int64, allowedHosts map[string]struct{}, expectedSize int64, progress, reconnecting func(completed, total int64)) (FetchResult, error) {
	if fetcher == nil || fetcher.stage == nil || fetcher.roundTrip == nil {
		return FetchResult{}, invalidSource("fetch", "fetcher is not initialized")
	}
	releaseFetch, err := fetcher.stage.acquireFetch(quotaKey)
	if err != nil {
		return FetchResult{}, err
	}
	defer releaseFetch()
	current, err := parsePackageURL(rawURL, allowInitialQuery)
	if err != nil {
		return FetchResult{}, err
	}
	sourceDisplay := current.DisplayURL()
	deadline := fetcher.totalTimeout
	if deadline == 0 && allowedHosts != nil {
		deadline = defaultTotalTimeout
	}
	if deadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, deadline)
		defer cancel()
	}
	ctx, touch, stop := downloadIdleContext(ctx, defaultTotalTimeout)
	defer stop()
	redirects := make([]RedirectHop, 0, fetcher.maxRedirects)
	visited := map[string]struct{}{current.requestURL().String(): {}}

	for {
		if allowedHosts != nil {
			if _, ok := allowedHosts[current.origin.Host]; !ok {
				return FetchResult{}, externalError(ErrorTargetBlocked, "fetch", current.DisplayURL(), fmt.Errorf("artifact host is not allowed"))
			}
		}
		response, err := fetcher.fetchHop(ctx, current, 0, "")
		if err != nil {
			return FetchResult{}, err
		}
		if isRedirectStatus(response.StatusCode) {
			touch()
			next, redirectErr := redirectTarget(current, response)
			_ = response.Body.Close()
			if redirectErr != nil {
				return FetchResult{}, redirectErr
			}
			if len(redirects) >= fetcher.maxRedirects {
				return FetchResult{}, externalError(ErrorTooManyRedirects, "redirect", current.DisplayURL(), fmt.Errorf("redirect limit exceeded"))
			}
			canonical := next.requestURL().String()
			if _, duplicate := visited[canonical]; duplicate {
				return FetchResult{}, externalError(ErrorRedirectDenied, "redirect", next.DisplayURL(), fmt.Errorf("redirect loop"))
			}
			visited[canonical] = struct{}{}
			redirects = append(redirects, RedirectHop{StatusCode: response.StatusCode, From: current.DisplayURL(), To: next.DisplayURL()})
			current = next
			continue
		}
		if response.StatusCode != http.StatusOK {
			retryAfter := parseRetryAfter(response.Header.Get("Retry-After"), time.Now())
			_ = response.Body.Close()
			return FetchResult{}, externalHTTPError("fetch", current.DisplayURL(), response.StatusCode, retryAfter, fmt.Errorf("unexpected HTTP status %d", response.StatusCode))
		}
		if allowedHosts == nil {
			artifact, err := fetcher.stageRemotePackage(ctx, current, response, quotaKey, maxBytes, expectedSize, progress, reconnecting, touch)
			if err != nil {
				return FetchResult{}, err
			}
			return FetchResult{Artifact: artifact, Source: sourceDisplay, Final: current.DisplayURL(), Redirects: redirects}, nil
		}
		encoding := strings.TrimSpace(strings.ToLower(response.Header.Get("Content-Encoding")))
		if encoding != "" && encoding != "identity" {
			_ = response.Body.Close()
			return FetchResult{}, externalError(ErrorUnsupportedEncoding, "fetch", current.DisplayURL(), fmt.Errorf("content encoding is not identity"))
		}
		if response.ContentLength > maxBytes {
			_ = response.Body.Close()
			return FetchResult{}, externalError(ErrorArtifactTooLarge, "fetch", current.DisplayURL(), fmt.Errorf("content length exceeds limit"))
		}
		total := expectedSize
		if total == 0 {
			total = max(response.ContentLength, 0)
		}
		touch()
		body := &progressReadCloser{ReadCloser: response.Body, total: total, observe: progress, touch: touch}
		reservation := max(expectedSize, response.ContentLength, 0)
		artifact, stageErr := fetcher.stage.stageWithReservationForOwner(ctx, quotaKey, body, maxBytes, reservation)
		closeErr := response.Body.Close()
		if stageErr != nil {
			return FetchResult{}, stageErr
		}
		if closeErr != nil {
			_ = fetcher.stage.Remove(artifact)
			return FetchResult{}, externalError(ErrorTransport, "fetch", current.DisplayURL(), closeErr)
		}
		return FetchResult{Artifact: artifact, Source: sourceDisplay, Final: current.DisplayURL(), Redirects: redirects}, nil
	}
}

func (fetcher *Fetcher) fetchHop(ctx context.Context, current PackageURL, offset int64, validator string) (*http.Response, error) {
	var addresses []netip.Addr
	var err error
	if fetcher.transport == nil {
		addresses, err = ResolvePublicAddresses(ctx, fetcher.resolver, current)
		if err != nil {
			return nil, err
		}
	}
	headers, err := fetcher.credentialHeaders(ctx, current.origin)
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		headers.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		headers.Set("If-Range", validator)
	}
	response, err := fetcher.roundTrip(ctx, current, addresses, headers)
	if err != nil {
		return nil, externalError(ErrorTransport, "fetch", current.DisplayURL(), err)
	}
	if response == nil || response.Body == nil {
		return nil, externalError(ErrorTransport, "fetch", current.DisplayURL(), fmt.Errorf("response is missing"))
	}
	if response.Request != nil && (response.Request.URL == nil || response.Request.URL.String() != current.requestURL().String()) {
		_ = response.Body.Close()
		return nil, externalError(ErrorRedirectDenied, "fetch", current.DisplayURL(), fmt.Errorf("host transport followed a redirect"))
	}
	return response, nil
}

type progressReadCloser struct {
	io.ReadCloser
	total     int64
	completed int64
	observe   func(completed, total int64)
	touch     func()
}

func (reader *progressReadCloser) Read(value []byte) (int, error) {
	read, err := reader.ReadCloser.Read(value)
	if read > 0 {
		reader.touch()
		reader.completed += int64(read)
		if reader.observe != nil {
			reader.observe(reader.completed, reader.total)
		}
	}
	return read, err
}

func downloadIdleContext(parent context.Context, idle time.Duration) (context.Context, func(), func()) {
	ctx, cancel := context.WithCancelCause(parent)
	var mu sync.Mutex
	last := time.Now()
	touch := func() {
		mu.Lock()
		last = time.Now()
		mu.Unlock()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(idle)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				mu.Lock()
				remaining := idle - time.Since(last)
				if remaining <= 0 {
					cancel(context.DeadlineExceeded)
				}
				mu.Unlock()
				if remaining <= 0 {
					return
				}
				timer.Reset(remaining)
			}
		}
	}()
	return ctx, touch, func() { cancel(context.Canceled); <-done }
}

const maxRetryDelay = 24 * time.Hour

func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		if seconds > uint64(maxRetryDelay/time.Second) {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	parsed, err := http.ParseTime(value)
	if err != nil || !parsed.After(now) || parsed.Sub(now) > maxRetryDelay {
		return 0
	}
	return parsed.Sub(now)
}

func canonicalAllowedHosts(values []string) (map[string]struct{}, error) {
	if len(values) == 0 || len(values) > 1024 {
		return nil, invalidSource("fetch_artifact", "allowed artifact hosts are required")
	}
	result := make(map[string]struct{}, len(values))
	previous := ""
	for _, value := range values {
		if value == "" || len(value) > 253 || value != strings.ToLower(value) || value <= previous {
			return nil, invalidSource("fetch_artifact", "allowed artifact hosts must be sorted and unique")
		}
		for _, label := range strings.Split(value, ".") {
			if len(label) == 0 || len(label) > 63 || !asciiAlphaNumeric(label[0]) || !asciiAlphaNumeric(label[len(label)-1]) {
				return nil, invalidSource("fetch_artifact", "allowed artifact host is invalid")
			}
			for _, character := range label {
				if character > 0x7f || (!asciiAlphaNumeric(byte(character)) && character != '-') {
					return nil, invalidSource("fetch_artifact", "allowed artifact host is invalid")
				}
			}
		}
		result[value] = struct{}{}
		previous = value
	}
	return result, nil
}

func asciiAlphaNumeric(value byte) bool {
	return (value >= 'a' && value <= 'z') || (value >= '0' && value <= '9')
}

func (fetcher *Fetcher) credentialHeaders(ctx context.Context, origin Origin) (http.Header, error) {
	headers := make(http.Header)
	fieldCount := 0
	fieldBytes := 0
	if fetcher.credentials != nil {
		provided, err := fetcher.credentials.CredentialFor(ctx, CredentialRequest{SourceID: fetcher.sourceID, Origin: origin})
		if err != nil {
			return nil, externalError(ErrorCredentialDenied, "credentials", origin.String(), err)
		}
		for name, values := range provided {
			canonical := http.CanonicalHeaderKey(name)
			if !validCredentialHeaderName(canonical) || len(values) == 0 {
				return nil, externalError(ErrorCredentialDenied, "credentials", origin.String(), fmt.Errorf("credential header is invalid"))
			}
			for _, value := range values {
				if !httpguts.ValidHeaderFieldValue(value) {
					return nil, externalError(ErrorCredentialDenied, "credentials", origin.String(), fmt.Errorf("credential header value is invalid"))
				}
				fieldCount++
				fieldBytes += len(canonical) + len(value) + 4
				if fieldCount > maxCredentialHeaders || fieldBytes > maxCredentialHeaderBytes {
					return nil, externalError(ErrorCredentialDenied, "credentials", origin.String(), fmt.Errorf("credential headers exceed limit"))
				}
				headers.Add(canonical, value)
			}
		}
	}
	headers.Set("Accept-Encoding", "identity")
	return headers, nil
}

func validCredentialHeaderName(name string) bool {
	if name == "" || !httpguts.ValidHeaderFieldName(name) {
		return false
	}
	switch name {
	case "Host", "Accept-Encoding", "Connection", "Content-Length", "Expect", "If-Range", "Keep-Alive", "Proxy-Authorization", "Proxy-Connection", "Range", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
		return false
	default:
		return true
	}
}

func (fetcher *Fetcher) secureRoundTrip(ctx context.Context, locator PackageURL, addresses []netip.Addr, headers http.Header) (*http.Response, error) {
	requestURL := locator.requestURL()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header = headers.Clone()
	transport := fetcher.transport
	if transport == nil {
		transport = fetcher.pinnedTransport(locator, addresses)
	}
	return transport.RoundTrip(request)
}

func (fetcher *Fetcher) pinnedTransport(locator PackageURL, addresses []netip.Addr) *http.Transport {
	key := pinnedTransportKey(locator, addresses)
	fetcher.transportMu.Lock()
	defer fetcher.transportMu.Unlock()
	if transport := fetcher.transports[key]; transport != nil {
		return transport
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           pinnedDialContext(&net.Dialer{Timeout: defaultConnectTimeout}, locator, addresses),
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          maxPinnedTransports,
		MaxIdleConnsPerHost:   defaultMaxConcurrentFetches,
		IdleConnTimeout:       pinnedTransportIdleTimeout,
		TLSHandshakeTimeout:   defaultTLSHandshakeTimeout,
		ResponseHeaderTimeout: defaultResponseTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: locator.origin.Host,
			RootCAs:    fetcher.rootCAs,
		},
	}
	if len(fetcher.transportFIFO) == maxPinnedTransports {
		oldest := fetcher.transportFIFO[0]
		fetcher.transportFIFO = fetcher.transportFIFO[1:]
		fetcher.transports[oldest].CloseIdleConnections()
		delete(fetcher.transports, oldest)
	}
	fetcher.transports[key] = transport
	fetcher.transportFIFO = append(fetcher.transportFIFO, key)
	return transport
}

func pinnedTransportKey(locator PackageURL, addresses []netip.Addr) string {
	pins := slices.Clone(addresses)
	slices.SortFunc(pins, func(left, right netip.Addr) int { return left.Compare(right) })
	var key strings.Builder
	key.WriteString(locator.origin.Scheme)
	key.WriteByte('\x00')
	key.WriteString(locator.origin.Host)
	key.WriteByte('\x00')
	key.WriteString(strconv.Itoa(int(locator.origin.Port)))
	for _, address := range pins {
		key.WriteByte('\x00')
		key.WriteString(address.String())
	}
	return key.String()
}

func redirectTarget(current PackageURL, response *http.Response) (PackageURL, error) {
	locations := response.Header.Values("Location")
	if len(locations) != 1 || strings.TrimSpace(locations[0]) == "" {
		return PackageURL{}, externalError(ErrorRedirectDenied, "redirect", current.DisplayURL(), fmt.Errorf("one Location header is required"))
	}
	reference, err := url.Parse(locations[0])
	if err != nil {
		return PackageURL{}, externalError(ErrorRedirectDenied, "redirect", current.DisplayURL(), err)
	}
	resolved := current.requestURL().ResolveReference(reference)
	next, err := parsePackageURL(resolved.String(), true)
	if err != nil {
		return PackageURL{}, externalError(ErrorRedirectDenied, "redirect", current.DisplayURL(), err)
	}
	return next, nil
}

func isRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}
