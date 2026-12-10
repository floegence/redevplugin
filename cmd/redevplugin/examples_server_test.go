package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/floegence/redevplugin/v3/pkg/bridge"
	"github.com/floegence/redevplugin/v3/pkg/connectivity"
	"github.com/floegence/redevplugin/v3/pkg/host"
	"github.com/floegence/redevplugin/v3/pkg/observability"
	"github.com/floegence/redevplugin/v3/pkg/sessionctx"
	"github.com/floegence/redevplugin/v3/pkg/version"
	"golang.org/x/net/dns/dnsmessage"
)

func TestExamplesPublicResolverUsesConfiguredDNSService(t *testing.T) {
	dnsAddress, queries := startExamplesTestDNSServer(t, [4]byte{93, 184, 216, 34})
	resolver := newExamplesPublicResolver(dnsAddress)

	addresses, err := resolver.LookupIPAddr(context.Background(), "weather.example")
	if err != nil {
		t.Fatalf("LookupIPAddr() error = %v", err)
	}
	want := net.ParseIP("93.184.216.34")
	if len(addresses) != 1 || !addresses[0].IP.Equal(want) {
		t.Fatalf("LookupIPAddr() addresses = %#v, want %s", addresses, want)
	}
	select {
	case query := <-queries:
		if query != "weather.example." {
			t.Fatalf("DNS query = %q, want weather.example.", query)
		}
	case <-time.After(time.Second):
		t.Fatal("configured DNS service did not receive a query")
	}
}

func TestExamplesNetworkExecutorRejectsBlockedResolvedAddress(t *testing.T) {
	dnsAddress, _ := startExamplesTestDNSServer(t, [4]byte{127, 0, 0, 1})
	executor := newExamplesNetworkExecutor(dnsAddress)
	grant := connectivity.ConnectionGrant{
		GrantID:                 "netgrant_examples_test",
		PluginInstanceID:        "plugini_examples_weather",
		ActiveFingerprint:       "sha256:examples",
		ResourceScope:           sessionctx.ResourceScope{Kind: sessionctx.ScopeUser, OwnerEnvHash: "env_examples", OwnerUserHash: "user_examples"},
		PolicyRevision:          0,
		ManagementRevision:      0,
		RevokeEpoch:             1,
		ConnectorID:             "geocoding",
		Transport:               connectivity.TransportHTTP,
		Destination:             connectivity.Destination{Transport: connectivity.TransportHTTP, Scheme: "http", Host: "weather.example", Port: 80},
		TargetClassifierVersion: version.TargetClassifierVersion,
		ExpiresAt:               time.Now().UTC().Add(time.Minute),
	}

	_, err := executor.DoHTTP(context.Background(), connectivity.HTTPRequest{Grant: grant, Timeout: time.Second})
	if !errors.Is(err, connectivity.ErrTargetDenied) {
		t.Fatalf("DoHTTP(loopback DNS answer) error = %v, want ErrTargetDenied", err)
	}
}

func TestExamplesNetworkExecutorFetchesOpenMeteo(t *testing.T) {
	if os.Getenv("REDEVPLUGIN_RUN_LIVE_EXAMPLES_NETWORK") != "1" {
		t.Skip("set REDEVPLUGIN_RUN_LIVE_EXAMPLES_NETWORK=1 to run the live Open-Meteo check")
	}
	now := time.Now().UTC()
	executor := newExamplesNetworkExecutor(examplesPublicDNSServer)
	response, err := executor.DoHTTP(context.Background(), connectivity.HTTPRequest{
		Grant: connectivity.ConnectionGrant{
			GrantID:                 "netgrant_examples_open_meteo",
			PluginInstanceID:        "plugini_examples_weather",
			ActiveFingerprint:       "sha256:examples",
			ResourceScope:           sessionctx.ResourceScope{Kind: sessionctx.ScopeUser, OwnerEnvHash: "env_examples", OwnerUserHash: "user_examples"},
			PolicyRevision:          0,
			ManagementRevision:      0,
			RevokeEpoch:             1,
			ConnectorID:             "forecast",
			Transport:               connectivity.TransportHTTP,
			Destination:             connectivity.Destination{Transport: connectivity.TransportHTTP, Scheme: "https", Host: "api.open-meteo.com", Port: 443},
			TargetClassifierVersion: version.TargetClassifierVersion,
			ExpiresAt:               now.Add(time.Minute),
		},
		Method: http.MethodGet,
		Path:   "/v1/forecast",
		Query: url.Values{
			"latitude":      []string{"52.52"},
			"longitude":     []string{"13.41"},
			"timezone":      []string{"Europe/Berlin"},
			"forecast_days": []string{"1"},
			"current":       []string{"temperature_2m"},
		},
		MaxResponseBytes: 64 << 10,
		Timeout:          10 * time.Second,
		Now:              now,
	})
	if err != nil {
		t.Fatalf("DoHTTP(Open-Meteo) error = %v", err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(response.Body), `"temperature_2m"`) {
		t.Fatalf("Open-Meteo response = HTTP %d %s", response.StatusCode, response.Body)
	}
}

func TestExamplesWeatherPluginFetchesLiveForecast(t *testing.T) {
	if os.Getenv("REDEVPLUGIN_RUN_LIVE_EXAMPLES_NETWORK") != "1" {
		t.Skip("set REDEVPLUGIN_RUN_LIVE_EXAMPLES_NETWORK=1 to run the live Weather plugin check")
	}
	repositoryRoot := cliRepoRoot(t)
	runtimePath := buildExamplesRuntime(t, repositoryRoot)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serverResult := make(chan error, 1)
	hostReady := make(chan *host.Host, 1)
	go func() {
		serverResult <- examplesServerWithOptions(ctx, privateRuntimeTestDir(t), runtimePath, examplesServerOptions{
			Listener:          listener,
			Output:            io.Discard,
			RepositoryRoot:    repositoryRoot,
			RuntimeShardCount: 1,
			OnReady:           func(pluginHost *host.Host) { hostReady <- pluginHost },
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case serverErr := <-serverResult:
			if serverErr != nil && !errors.Is(serverErr, context.Canceled) {
				t.Errorf("examples server shutdown error = %v", serverErr)
			}
		case <-time.After(5 * time.Second):
			t.Error("examples server did not stop")
		}
	})

	var pluginHost *host.Host
	select {
	case pluginHost = <-hostReady:
	case err := <-serverResult:
		cancel()
		t.Fatalf("examples server failed before Host readiness: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("examples Host did not become ready")
	}
	records, err := pluginHost.ListPlugins(examplesContext(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	var weatherRecord hostPluginRecord
	for _, record := range records {
		if record.PluginID == "dev.redevplugin.examples.weather" {
			weatherRecord = hostPluginRecord{instanceID: record.PluginInstanceID, stateVersion: record.ManagementRevision}
			break
		}
	}
	if weatherRecord.instanceID == "" {
		t.Fatal("Weather example plugin is not installed")
	}
	now := time.Now().UTC()
	testContext := examplesContext(context.Background())
	bootstrap, err := pluginHost.OpenSurface(testContext, host.OpenSurfaceRequest{
		PluginInstanceID:           weatherRecord.instanceID,
		ExpectedManagementRevision: weatherRecord.stateVersion,
		SurfaceID:                  "weather.view",
		SurfaceInstanceID:          "surface_examples_weather_live_test",

		Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pluginHost.PrepareSurface(testContext, host.PrepareSurfaceRequest{
		SurfaceInstanceID: bootstrap.SurfaceInstanceID,
		AssetTicket:       bootstrap.AssetTicket,

		Now: now.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	handshake := bridge.Handshake{
		PluginID:           bootstrap.PluginID,
		SurfaceID:          bootstrap.SurfaceID,
		SurfaceInstanceID:  bootstrap.SurfaceInstanceID,
		ActiveFingerprint:  bootstrap.ActiveFingerprint,
		BridgeNonce:        bootstrap.BridgeNonce,
		AssetSessionNonce:  bootstrap.AssetSessionNonce,
		ManagementRevision: bootstrap.ManagementRevision,
		RevokeEpoch:        bootstrap.RevokeEpoch,
	}
	bridgeChannelID := "bridge_examples_weather_live_test"
	gateway, err := pluginHost.MintBridgeToken(testContext, host.MintBridgeTokenRequest{
		Handshake:                 handshake,
		BridgeChannelID:           bridgeChannelID,
		HandshakeTranscriptSHA256: bridge.HandshakeTranscriptSHA256(handshake, bridgeChannelID),

		Now: now.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pluginHost.CallPluginMethod(testContext, host.CallMethodRequest{
		PluginInstanceID:  weatherRecord.instanceID,
		SurfaceInstanceID: bootstrap.SurfaceInstanceID,
		BridgeChannelID:   bridgeChannelID,
		GatewayToken:      gateway.GatewayToken,
		Method:            "weather.initialize",
		Params:            map[string]any{},
		Now:               now.Add(3 * time.Second),
	}); err != nil {
		t.Fatalf("CallPluginMethod(weather.initialize) error = %v", err)
	}
	result, err := pluginHost.CallPluginMethod(testContext, host.CallMethodRequest{
		PluginInstanceID:  weatherRecord.instanceID,
		SurfaceInstanceID: bootstrap.SurfaceInstanceID,

		BridgeChannelID: bridgeChannelID,
		GatewayToken:    gateway.GatewayToken,
		Method:          "weather.forecast",
		Params: map[string]any{
			"latitude":  52.52,
			"longitude": 13.41,
			"timezone":  "Europe/Berlin",
		},
		Now: now.Add(4 * time.Second),
	})
	if err != nil {
		workerError, _ := host.AsValidatedWorkerExecutionError(err)
		t.Fatalf("CallPluginMethod(weather.forecast) error = %v; worker error = %#v", err, workerError)
	}
	if fmt.Sprint(result.Data) == "" {
		t.Fatal("Weather forecast result is empty")
	}
}

type hostPluginRecord struct {
	instanceID   string
	stateVersion uint64
}

func TestExamplesHealthHandlerReadsLiveRuntimeHealth(t *testing.T) {
	descriptor := mustInspectCommandRuntimeArtifact(t, os.Args[0])
	runtimeHealth := &examplesRuntimeHealthStub{health: host.RuntimeHealth{
		Ready:            true,
		ArtifactIdentity: descriptor,
		Shards: []host.RuntimeShardHealth{{
			RuntimeShardID: "runtime_shard_00",
			RuntimeProcessHealth: host.RuntimeProcessHealth{
				Ready:               true,
				RuntimeGenerationID: "runtime_generation_1",
				ArtifactIdentity:    descriptor,
			},
		}},
	}}
	handler := examplesHealthHandler(runtimeHealth, 3)

	first := httptest.NewRecorder()
	handler(first, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), `"ready":true`) || !strings.Contains(first.Body.String(), `"runtime_shard_id":"runtime_shard_00"`) || !strings.Contains(first.Body.String(), `"runtime_generation_id":"runtime_generation_1"`) {
		t.Fatalf("first health response = HTTP %d %s", first.Code, first.Body.String())
	}

	runtimeHealth.health.Ready = false
	second := httptest.NewRecorder()
	handler(second, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if second.Code != http.StatusOK || !strings.Contains(second.Body.String(), `"ready":false`) {
		t.Fatalf("live health response = HTTP %d %s", second.Code, second.Body.String())
	}
	if runtimeHealth.session != examplesSession() {
		t.Fatalf("runtime health session = %#v, want %#v", runtimeHealth.session, examplesSession())
	}
}

func TestExamplesServerBrowserSmoke(t *testing.T) {
	if os.Getenv("REDEVPLUGIN_RUN_BROWSER_SMOKE") != "1" {
		t.Skip("set REDEVPLUGIN_RUN_BROWSER_SMOKE=1 to run the browser acceptance suite")
	}
	repositoryRoot := cliRepoRoot(t)
	runtimePath := buildExamplesRuntime(t, repositoryRoot)
	stateRoot := privateRuntimeTestDir(t)
	primeExamplesPersistentState(t, stateRoot, runtimePath, repositoryRoot)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serverResult := make(chan error, 1)
	hostReady := make(chan *host.Host, 1)
	events := newExamplesRecordingEvents()
	go func() {
		serverResult <- examplesServerWithOptions(ctx, stateRoot, runtimePath, examplesServerOptions{
			Listener:          listener,
			Events:            events,
			Output:            io.Discard,
			RepositoryRoot:    repositoryRoot,
			RuntimeShardCount: 1,
			OnReady:           func(pluginHost *host.Host) { hostReady <- pluginHost },
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-serverResult:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("examples server shutdown error = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("examples server did not stop")
		}
	})

	origin := "http://" + strings.Replace(listener.Addr().String(), "127.0.0.1", "localhost", 1)
	var pluginHost *host.Host
	select {
	case pluginHost = <-hostReady:
	case <-time.After(20 * time.Second):
		t.Fatal("examples Host did not become ready")
	}
	waitForExamplesHealth(t, origin)
	evidenceDir := strings.TrimSpace(os.Getenv("REDEVPLUGIN_EXAMPLES_EVIDENCE_DIR"))
	if evidenceDir == "" {
		if artifactsDir := strings.TrimSpace(os.Getenv("FLOEGENCE_TEST_ARTIFACTS")); artifactsDir != "" {
			evidenceDir = filepath.Join(artifactsDir, "examples-server")
		} else {
			evidenceDir = filepath.Join(t.TempDir(), "evidence")
		}
	}
	command := exec.Command("node", "internal/browserharness/examples-server-smoke.mjs")
	command.Dir = repositoryRoot
	command.Env = append(os.Environ(),
		"REDEVPLUGIN_EXAMPLES_URL="+origin,
		"REDEVPLUGIN_EXAMPLES_EVIDENCE_DIR="+evidenceDir,
	)
	if output, err := command.CombinedOutput(); err != nil {
		health, healthErr := pluginHost.RuntimeHealth(examplesContext(context.Background()))
		diagnostics, diagnosticErr := pluginHost.ListDiagnosticEvents(examplesContext(context.Background()), host.ListDiagnosticEventsRequest{Limit: 50})
		t.Fatalf("examples browser smoke failed: %v\n%s\nruntime health: %#v (error=%v)\ndiagnostics: %#v (error=%v)\ninternal diagnostics: %#v", err, output, health, healthErr, diagnostics, diagnosticErr, events.snapshotDiagnostics())
	}
}

func privateRuntimeTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func primeExamplesPersistentState(t *testing.T, stateRoot string, runtimePath string, repositoryRoot string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Cold installation prepares the fixture. Restart and browser interaction
	// are measured separately after every package has actually been admitted.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := false
	err = examplesServerWithOptions(ctx, stateRoot, runtimePath, examplesServerOptions{
		Listener:          listener,
		Output:            io.Discard,
		RepositoryRoot:    repositoryRoot,
		RuntimeShardCount: 1,
		OnReady: func(*host.Host) {
			ready = true
			cancel()
		},
	})
	if !ready || (err != nil && !errors.Is(err, context.Canceled)) {
		t.Fatalf("prepare and close first examples Host: ready=%v err=%v", ready, err)
	}
}

func buildExamplesRuntime(t *testing.T, repositoryRoot string) string {
	t.Helper()
	repositoryRoot, err := filepath.Abs(repositoryRoot)
	if err != nil {
		t.Fatal(err)
	}
	cargo := "cargo"
	if _, err = exec.LookPath(cargo); err != nil {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			t.Fatal(homeErr)
		}
		cargo = filepath.Join(home, ".cargo", "bin", "cargo")
		if _, err := os.Stat(cargo); err != nil {
			t.Fatalf("cargo is unavailable: %v", err)
		}
	}
	var target string
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "darwin/amd64":
		target = "x86_64-apple-darwin"
	case "darwin/arm64":
		target = "aarch64-apple-darwin"
	case "linux/amd64":
		target = "x86_64-unknown-linux-gnu"
	case "linux/arm64":
		target = "aarch64-unknown-linux-gnu"
	default:
		t.Skipf("the current runtime contract does not support %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	cargoTargetDir := os.Getenv("CARGO_TARGET_DIR")
	if cargoTargetDir == "" {
		cargoTargetDir = filepath.Join(repositoryRoot, "target")
	} else if !filepath.IsAbs(cargoTargetDir) {
		cargoTargetDir = filepath.Join(repositoryRoot, cargoTargetDir)
	}
	command := exec.Command(cargo, "build", "--locked", "--target", target, "-p", "redevplugin-runtime")
	command.Dir = repositoryRoot
	command.Env = append(os.Environ(),
		"CARGO_TARGET_DIR="+cargoTargetDir,
		"CARGO_TERM_COLOR=never",
	)
	if runtime.GOOS == "linux" {
		rustflagsKey := "CARGO_TARGET_" + strings.ToUpper(strings.ReplaceAll(target, "-", "_")) + "_RUSTFLAGS"
		command.Env = append(command.Env, rustflagsKey+"=-C target-feature=+crt-static -C relocation-model=pic -C linker="+filepath.Join(repositoryRoot, "scripts", "link_redevplugin_runtime_static_pie.sh"))
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("cargo build redevplugin-runtime for %s failed: %v\n%s", target, err, output)
	}
	builtPath := filepath.Join(cargoTargetDir, target, "debug", "redevplugin-runtime")
	source, err := os.Open(builtPath)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	runtimePath := filepath.Join(privateRuntimeTestDir(t), "redevplugin-runtime")
	destination, err := os.OpenFile(runtimePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o500)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(destination, source); err != nil {
		_ = destination.Close()
		t.Fatal(err)
	}
	if err := destination.Close(); err != nil {
		t.Fatal(err)
	}
	return runtimePath
}

func waitForExamplesHealth(t *testing.T, origin string) {
	t.Helper()
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		response, err := client.Get(origin + "/api/health")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
			lastErr = fmt.Errorf("health returned HTTP %d", response.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("examples server did not become ready: %v", lastErr)
}

type examplesRuntimeHealthStub struct {
	health  host.RuntimeHealth
	err     error
	session sessionctx.Context
}

func (s *examplesRuntimeHealthStub) RuntimeHealth(ctx context.Context) (host.RuntimeHealth, error) {
	s.session, _ = sessionctx.FromContext(ctx)
	return s.health, s.err
}

type examplesRecordingEvents struct {
	observability.SecurityAuditJournal
	store       *observability.MemoryStore
	mu          sync.Mutex
	diagnostics []observability.DiagnosticEvent
}

func newExamplesRecordingEvents() *examplesRecordingEvents {
	store := observability.NewMemoryStore()
	return &examplesRecordingEvents{SecurityAuditJournal: store, store: store}
}

func (s *examplesRecordingEvents) AppendPluginAudit(ctx context.Context, event observability.AuditEvent) error {
	return s.store.AppendPluginAudit(ctx, event)
}

func (s *examplesRecordingEvents) AppendPluginDiagnostic(ctx context.Context, event observability.DiagnosticEvent) error {
	s.mu.Lock()
	s.diagnostics = append(s.diagnostics, event)
	s.mu.Unlock()
	return s.store.AppendPluginDiagnostic(ctx, event)
}

func (s *examplesRecordingEvents) ListPluginDiagnostics(ctx context.Context, req observability.ListDiagnosticRequest) ([]observability.DiagnosticEvent, error) {
	return s.store.ListPluginDiagnostics(ctx, req)
}

func (s *examplesRecordingEvents) snapshotDiagnostics() []observability.DiagnosticEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]observability.DiagnosticEvent(nil), s.diagnostics...)
}

func startExamplesTestDNSServer(t *testing.T, answer [4]byte) (string, <-chan string) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	queries := make(chan string, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 1232)
		for {
			n, client, readErr := conn.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			var parser dnsmessage.Parser
			header, parseErr := parser.Start(buffer[:n])
			if parseErr != nil {
				continue
			}
			question, parseErr := parser.Question()
			if parseErr != nil {
				continue
			}
			select {
			case queries <- question.Name.String():
			default:
			}
			builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:                 header.ID,
				Response:           true,
				RecursionDesired:   header.RecursionDesired,
				RecursionAvailable: true,
			})
			builder.EnableCompression()
			if builder.StartQuestions() != nil || builder.Question(question) != nil || builder.StartAnswers() != nil {
				continue
			}
			if question.Type == dnsmessage.TypeA {
				if builder.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: answer}) != nil {
					continue
				}
			}
			response, buildErr := builder.Finish()
			if buildErr == nil {
				_, _ = conn.WriteToUDP(response, client)
			}
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return conn.LocalAddr().String(), queries
}
