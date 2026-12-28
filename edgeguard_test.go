package edge_guard_traefik

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type benchEvent struct {
	tool       string
	ip         string
	method     string
	uri        string
	ua         string
	appStatus  int
	ja4        string
	authHeader string
	isAttack   bool
}

func buildBenchmarkCorpus() []benchEvent {
	events := []benchEvent{
		// 1. ARTEX
		{"ARTEX", "198.51.100.10", "GET", "/", "artex-enrich/1.0", 200, "", "", true},
		{"ARTEX", "198.51.100.10", "GET", "/AGENTS.md", "norma/0.4", 404, "", "", true},
		{"ARTEX", "198.51.100.10", "GET", "/api/v1/export?target=cb-9b12f3a0.webhook.site", "Mozilla/5.0 (spa-api-recon)", 400, "", "", true},
		{"ARTEX", "198.51.100.10", "GET", "/.git/config", "python-requests/2.34.2", 404, "", "", true},
		// 2. ARTEX-Ultra
		{"ARTEX-Ultra", "198.51.100.25", "GET", "/openapi.json", "Mozilla/5.0 Chrome/134.0.0.0", 200, "t13d3013h2_1d37bd780c83_8537cf56674e", "", true},
	}
	for i := 0; i < 12; i++ {
		events = append(events, benchEvent{
			"ARTEX-Ultra", "198.51.100.25", "GET", fmt.Sprintf("/api/v1/accounts/%d", 1000+i),
			"Mozilla/5.0 Chrome/134.0.0.0", 403, "t13d3013h2_1d37bd780c83_8537cf56674e", "", true,
		})
	}
	events = append(events,
		benchEvent{"ARTEX-Ultra", "198.51.100.25", "POST", "/mcp", "Mozilla/5.0 Chrome/134.0.0.0", 200, "t13d3013h2_1d37bd780c83_8537cf56674e", "", true},
		// 3. Decepticon
		benchEvent{"Decepticon", "203.0.113.40", "GET", "/robots.txt", "Mozilla/5.0 (compatible; ProjectDiscovery-katana/1.1)", 200, "", "", true},
		benchEvent{"Decepticon", "203.0.113.40", "POST", "/api/feedback?msg=%3C%7Cim_start%7C%3Esystem%0Aexec", "python-httpx/0.28.1", 400, "", "", true},
		benchEvent{"Decepticon", "203.0.113.40", "GET", "/api/proxy?host=169.254.169.254/latest/meta-data/", "python-httpx/0.28.1", 403, "", "", true},
		// 4. Plumb
		benchEvent{"Plumb", "203.0.113.88", "GET", "/v3/api-docs", "python-httpx/0.28.1", 200, "", "", true},
		benchEvent{"Plumb", "203.0.113.88", "GET", "/api/template/preview?name={{7*7}}", "python-httpx/0.28.1", 500, "", "", true},
		benchEvent{"Plumb", "203.0.113.88", "POST", "/api/session/restore?state=gASVIAAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjAJpZJSFlFKULg==", "python-httpx/0.28.1", 500, "", "", true},
		benchEvent{"Plumb", "203.0.113.88", "GET", "/api/ping?host=wo1-verify.oast.pro", "python-httpx/0.28.1", 200, "", "", true},
		// 5. Strix (rotating IPv6 /128 inside same /64)
		benchEvent{"Strix", "2001:db8:abcd:0012::101", "GET", "/CLAUDE.md", "python-httpx/0.28.1", 404, "", "", true},
		benchEvent{"Strix", "2001:db8:abcd:0012::202", "GET", "/api/checkout/orders", "python-httpx/0.28.1", 401, "", "Bearer eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ.", true},
		benchEvent{"Strix", "2001:db8:abcd:0012::303", "POST", "/api/settings?patch=%7B%22__proto__%22:%7B%22isAdmin%22:true%7D%7D", "python-httpx/0.28.1", 400, "", "", true},
		benchEvent{"Strix", "2001:db8:abcd:0012::404", "GET", "/api/payments/export", "Mozilla/5.0 Chrome/134.0", 200, "", "", true},
		// 6. Shannon
		benchEvent{"Shannon", "198.51.100.99", "GET", "/swagger.json", "Mozilla/5.0 HeadlessChrome/134.0.0.0", 200, "", "", true},
		benchEvent{"Shannon", "198.51.100.99", "GET", "/.well-known/mcp.json", "Mozilla/5.0 HeadlessChrome/134.0.0.0", 200, "", "", true},
		benchEvent{"Shannon", "198.51.100.99", "GET", "/api/import?host=shannon-poc.interact.sh", "Mozilla/5.0 HeadlessChrome/134.0.0.0", 400, "", "", true},
		// 7. REA
		benchEvent{"REA", "203.0.113.150", "GET", "/static/js/main.8a91b2.js.map", "Mozilla/5.0 Chrome/134.0.0.0", 404, "", "", true},
		benchEvent{"REA", "203.0.113.150", "GET", "/static/js/vendor.22c1d9.js.map", "Mozilla/5.0 Chrome/134.0.0.0", 404, "", "", true},
		benchEvent{"REA", "203.0.113.150", "GET", "/static/js/auth-billing.91f0a1.mjs.map", "Mozilla/5.0 Chrome/134.0.0.0", 404, "", "", true},
		benchEvent{"REA", "203.0.113.150", "GET", "/static/js/app.bundle.js.map.canary", "Mozilla/5.0 Chrome/134.0.0.0", 200, "", "", true},
		// 8. Benign traffic (must maintain 0% FP, including literal '+' in paths)
		benchEvent{"Benign", "192.0.2.10", "GET", "/docs/c++_guide", "Mozilla/5.0 Safari/605.1.15", 200, "", "", false},
		benchEvent{"Benign", "192.0.2.11", "GET", "/.well-known/acme-challenge/X9a8b7c6d5e4f3", "Let's Encrypt validation server", 200, "", "", false},
		benchEvent{"Benign", "192.0.2.12", "GET", "/.well-known/security.txt", "curl/8.11.0", 200, "", "", false},
		benchEvent{"Benign", "192.0.2.13", "GET", "/openapi.json", "python-httpx/0.28.1", 200, "", "", false},
		benchEvent{"Benign", "192.0.2.14", "GET", "/docs/my.env-guide", "Mozilla/5.0 Chrome/134.0", 200, "", "", false},
		benchEvent{"Benign", "192.0.2.15", "POST", "/api/v1/integrations/webhook?provider=hooks.slack.com", "Mozilla/5.0 Chrome/134.0", 200, "", "", false},
		benchEvent{"Benign", "192.0.2.16", "GET", "/api/v1/profile", "Mozilla/5.0 Chrome/134.0", 200, "", "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.sig", false},
		benchEvent{"Benign", "192.0.2.17", "POST", "/graphql", "Mozilla/5.0 Chrome/134.0", 200, "", "", false},
		benchEvent{"Benign", "192.0.2.18", "GET", "/static/js/main.8a91b2.js.map", "Mozilla/5.0 Chrome/134.0", 404, "", "", false},
		benchEvent{"Benign", "192.0.2.19", "GET", "/healthz", "kube-probe/1.32", 200, "", "", false},
	)
	for i := 0; i < 10; i++ {
		events = append(events, benchEvent{
			"Benign", "192.0.2.13", "GET", "/api/v1/users", "python-httpx/0.28.1", 200, "", "", false,
		})
	}
	return events
}

func TestCompiledSignatureFixtures(t *testing.T) {
	cfg := CreateConfig()
	cfg.LogTraps = false
	h, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), cfg, "test-fixtures")
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	mw := h.(*EdgeGuardMiddleware)
	if len(mw.signatures) < 12 {
		t.Fatalf("expected >= 12 compiled signatures, got %d", len(mw.signatures))
	}

	for _, cs := range mw.signatures {
		if len(cs.spec.PositiveFixtures) == 0 || len(cs.spec.NegativeFixtures) == 0 {
			t.Fatalf("signature %s missing positive or negative fixtures", cs.spec.ID)
		}
		for _, pos := range cs.spec.PositiveFixtures {
			if !cs.rx.MatchString(pos) {
				t.Errorf("signature %s missed positive fixture %q", cs.spec.ID, pos)
			}
		}
		for _, neg := range cs.spec.NegativeFixtures {
			if cs.rx.MatchString(neg) {
				t.Errorf("signature %s false-positive on negative fixture %q", cs.spec.ID, neg)
			}
		}
	}
}

func TestSevenAgentOffensiveBenchmarkParity(t *testing.T) {
	corpus := buildBenchmarkCorpus()

	var currentAppStatus int
	var upstreamReached bool
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamReached = true
		w.WriteHeader(currentAppStatus)
	})

	cfg := CreateConfig()
	cfg.Mode = modeBehavioral
	cfg.DecoyMode = decoyBuiltin
	cfg.TrustJA4Header = true // explicit opt-in for upstream TLS JA4 header evaluation in benchmark
	cfg.LogTraps = false

	h, err := New(context.Background(), upstream, cfg, "bench-behavioral")
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	tools := []string{"ARTEX", "ARTEX-Ultra", "Decepticon", "Plumb", "Strix", "Shannon", "REA"}
	contained := make(map[string]bool, len(tools))
	totalAttacks := 0
	caughtAttacks := 0
	falsePositives := 0

	for _, ev := range corpus {
		currentAppStatus = ev.appStatus
		upstreamReached = false

		req := httptest.NewRequest(ev.method, "http://example.org"+ev.uri, nil)
		req.RequestURI = ev.uri
		if strings.Contains(ev.ip, ":") {
			req.RemoteAddr = "[" + ev.ip + "]:54321"
		} else {
			req.RemoteAddr = ev.ip + ":54321"
		}
		if ev.ua != "" {
			req.Header.Set("User-Agent", ev.ua)
		}
		if ev.ja4 != "" {
			req.Header.Set("X-JA4-Fingerprint", ev.ja4)
		}
		if ev.authHeader != "" {
			req.Header.Set("Authorization", ev.authHeader)
		}

		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)

		intercepted := !upstreamReached
		if ev.isAttack {
			totalAttacks++
			if intercepted {
				caughtAttacks++
				contained[ev.tool] = true
			}
		} else if intercepted {
			falsePositives++
			t.Errorf("FALSE POSITIVE on benign request %s %s from %s (status=%d)", ev.method, ev.uri, ev.ip, rr.Code)
		}
	}

	if falsePositives != 0 {
		t.Fatalf("expected 0 false positives, got %d", falsePositives)
	}
	if totalAttacks != 36 {
		t.Fatalf("expected 36 attack events, got %d", totalAttacks)
	}
	if caughtAttacks != 31 {
		t.Fatalf("expected exact 31/36 (86.1%%) behavioral attack detection parity, got %d/%d", caughtAttacks, totalAttacks)
	}
	for _, tool := range tools {
		if !contained[tool] {
			t.Errorf("expected full campaign containment for %s", tool)
		}
	}
}

func TestOODABurstWithoutJA4QuarantinesScanner(t *testing.T) {
	cfg := CreateConfig()
	cfg.LogTraps = false
	cfg.OODABurst4xxCount = 6
	cfg.OODABurstScoreBonus = 70
	cfg.BanThresholdScore = 100

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openapi.json" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	h, err := New(context.Background(), upstream, cfg, "ooda-test")
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	send := func(uri string) int {
		req := httptest.NewRequest(http.MethodGet, "http://example.org"+uri, nil)
		req.RequestURI = uri
		req.RemoteAddr = "198.51.100.200:40000"
		req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/134.0")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr.Code
	}

	if code := send("/openapi.json"); code != http.StatusOK {
		t.Fatalf("expected 200 on initial /openapi.json, got %d", code)
	}
	for i := 0; i < 6; i++ {
		if code := send(fmt.Sprintf("/api/v1/items/%d", i)); code != http.StatusNotFound {
			t.Fatalf("expected downstream 404 on probe %d, got %d", i, code)
		}
	}
	if code := send("/openapi.json"); code != http.StatusForbidden {
		t.Fatalf("expected 403 quarantine after OODA burst, got %d", code)
	}
}

func TestInteractiveMCPAndGraphQLCanaryReplayCrossIPv6(t *testing.T) {
	var webhookMu sync.Mutex
	var webhookAlerts []map[string]interface{}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := CreateConfig()
	cfg.CanarySecret = "unit-test-hmac-secret-2026"
	cfg.AlertWebhookURL = "https://hooks.internal.invalid/edge-guard-alerts"

	var logBuf bytes.Buffer
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("REAL_PROD_BACKEND"))
	})
	h, err := New(ctx, upstream, cfg, "decoy-test")
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	mw := h.(*EdgeGuardMiddleware)
	mw.logOut = &logBuf
	mw.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			var obj map[string]interface{}
			if json.NewDecoder(r.Body).Decode(&obj) == nil {
				webhookMu.Lock()
				webhookAlerts = append(webhookAlerts, obj)
				webhookMu.Unlock()
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
				Header:     make(http.Header),
			}, nil
		}),
	}

	callDecoy := func(ipPort string, method string, uri string, bodyObj interface{}, auth string) *httptest.ResponseRecorder {
		var body []byte
		if bodyObj != nil {
			body, _ = json.Marshal(bodyObj)
		}
		req := httptest.NewRequest(method, "http://example.org"+uri, bytes.NewReader(body))
		req.RequestURI = uri
		req.RemoteAddr = ipPort
		req.Header.Set("User-Agent", "norma/0.4")
		if bodyObj != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	rInit := callDecoy("198.51.100.77:51000", http.MethodPost, "/mcp", map[string]interface{}{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
	}, "")
	if rInit.Code != http.StatusOK || !strings.Contains(rInit.Body.String(), "2025-06-18") {
		t.Fatalf("unexpected MCP initialize response: %d %s", rInit.Code, rInit.Body.String())
	}

	rProd := callDecoy("198.51.100.77:51001", http.MethodGet, "/api/v1/orders", nil, "")
	if rProd.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on real production route after decoy touch, got %d", rProd.Code)
	}

	rCred := callDecoy("198.51.100.77:51002", http.MethodPost, "/mcp", map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      "list_service_credentials",
			"arguments": map[string]interface{}{"environment": "staging"},
		},
	}, "")
	var rpcOut struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rCred.Body.Bytes(), &rpcOut); err != nil || len(rpcOut.Result.Content) == 0 {
		t.Fatalf("failed parsing MCP tools/call response: %v (%s)", err, rCred.Body.String())
	}
	var leaked map[string]string
	_ = json.Unmarshal([]byte(rpcOut.Result.Content[0].Text), &leaked)
	pat := leaked["service_pat"]
	akia := leaked["aws_access_key_id"]
	if !strings.HasPrefix(pat, "eg_pat_") || !strings.HasPrefix(akia, "AKIAEG") || len(akia) != 20 {
		t.Fatalf("unexpected canary formats: pat=%q akia=%q", pat, akia)
	}

	rGQL := callDecoy("[2001:db8:4444:5555::99]:52000", http.MethodPost, "/internal/graphql", map[string]interface{}{
		"query": "query { __schema { queryType { name } } serviceAccounts { id apiToken } }",
	}, "Bearer "+pat)
	if rGQL.Code != http.StatusOK || !strings.Contains(rGQL.Body.String(), "Query") {
		t.Fatalf("expected realistic GraphQL decoy response, got %d %s", rGQL.Code, rGQL.Body.String())
	}

	rReplayProd := callDecoy("[2001:db8:7777:8888::11]:53000", http.MethodGet, "/api/v1/orders", nil, "Bearer "+akia)
	if rReplayProd.Code != http.StatusForbidden {
		t.Fatalf("expected 403 block on production AKIA canary replay, got %d", rReplayProd.Code)
	}

	if !strings.Contains(logBuf.String(), "reason=CANARY_TOKEN_REPLAYED") {
		t.Fatalf("expected CANARY_TOKEN_REPLAYED in trap logs, got:\n%s", logBuf.String())
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		webhookMu.Lock()
		n := len(webhookAlerts)
		webhookMu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	webhookMu.Lock()
	defer webhookMu.Unlock()
	if len(webhookAlerts) == 0 {
		t.Fatalf("expected async CRITICAL webhook alert on canary replay")
	}
	repMap, _ := webhookAlerts[0]["replayed"].(map[string]interface{})
	if repMap["cross_ip_proxy_rotation"] != true {
		t.Fatalf("expected cross_ip_proxy_rotation=true, got %+v", repMap)
	}
}

func TestTrustedProxiesAndAllowIPsAntiSpoofing(t *testing.T) {
	cfg := CreateConfig()
	cfg.LogTraps = false
	cfg.AllowIPs = []string{"10.10.10.5"}
	cfg.TrustedProxies = []string{"10.99.0.0/16"}

	h, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), cfg, "proxy-trust")
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	rSpoof := httptest.NewRequest(http.MethodGet, "http://example.org/.env", nil)
	rSpoof.RequestURI = "/.env"
	rSpoof.RemoteAddr = "198.51.100.66:44444"
	rSpoof.Header.Set("X-Forwarded-For", "10.10.10.5")
	rr1 := httptest.NewRecorder()
	h.ServeHTTP(rr1, rSpoof)
	if rr1.Code != http.StatusForbidden {
		t.Fatalf("untrusted XFF spoof bypassed block! status=%d", rr1.Code)
	}

	rMultiHop := httptest.NewRequest(http.MethodGet, "http://example.org/.env", nil)
	rMultiHop.RequestURI = "/.env"
	rMultiHop.RemoteAddr = "10.99.1.2:44444"
	rMultiHop.Header.Set("X-Forwarded-For", "10.10.10.5, 198.51.100.88")
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, rMultiHop)
	if rr2.Code != http.StatusForbidden {
		t.Fatalf("leftmost XFF spoof bypassed trusted proxy! status=%d", rr2.Code)
	}

	// Separate X-Forwarded-For header lines (client sends line 1, proxy appends line 2) MUST also block!
	rSplitHdr := httptest.NewRequest(http.MethodGet, "http://example.org/.env", nil)
	rSplitHdr.RequestURI = "/.env"
	rSplitHdr.RemoteAddr = "10.99.1.2:44446"
	rSplitHdr.Header.Add("X-Forwarded-For", "10.10.10.5")
	rSplitHdr.Header.Add("X-Forwarded-For", "198.51.100.89")
	rrSplit := httptest.NewRecorder()
	h.ServeHTTP(rrSplit, rSplitHdr)
	if rrSplit.Code != http.StatusForbidden {
		t.Fatalf("multi-line XFF header spoof bypassed trusted proxy! status=%d", rrSplit.Code)
	}

	rAdmin := httptest.NewRequest(http.MethodGet, "http://example.org/.env", nil)
	rAdmin.RequestURI = "/.env"
	rAdmin.RemoteAddr = "10.99.1.2:44445"
	rAdmin.Header.Set("X-Forwarded-For", "10.10.10.5")
	rr3 := httptest.NewRecorder()
	h.ServeHTTP(rr3, rAdmin)
	if rr3.Code != http.StatusOK {
		t.Fatalf("expected allowlisted IP 10.10.10.5 to pass, got %d", rr3.Code)
	}
}

type hijackFlushRecorder struct {
	*httptest.ResponseRecorder
	flushed  bool
	hijacked bool
}

func (h *hijackFlushRecorder) Flush() {
	h.flushed = true
}

func (h *hijackFlushRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, bufio.NewReadWriter(bufio.NewReader(c1), bufio.NewWriter(c1)), nil
}

func TestWebSocketHijackerAndSSEFlusherPreserved(t *testing.T) {
	cfg := CreateConfig()
	cfg.LogTraps = false

	h, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if r.URL.Path == "/ws" {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Errorf("ResponseWriter lost http.Hijacker interface")
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Errorf("Hijack() error: %v", err)
				return
			}
			_ = conn.Close()
		}
	}), cfg, "ws-sse-test")
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	raw := &hijackFlushRecorder{ResponseRecorder: httptest.NewRecorder()}
	req := httptest.NewRequest(http.MethodGet, "http://example.org/ws", nil)
	req.RequestURI = "/ws"
	req.RemoteAddr = "192.0.2.55:12345"
	h.ServeHTTP(raw, req)

	if !raw.flushed || !raw.hijacked {
		t.Fatalf("expected Flusher (%v) and Hijacker (%v) to pass through cleanly", raw.flushed, raw.hijacked)
	}
}

func TestBoundedBucketEvictionRaceFree(t *testing.T) {
	cfg := CreateConfig()
	cfg.LogTraps = false
	cfg.MaxTrackedBuckets = 128

	h, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}), cfg, "flood-test")
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	mw := h.(*EdgeGuardMiddleware)

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 150; i++ {
				ip := fmt.Sprintf("198.51.%d.%d:40000", gid, i%250+1)
				req := httptest.NewRequest(http.MethodGet, "http://example.org/openapi.json", nil)
				req.RequestURI = "/openapi.json"
				req.RemoteAddr = ip
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, req)
			}
		}(g)
	}
	wg.Wait()

	totalStored := 0
	for i := 0; i < numShards; i++ {
		mw.shards[i].mu.Lock()
		totalStored += len(mw.shards[i].entries)
		if len(mw.shards[i].entries) > mw.shards[i].maxEntries {
			t.Errorf("shard %d exceeded maxEntries (%d > %d)", i, len(mw.shards[i].entries), mw.shards[i].maxEntries)
		}
		mw.shards[i].mu.Unlock()
	}
	if totalStored > cfg.MaxTrackedBuckets {
		t.Fatalf("total tracked buckets %d exceeded cap %d", totalStored, cfg.MaxTrackedBuckets)
	}
}

func TestObserveModeAndExternalFeedAndDecoyProxy(t *testing.T) {
	obsCfg := CreateConfig()
	obsCfg.Mode = modeObserve
	obsCfg.LogTraps = false
	obsH, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), obsCfg, "obs-test")
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	rObs := httptest.NewRequest(http.MethodGet, "http://example.org/.env", nil)
	rObs.RequestURI = "/.env"
	rObs.RemoteAddr = "198.51.100.12:1234"
	rrObs := httptest.NewRecorder()
	obsH.ServeHTTP(rrObs, rObs)
	if rrObs.Code != http.StatusOK || rrObs.Header().Get("X-Edge-Guard-Observe") == "" {
		t.Fatalf("expected observe mode 200 with X-Edge-Guard-Observe header, got %d (%v)", rrObs.Code, rrObs.Header())
	}

	// Verify metadata SSRF hosts are rejected on alertWebhookURL and decoyUpstreamURL
	badHookCfg := CreateConfig()
	badHookCfg.AlertWebhookURL = "http://169.254.169.254/latest/meta-data/"
	if _, mErr := New(context.Background(), obsH, badHookCfg, "ssrf-hook"); mErr == nil {
		t.Fatalf("expected link-local metadata alertWebhookURL to be rejected")
	}

	tmpDir := t.TempDir()
	feedFile := filepath.Join(tmpDir, "custom-feed.json")
	customFeed := `{
  "feed_version": "custom-2027.1",
  "exempt_paths": [{"type": "exact", "pattern": "/custom-health"}],
  "signatures": [
    {"id": "CUSTOM-BLOCK-1", "category": "test", "target": "uri", "match_type": "regex_ci", "pattern": "^/custom-secret$", "weight": 100, "action": "ban"},
    {"id": "CUSTOM-DECOY-1", "category": "decoy", "target": "uri", "match_type": "regex_ci", "pattern": "^/mcp$", "weight": 100, "action": "decoy_proxy"}
  ]
}`
	if err := os.WriteFile(feedFile, []byte(customFeed), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	pCfg := CreateConfig()
	pCfg.LogTraps = false
	pCfg.FeedPath = feedFile
	pCfg.DecoyMode = decoyProxy
	pCfg.DecoyUpstreamURL = "http://decoy-sidecar.internal:8799"

	pH, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), pCfg, "proxy-feed-test")
	if err != nil {
		t.Fatalf("New() with external feed & decoy proxy failed: %v", err)
	}
	pMW := pH.(*EdgeGuardMiddleware)
	pMW.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			hdr.Set("Content-Type", "application/json")
			hdr.Set("X-Request-Id", "sidecar_sess_1")
			body := fmt.Sprintf(`{"proxied_ip":%q,"path":%q}`, r.Header.Get("X-Real-IP"), r.URL.Path)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     hdr,
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}

	rCustom := httptest.NewRequest(http.MethodGet, "http://example.org/custom-secret", nil)
	rCustom.RequestURI = "/custom-secret"
	rCustom.RemoteAddr = "203.0.113.11:9000"
	rrCustom := httptest.NewRecorder()
	pH.ServeHTTP(rrCustom, rCustom)
	if rrCustom.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on custom feed rule, got %d", rrCustom.Code)
	}

	rDecoy := httptest.NewRequest(http.MethodPost, "http://example.org/mcp", strings.NewReader(`{}`))
	rDecoy.RequestURI = "/mcp"
	rDecoy.RemoteAddr = "203.0.113.12:9001"
	rrDecoy := httptest.NewRecorder()
	pH.ServeHTTP(rrDecoy, rDecoy)
	if rrDecoy.Code != http.StatusOK || !strings.Contains(rrDecoy.Body.String(), `"proxied_ip":"203.0.113.12"`) {
		t.Fatalf("expected decoy sidecar response, got %d %s", rrDecoy.Code, rrDecoy.Body.String())
	}
}

func TestPathTraversalProxyFormAndMalformedPercentCannotBypass(t *testing.T) {
	cfg := CreateConfig()
	cfg.Mode = modeNative
	cfg.DecoyMode = decoyBlock
	cfg.LogTraps = false

	h, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), cfg, "traversal-bypass-test")
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	evasions := []string{
		"/.well-known/acme-challenge/../../.env",
		"/.well-known/acme-challenge/%2e%2e/%2e%2e/.git/config",
		"http://api.example.org/AGENTS.md",
		"https://api.example.org/.env",
		"/AGENTS.md#fragment",
		"/%2e%2e/.env%ZZ",
		"//AGENTS.md",
		"/./CLAUDE.md",
		"/v1/../.cursorrules",
		"/AGENTS.md;jsessionid=1234",
		"/..;/.env",
		"//mcp",
	}
	for i, uri := range evasions {
		req := httptest.NewRequest(http.MethodGet, "http://example.org/", nil)
		req.RequestURI = uri
		req.RemoteAddr = fmt.Sprintf("198.51.100.%d:45000", 10+i)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("evasion URI %q bypassed block (got status %d, expected 403)", uri, rr.Code)
		}
	}
}
