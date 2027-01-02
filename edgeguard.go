package edge_guard_traefik

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	modeBehavioral = "behavioral"
	modeNative     = "native"
	modeObserve    = "observe"

	decoyBuiltin = "builtin"
	decoyProxy   = "proxy"
	decoyBlock   = "block"

	logFormatText = "text"
	logFormatJSON = "json"

	numShards             = 16
	maxInspectBodyCap     = 65536
	maxOpenAPIBufferBytes = 2 << 20 // 2 MiB safety cap for dynamic OpenAPI canary injection
)

// Config defines the user-configurable middleware parameters in Traefik dynamic configuration.
type Config struct {
	Enabled                bool     `json:"enabled" yaml:"enabled" toml:"enabled" mapstructure:"enabled"`
	Mode                   string   `json:"mode,omitempty" yaml:"mode,omitempty" toml:"mode,omitempty" mapstructure:"mode"`
	BlockStatusCode        int      `json:"blockStatusCode,omitempty" yaml:"blockStatusCode,omitempty" toml:"blockStatusCode,omitempty" mapstructure:"blockStatusCode"`
	RetryAfterSeconds      int      `json:"retryAfterSeconds,omitempty" yaml:"retryAfterSeconds,omitempty" toml:"retryAfterSeconds,omitempty" mapstructure:"retryAfterSeconds"`
	DecoyMode              string   `json:"decoyMode,omitempty" yaml:"decoyMode,omitempty" toml:"decoyMode,omitempty" mapstructure:"decoyMode"`
	DecoyUpstreamURL       string   `json:"decoyUpstreamURL,omitempty" yaml:"decoyUpstreamURL,omitempty" toml:"decoyUpstreamURL,omitempty" mapstructure:"decoyUpstreamURL"`
	CanarySecret           string   `json:"canarySecret,omitempty" yaml:"canarySecret,omitempty" toml:"canarySecret,omitempty" mapstructure:"canarySecret"`
	InjectOpenAPICanaries  bool     `json:"injectOpenAPICanaries" yaml:"injectOpenAPICanaries" toml:"injectOpenAPICanaries" mapstructure:"injectOpenAPICanaries"`
	InspectBodyMaxBytes    int      `json:"inspectBodyMaxBytes,omitempty" yaml:"inspectBodyMaxBytes,omitempty" toml:"inspectBodyMaxBytes,omitempty" mapstructure:"inspectBodyMaxBytes"`
	TrustedProxies         []string `json:"trustedProxies,omitempty" yaml:"trustedProxies,omitempty" toml:"trustedProxies,omitempty" mapstructure:"trustedProxies"`
	AllowIPs               []string `json:"allowIPs,omitempty" yaml:"allowIPs,omitempty" toml:"allowIPs,omitempty" mapstructure:"allowIPs"`
	JA4Header              string   `json:"ja4Header,omitempty" yaml:"ja4Header,omitempty" toml:"ja4Header,omitempty" mapstructure:"ja4Header"`
	TrustJA4Header         bool     `json:"trustJA4Header" yaml:"trustJA4Header" toml:"trustJA4Header" mapstructure:"trustJA4Header"`
	ExemptExact            []string `json:"exemptExact,omitempty" yaml:"exemptExact,omitempty" toml:"exemptExact,omitempty" mapstructure:"exemptExact"`
	ExemptPrefixes         []string `json:"exemptPrefixes,omitempty" yaml:"exemptPrefixes,omitempty" toml:"exemptPrefixes,omitempty" mapstructure:"exemptPrefixes"`
	BanThresholdScore      int      `json:"banThresholdScore,omitempty" yaml:"banThresholdScore,omitempty" toml:"banThresholdScore,omitempty" mapstructure:"banThresholdScore"`
	WindowSeconds          int      `json:"windowSeconds,omitempty" yaml:"windowSeconds,omitempty" toml:"windowSeconds,omitempty" mapstructure:"windowSeconds"`
	BanDurationSeconds     int      `json:"banDurationSeconds,omitempty" yaml:"banDurationSeconds,omitempty" toml:"banDurationSeconds,omitempty" mapstructure:"banDurationSeconds"`
	OODABurst4xxCount      int      `json:"oodaBurst4xxCount,omitempty" yaml:"oodaBurst4xxCount,omitempty" toml:"oodaBurst4xxCount,omitempty" mapstructure:"oodaBurst4xxCount"`
	OODABurstWindowSeconds int      `json:"oodaBurstWindowSeconds,omitempty" yaml:"oodaBurstWindowSeconds,omitempty" toml:"oodaBurstWindowSeconds,omitempty" mapstructure:"oodaBurstWindowSeconds"`
	OODABurstScoreBonus    int      `json:"oodaBurstScoreBonus,omitempty" yaml:"oodaBurstScoreBonus,omitempty" toml:"oodaBurstScoreBonus,omitempty" mapstructure:"oodaBurstScoreBonus"`
	RaceBurstCount         int      `json:"raceBurstCount,omitempty" yaml:"raceBurstCount,omitempty" toml:"raceBurstCount,omitempty" mapstructure:"raceBurstCount"`
	RaceBurstWindowMs      int      `json:"raceBurstWindowMs,omitempty" yaml:"raceBurstWindowMs,omitempty" toml:"raceBurstWindowMs,omitempty" mapstructure:"raceBurstWindowMs"`
	RaceBurstScoreBonus    int      `json:"raceBurstScoreBonus,omitempty" yaml:"raceBurstScoreBonus,omitempty" toml:"raceBurstScoreBonus,omitempty" mapstructure:"raceBurstScoreBonus"`
	RaceBurstExemptPaths   []string `json:"raceBurstExemptPaths,omitempty" yaml:"raceBurstExemptPaths,omitempty" toml:"raceBurstExemptPaths,omitempty" mapstructure:"raceBurstExemptPaths"`
	AuthChurnTokens        int      `json:"authChurnTokens,omitempty" yaml:"authChurnTokens,omitempty" toml:"authChurnTokens,omitempty" mapstructure:"authChurnTokens"`
	AuthChurnWindowSeconds int      `json:"authChurnWindowSeconds,omitempty" yaml:"authChurnWindowSeconds,omitempty" toml:"authChurnWindowSeconds,omitempty" mapstructure:"authChurnWindowSeconds"`
	AuthChurnScoreBonus    int      `json:"authChurnScoreBonus,omitempty" yaml:"authChurnScoreBonus,omitempty" toml:"authChurnScoreBonus,omitempty" mapstructure:"authChurnScoreBonus"`
	GraphQLMaxBatch        int      `json:"graphQLMaxBatch,omitempty" yaml:"graphQLMaxBatch,omitempty" toml:"graphQLMaxBatch,omitempty" mapstructure:"graphQLMaxBatch"`
	GraphQLMaxAliases      int      `json:"graphQLMaxAliases,omitempty" yaml:"graphQLMaxAliases,omitempty" toml:"graphQLMaxAliases,omitempty" mapstructure:"graphQLMaxAliases"`
	GraphQLAbuseScoreBonus int      `json:"graphQLAbuseScoreBonus,omitempty" yaml:"graphQLAbuseScoreBonus,omitempty" toml:"graphQLAbuseScoreBonus,omitempty" mapstructure:"graphQLAbuseScoreBonus"`
	ParamFuzz4xxCount      int      `json:"paramFuzz4xxCount,omitempty" yaml:"paramFuzz4xxCount,omitempty" toml:"paramFuzz4xxCount,omitempty" mapstructure:"paramFuzz4xxCount"`
	ParamFuzzWindowSeconds int      `json:"paramFuzzWindowSeconds,omitempty" yaml:"paramFuzzWindowSeconds,omitempty" toml:"paramFuzzWindowSeconds,omitempty" mapstructure:"paramFuzzWindowSeconds"`
	ParamFuzzScoreBonus    int      `json:"paramFuzzScoreBonus,omitempty" yaml:"paramFuzzScoreBonus,omitempty" toml:"paramFuzzScoreBonus,omitempty" mapstructure:"paramFuzzScoreBonus"`
	IPv6BanPrefixLen       int      `json:"ipv6BanPrefixLen,omitempty" yaml:"ipv6BanPrefixLen,omitempty" toml:"ipv6BanPrefixLen,omitempty" mapstructure:"ipv6BanPrefixLen"`
	MaxTrackedBuckets      int      `json:"maxTrackedBuckets,omitempty" yaml:"maxTrackedBuckets,omitempty" toml:"maxTrackedBuckets,omitempty" mapstructure:"maxTrackedBuckets"`
	TarpitDelayMs          int      `json:"tarpitDelayMs,omitempty" yaml:"tarpitDelayMs,omitempty" toml:"tarpitDelayMs,omitempty" mapstructure:"tarpitDelayMs"`
	TarpitMaxConcurrent    int      `json:"tarpitMaxConcurrent,omitempty" yaml:"tarpitMaxConcurrent,omitempty" toml:"tarpitMaxConcurrent,omitempty" mapstructure:"tarpitMaxConcurrent"`
	FeedPath               string   `json:"feedPath,omitempty" yaml:"feedPath,omitempty" toml:"feedPath,omitempty" mapstructure:"feedPath"`
	LogTraps               bool     `json:"logTraps" yaml:"logTraps" toml:"logTraps" mapstructure:"logTraps"`
	LogFormat              string   `json:"logFormat,omitempty" yaml:"logFormat,omitempty" toml:"logFormat,omitempty" mapstructure:"logFormat"`
	AlertWebhookURL        string   `json:"alertWebhookURL,omitempty" yaml:"alertWebhookURL,omitempty" toml:"alertWebhookURL,omitempty" mapstructure:"alertWebhookURL"`
}

// CreateConfig populates safe defaults derived from edge-guard v2.1.
func CreateConfig() *Config {
	return &Config{
		Enabled:                true,
		Mode:                   modeBehavioral,
		BlockStatusCode:        http.StatusForbidden,
		RetryAfterSeconds:      60,
		DecoyMode:              decoyBuiltin,
		InjectOpenAPICanaries:  true,
		InspectBodyMaxBytes:    8192,
		JA4Header:              "X-JA4-Fingerprint",
		TrustJA4Header:         false,
		BanThresholdScore:      DefaultPolicy.BanThresholdScore,
		WindowSeconds:          DefaultPolicy.WindowSeconds,
		BanDurationSeconds:     3600,
		OODABurst4xxCount:      DefaultPolicy.OODABurst4xxCount,
		OODABurstWindowSeconds: DefaultPolicy.OODABurstWindowSeconds,
		OODABurstScoreBonus:    DefaultPolicy.OODABurstScoreBonus,
		RaceBurstCount:         DefaultPolicy.RaceBurstCount,
		RaceBurstWindowMs:      DefaultPolicy.RaceBurstWindowMs,
		RaceBurstScoreBonus:    DefaultPolicy.RaceBurstScoreBonus,
		RaceBurstExemptPaths:   []string{"/graphql"},
		AuthChurnTokens:        DefaultPolicy.AuthChurnTokens,
		AuthChurnWindowSeconds: DefaultPolicy.AuthChurnWindowSeconds,
		AuthChurnScoreBonus:    DefaultPolicy.AuthChurnScoreBonus,
		GraphQLMaxBatch:        10,
		GraphQLMaxAliases:      15,
		GraphQLAbuseScoreBonus: 55,
		ParamFuzz4xxCount:      6,
		ParamFuzzWindowSeconds: 15,
		ParamFuzzScoreBonus:    55,
		IPv6BanPrefixLen:       DefaultPolicy.IPv6BanPrefixLen,
		MaxTrackedBuckets:      16384,
		TarpitDelayMs:          0,
		TarpitMaxConcurrent:    DefaultPolicy.TarpitMaxConcurrent,
		LogTraps:               true,
		LogFormat:              logFormatText,
	}
}

type compiledSignature struct {
	spec SignatureSpec
	rx   *regexp.Regexp
}

type raceSlot struct {
	key          string
	count        int
	windowEnd    time.Time
	bonusApplied bool
}

type authChurnSlot struct {
	path         string
	hashes       [8]uint64
	hashCount    int
	windowEnd    time.Time
	bonusApplied bool
}

type bucketState struct {
	score            int
	scoreWindowEnd   time.Time
	progBonusApplied bool
	err4xxCount      int
	err4xxWindowEnd  time.Time
	oodaBonusApplied bool
	raceSlots        [8]raceSlot
	paramFuzzSlots   [4]raceSlot
	authChurnSlots   [4]authChurnSlot
	bannedUntil      time.Time
	lastSeen         time.Time
}

type bucketShard struct {
	mu         sync.Mutex
	maxEntries int
	entries    map[string]*bucketState
}

func (s *bucketShard) getOrCreate(key string, now time.Time) *bucketState {
	if st, ok := s.entries[key]; ok {
		st.lastSeen = now
		return st
	}
	if len(s.entries) >= s.maxEntries {
		var oldestKey string
		var oldestTime time.Time
		evicted := false
		for k, v := range s.entries {
			if now.After(v.bannedUntil) && now.After(v.scoreWindowEnd) && now.After(v.err4xxWindowEnd) {
				delete(s.entries, k)
				evicted = true
				if len(s.entries) < s.maxEntries {
					break
				}
				continue
			}
			if oldestKey == "" || v.lastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.lastSeen
			}
		}
		if !evicted && oldestKey != "" && len(s.entries) >= s.maxEntries {
			delete(s.entries, oldestKey)
		}
	}
	st := &bucketState{lastSeen: now}
	s.entries[key] = st
	return st
}

// EdgeGuardMiddleware is the compiled Traefik HTTP middleware instance.
type EdgeGuardMiddleware struct {
	name             string
	next             http.Handler
	cfg              Config
	feedVersion      string
	exemptExact      map[string]bool
	exemptPrefixes   []string
	raceExemptExact  map[string]bool
	signatures       []compiledSignature
	progUARegex      *regexp.Regexp
	ja4Watch         map[string]bool
	ja4ScoreBonus    int
	progUAScoreBonus int
	trustedNets      []*net.IPNet
	allowNets        []*net.IPNet
	shards           [numShards]bucketShard
	tarpitActive     int64
	reqSeq           uint64
	reqPrefix        string
	canarySecret     []byte
	decoyUpstream    *url.URL
	httpClient       *http.Client
	webhookCh        chan []byte
	logMu            sync.Mutex
	logOut           io.Writer
	nowFunc          func() time.Time
}

type externalFeedJSON struct {
	FeedVersion string `json:"feed_version"`
	ExemptPaths []struct {
		Type    string `json:"type"`
		Pattern string `json:"pattern"`
	} `json:"exempt_paths"`
	Signatures []struct {
		ID        string `json:"id"`
		Category  string `json:"category"`
		Target    string `json:"target"`
		MatchType string `json:"match_type"`
		Pattern   string `json:"pattern"`
		Weight    int    `json:"weight"`
		Action    string `json:"action"`
	} `json:"signatures"`
}

func isBlockedMetadataHost(hostPort string) bool {
	h := strings.ToLower(strings.TrimSpace(hostPort))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimRight(strings.TrimPrefix(strings.TrimSuffix(h, "]"), "["), ".")
	switch h {
	case "metadata.google.internal", "metadata.goog", "metadata.azure.com", "metadata",
		"169.254.169.254", "fd00:ec2::254", "100.100.100.200":
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLinkLocalUnicast() {
		return true
	}
	return false
}

// New constructs and validates a new EdgeGuardMiddleware instance for Traefik.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if next == nil {
		return nil, errors.New("edge-guard: next http.Handler cannot be nil")
	}
	if config == nil {
		config = CreateConfig()
	}

	cfg := *config
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = modeBehavioral
	}
	if mode != modeBehavioral && mode != modeNative && mode != modeObserve {
		return nil, fmt.Errorf("edge-guard: unsupported mode %q (expected behavioral, native, or observe)", cfg.Mode)
	}
	cfg.Mode = mode

	dmode := strings.ToLower(strings.TrimSpace(cfg.DecoyMode))
	if dmode == "" {
		dmode = decoyBuiltin
	}
	if dmode != decoyBuiltin && dmode != decoyProxy && dmode != decoyBlock {
		return nil, fmt.Errorf("edge-guard: unsupported decoyMode %q (expected builtin, proxy, or block)", cfg.DecoyMode)
	}
	cfg.DecoyMode = dmode

	lfmt := strings.ToLower(strings.TrimSpace(cfg.LogFormat))
	if lfmt == "" {
		lfmt = logFormatText
	}
	if lfmt != logFormatText && lfmt != logFormatJSON {
		return nil, fmt.Errorf("edge-guard: unsupported logFormat %q (expected text or json)", cfg.LogFormat)
	}
	cfg.LogFormat = lfmt

	if cfg.BlockStatusCode < 400 || cfg.BlockStatusCode > 599 {
		cfg.BlockStatusCode = http.StatusForbidden
	}
	if cfg.RetryAfterSeconds <= 0 {
		cfg.RetryAfterSeconds = 60
	}
	if cfg.InspectBodyMaxBytes < 0 {
		cfg.InspectBodyMaxBytes = 0
	}
	if cfg.InspectBodyMaxBytes > maxInspectBodyCap {
		cfg.InspectBodyMaxBytes = maxInspectBodyCap
	}
	if cfg.JA4Header == "" {
		cfg.JA4Header = "X-JA4-Fingerprint"
	}
	if cfg.BanThresholdScore <= 0 {
		cfg.BanThresholdScore = DefaultPolicy.BanThresholdScore
	}
	if cfg.WindowSeconds <= 0 {
		cfg.WindowSeconds = DefaultPolicy.WindowSeconds
	}
	if cfg.BanDurationSeconds <= 0 {
		cfg.BanDurationSeconds = 3600
	}
	if cfg.OODABurst4xxCount <= 0 {
		cfg.OODABurst4xxCount = DefaultPolicy.OODABurst4xxCount
	}
	if cfg.OODABurstWindowSeconds <= 0 {
		cfg.OODABurstWindowSeconds = DefaultPolicy.OODABurstWindowSeconds
	}
	if cfg.OODABurstScoreBonus <= 0 {
		cfg.OODABurstScoreBonus = DefaultPolicy.OODABurstScoreBonus
	}
	if cfg.RaceBurstCount == 0 {
		cfg.RaceBurstCount = DefaultPolicy.RaceBurstCount
	}
	if cfg.RaceBurstWindowMs <= 0 {
		cfg.RaceBurstWindowMs = DefaultPolicy.RaceBurstWindowMs
	}
	if cfg.RaceBurstScoreBonus <= 0 {
		cfg.RaceBurstScoreBonus = DefaultPolicy.RaceBurstScoreBonus
	}
	if cfg.AuthChurnTokens == 0 {
		cfg.AuthChurnTokens = DefaultPolicy.AuthChurnTokens
	}
	if cfg.AuthChurnWindowSeconds <= 0 {
		cfg.AuthChurnWindowSeconds = DefaultPolicy.AuthChurnWindowSeconds
	}
	if cfg.AuthChurnScoreBonus <= 0 {
		cfg.AuthChurnScoreBonus = DefaultPolicy.AuthChurnScoreBonus
	}
	if cfg.GraphQLMaxBatch == 0 {
		cfg.GraphQLMaxBatch = 10
	}
	if cfg.GraphQLMaxAliases == 0 {
		cfg.GraphQLMaxAliases = 15
	}
	if cfg.GraphQLAbuseScoreBonus <= 0 {
		cfg.GraphQLAbuseScoreBonus = 55
	}
	if cfg.ParamFuzz4xxCount == 0 {
		cfg.ParamFuzz4xxCount = 6
	}
	if cfg.ParamFuzzWindowSeconds <= 0 {
		cfg.ParamFuzzWindowSeconds = 15
	}
	if cfg.ParamFuzzScoreBonus <= 0 {
		cfg.ParamFuzzScoreBonus = 55
	}
	if cfg.IPv6BanPrefixLen <= 0 || cfg.IPv6BanPrefixLen > 128 {
		cfg.IPv6BanPrefixLen = 64
	}
	if cfg.MaxTrackedBuckets < 64 {
		cfg.MaxTrackedBuckets = 64
	}
	if cfg.TarpitDelayMs < 0 {
		cfg.TarpitDelayMs = 0
	}
	if cfg.TarpitDelayMs > 5000 {
		cfg.TarpitDelayMs = 5000
	}
	if cfg.TarpitMaxConcurrent <= 0 {
		cfg.TarpitMaxConcurrent = DefaultPolicy.TarpitMaxConcurrent
	}

	var decoyTarget *url.URL
	if cfg.DecoyMode == decoyProxy {
		if strings.TrimSpace(cfg.DecoyUpstreamURL) == "" {
			return nil, errors.New("edge-guard: decoyUpstreamURL is required when decoyMode is \"proxy\"")
		}
		u, err := url.Parse(strings.TrimSpace(cfg.DecoyUpstreamURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("edge-guard: invalid decoyUpstreamURL %q", cfg.DecoyUpstreamURL)
		}
		if isBlockedMetadataHost(u.Host) {
			return nil, fmt.Errorf("edge-guard: decoyUpstreamURL cannot target link-local cloud metadata host %q", u.Host)
		}
		decoyTarget = u
	}

	var webhookURL string
	if trimmedHook := strings.TrimSpace(cfg.AlertWebhookURL); trimmedHook != "" {
		wu, err := url.Parse(trimmedHook)
		if err != nil || (wu.Scheme != "http" && wu.Scheme != "https") || wu.Host == "" {
			return nil, fmt.Errorf("edge-guard: invalid alertWebhookURL %q", cfg.AlertWebhookURL)
		}
		if isBlockedMetadataHost(wu.Host) {
			return nil, fmt.Errorf("edge-guard: alertWebhookURL cannot target link-local cloud metadata host %q", wu.Host)
		}
		webhookURL = trimmedHook
	}
	cfg.AlertWebhookURL = webhookURL

	trustedNets, err := parseCIDRList(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("edge-guard: invalid trustedProxies: %w", err)
	}
	allowNets, err := parseCIDRList(cfg.AllowIPs)
	if err != nil {
		return nil, fmt.Errorf("edge-guard: invalid allowIPs: %w", err)
	}

	exemptExact := make(map[string]bool)
	for i := 0; i < len(DefaultExemptExact); i++ {
		exemptExact[strings.ToLower(DefaultExemptExact[i])] = true
	}
	for i := 0; i < len(cfg.ExemptExact); i++ {
		if trimmed := strings.TrimSpace(cfg.ExemptExact[i]); trimmed != "" {
			exemptExact[strings.ToLower(trimmed)] = true
		}
	}

	exemptPrefixes := make([]string, 0, len(DefaultExemptPrefixes)+len(cfg.ExemptPrefixes))
	for i := 0; i < len(DefaultExemptPrefixes); i++ {
		exemptPrefixes = append(exemptPrefixes, strings.ToLower(DefaultExemptPrefixes[i]))
	}
	for i := 0; i < len(cfg.ExemptPrefixes); i++ {
		if trimmed := strings.TrimSpace(cfg.ExemptPrefixes[i]); trimmed != "" {
			exemptPrefixes = append(exemptPrefixes, strings.ToLower(trimmed))
		}
	}

	feedVer := DefaultFeedVersion
	rawSigs := DefaultSignatures

	if strings.TrimSpace(cfg.FeedPath) != "" {
		buf, readErr := os.ReadFile(strings.TrimSpace(cfg.FeedPath))
		if readErr != nil {
			return nil, fmt.Errorf("edge-guard: failed reading feedPath %q: %w", cfg.FeedPath, readErr)
		}
		var ext externalFeedJSON
		if jErr := json.Unmarshal(buf, &ext); jErr != nil {
			return nil, fmt.Errorf("edge-guard: invalid JSON in feedPath %q: %w", cfg.FeedPath, jErr)
		}
		if len(ext.Signatures) == 0 {
			return nil, fmt.Errorf("edge-guard: feedPath %q contains zero signatures", cfg.FeedPath)
		}
		if ext.FeedVersion != "" {
			feedVer = ext.FeedVersion
		}
		for i := 0; i < len(ext.ExemptPaths); i++ {
			ep := ext.ExemptPaths[i]
			low := strings.ToLower(strings.TrimSpace(ep.Pattern))
			if low == "" {
				continue
			}
			if ep.Type == "exact" {
				exemptExact[low] = true
			} else if ep.Type == "prefix" {
				exemptPrefixes = append(exemptPrefixes, low)
			}
		}
		rawSigs = make([]SignatureSpec, 0, len(ext.Signatures))
		for i := 0; i < len(ext.Signatures); i++ {
			s := ext.Signatures[i]
			rawSigs = append(rawSigs, SignatureSpec{
				ID:        s.ID,
				Category:  s.Category,
				Target:    s.Target,
				MatchType: s.MatchType,
				Pattern:   s.Pattern,
				Weight:    s.Weight,
				Action:    s.Action,
			})
		}
	}

	compiled := make([]compiledSignature, 0, len(rawSigs))
	for i := 0; i < len(rawSigs); i++ {
		spec := rawSigs[i]
		pat := spec.Pattern
		if spec.MatchType == "" || spec.MatchType == "regex_ci" {
			pat = "(?i)" + pat
		}
		rx, rxErr := regexp.Compile(pat)
		if rxErr != nil {
			return nil, fmt.Errorf("edge-guard: failed compiling signature %s: %w", spec.ID, rxErr)
		}
		compiled = append(compiled, compiledSignature{spec: spec, rx: rx})
	}

	progRX, err := regexp.Compile("(?i)" + DefaultPolicy.ProgrammaticClientUARegex)
	if err != nil {
		return nil, fmt.Errorf("edge-guard: invalid programmatic UA regex: %w", err)
	}

	ja4Map := make(map[string]bool, len(DefaultPolicy.JA4WatchHashes))
	for i := 0; i < len(DefaultPolicy.JA4WatchHashes); i++ {
		ja4Map[DefaultPolicy.JA4WatchHashes[i]] = true
	}

	var secretBytes []byte
	if strings.TrimSpace(cfg.CanarySecret) != "" {
		secretBytes = []byte(cfg.CanarySecret)
	} else {
		secretBytes = make([]byte, 32)
		if _, rErr := rand.Read(secretBytes); rErr != nil {
			secretBytes = []byte("edge-guard-fallback-ephemeral-hmac-key")
		}
	}

	prefixSeed := make([]byte, 4)
	if _, rErr := rand.Read(prefixSeed); rErr != nil {
		prefixSeed = []byte{0xe6, 0x21, 0x0a, 0x7f}
	}
	reqPref := "eg_" + hex.EncodeToString(prefixSeed) + "_"

	noRedirectClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	raceExemptExact := make(map[string]bool)
	if cfg.RaceBurstExemptPaths == nil {
		raceExemptExact["/graphql"] = true
	} else {
		for i := 0; i < len(cfg.RaceBurstExemptPaths); i++ {
			if trimmed := strings.TrimSpace(cfg.RaceBurstExemptPaths[i]); trimmed != "" {
				raceExemptExact[strings.ToLower(trimmed)] = true
			}
		}
	}

	m := &EdgeGuardMiddleware{
		name:             name,
		next:             next,
		cfg:              cfg,
		feedVersion:      feedVer,
		exemptExact:      exemptExact,
		exemptPrefixes:   exemptPrefixes,
		raceExemptExact:  raceExemptExact,
		signatures:       compiled,
		progUARegex:      progRX,
		ja4Watch:         ja4Map,
		ja4ScoreBonus:    DefaultPolicy.JA4ScoreBonus,
		progUAScoreBonus: DefaultPolicy.ProgrammaticClientScoreBonus,
		trustedNets:      trustedNets,
		allowNets:        allowNets,
		reqPrefix:        reqPref,
		canarySecret:     secretBytes,
		decoyUpstream:    decoyTarget,
		httpClient:       noRedirectClient,
		logOut:           os.Stderr,
		nowFunc:          time.Now,
	}

	perShard := cfg.MaxTrackedBuckets / numShards
	if perShard < 4 {
		perShard = 4
	}
	for i := 0; i < numShards; i++ {
		m.shards[i] = bucketShard{
			maxEntries: perShard,
			entries:    make(map[string]*bucketState),
		}
	}

	if cfg.AlertWebhookURL != "" {
		m.webhookCh = make(chan []byte, 64)
		go m.webhookWorker(ctx)
	}

	return m, nil
}

func parseCIDRList(items []string) ([]*net.IPNet, error) {
	if len(items) == 0 {
		return nil, nil
	}
	nets := make([]*net.IPNet, 0, len(items))
	for i := 0; i < len(items); i++ {
		val := strings.TrimSpace(items[i])
		if val == "" {
			continue
		}
		if strings.Contains(val, "/") {
			_, ipNet, err := net.ParseCIDR(val)
			if err != nil {
				return nil, fmt.Errorf("%q: %w", val, err)
			}
			nets = append(nets, ipNet)
			continue
		}
		ip := net.ParseIP(val)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP or CIDR %q", val)
		}
		if v4 := ip.To4(); v4 != nil {
			nets = append(nets, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else {
			nets = append(nets, &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)})
		}
	}
	return nets, nil
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil || len(nets) == 0 {
		return false
	}
	for i := 0; i < len(nets); i++ {
		if nets[i].Contains(ip) {
			return true
		}
	}
	return false
}

func parseHostIP(hostPort string) net.IP {
	trimmed := strings.TrimSpace(hostPort)
	if trimmed == "" {
		return nil
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = host
	}
	trimmed = strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
	if idx := strings.IndexByte(trimmed, '%'); idx != -1 {
		trimmed = trimmed[:idx]
	}
	return net.ParseIP(trimmed)
}

func (m *EdgeGuardMiddleware) extractClientIP(req *http.Request) (net.IP, bool) {
	peerIP := parseHostIP(req.RemoteAddr)
	if peerIP == nil {
		return net.IPv4zero, false
	}
	peerTrusted := ipInNets(peerIP, m.trustedNets)
	if !peerTrusted {
		return peerIP, false
	}

	xffVals := req.Header.Values("X-Forwarded-For")
	if len(xffVals) > 0 {
		joined := strings.Join(xffVals, ",")
		parts := strings.Split(joined, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := parseHostIP(parts[i])
			if cand == nil {
				continue
			}
			if !ipInNets(cand, m.trustedNets) {
				return cand, true
			}
		}
	} else if xrip := parseHostIP(req.Header.Get("X-Real-IP")); xrip != nil {
		return xrip, true
	}
	return peerIP, true
}

// NormalizeBucketKey maps IPv4 (and IPv4-mapped IPv6) to `v4:<ip>` and IPv6 to RFC 5952 `v6:<prefix>/<len>`.
func NormalizeBucketKey(ip net.IP, ipv6PrefixLen int) string {
	if ip == nil {
		return "v4:0.0.0.0"
	}
	if v4 := ip.To4(); v4 != nil {
		return "v4:" + v4.String()
	}
	v16 := ip.To16()
	if v16 == nil {
		return "v4:0.0.0.0"
	}
	if ipv6PrefixLen <= 0 || ipv6PrefixLen > 128 {
		ipv6PrefixLen = 64
	}
	mask := net.CIDRMask(ipv6PrefixLen, 128)
	masked := v16.Mask(mask)
	ipNet := &net.IPNet{IP: masked, Mask: mask}
	return "v6:" + ipNet.String()
}

func shardIndex(key string) int {
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return int(h % numShards)
}

func fromHexChar(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func tolerantUnescapeOnce(s string, plusAsSpace bool) string {
	hasPct := strings.IndexByte(s, '%') != -1
	hasPlus := plusAsSpace && strings.IndexByte(s, '+') != -1
	if !hasPct && !hasPlus {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) {
			hi, ok1 := fromHexChar(s[i+1])
			lo, ok2 := fromHexChar(s[i+2])
			if ok1 && ok2 {
				out.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		} else if c == '+' && plusAsSpace {
			out.WriteByte(' ')
			continue
		}
		out.WriteByte(c)
	}
	return out.String()
}

func multiPathUnescape(p string) string {
	cur := p
	for i := 0; i < 3; i++ {
		next := tolerantUnescapeOnce(cur, false)
		if next == cur {
			break
		}
		cur = next
	}
	return cur
}

func multiFullTargetUnescape(target string) string {
	pathPart := target
	queryPart := ""
	if qIdx := strings.IndexByte(target, '?'); qIdx != -1 {
		pathPart = target[:qIdx]
		queryPart = target[qIdx+1:]
	}
	decP := multiPathUnescape(pathPart)
	if queryPart == "" {
		return decP
	}
	curQ := queryPart
	for i := 0; i < 3; i++ {
		nextQ := tolerantUnescapeOnce(curQ, true)
		if nextQ == curQ {
			break
		}
		curQ = nextQ
	}
	return decP + "?" + curQ
}

func normalizeRawURITarget(raw string) (rawTarget string, pathOnly string) {
	trimmed := strings.TrimSpace(raw)
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		if schIdx := strings.Index(trimmed, "://"); schIdx != -1 {
			rest := trimmed[schIdx+3:]
			if slashIdx := strings.IndexAny(rest, "/\\"); slashIdx != -1 {
				trimmed = rest[slashIdx:]
			} else if qIdx := strings.IndexByte(rest, '?'); qIdx != -1 {
				trimmed = "/" + rest[qIdx:]
			} else {
				trimmed = "/"
			}
		}
	}
	if fragIdx := strings.IndexByte(trimmed, '#'); fragIdx != -1 {
		trimmed = trimmed[:fragIdx]
	}
	pOnly := trimmed
	if qIdx := strings.IndexByte(pOnly, '?'); qIdx != -1 {
		pOnly = pOnly[:qIdx]
	}
	return trimmed, pOnly
}

func extractNormalizedTarget(req *http.Request) (rawTarget string, pathOnly string) {
	raw := req.RequestURI
	if raw == "" && req.URL != nil {
		raw = req.URL.RequestURI()
	}
	trimmed, pOnly := normalizeRawURITarget(raw)
	if pOnly == "" && req.URL != nil && req.URL.Path != "" {
		pOnly = req.URL.Path
	}
	if pOnly == "" {
		pOnly = "/"
	}
	return trimmed, pOnly
}

func sanitizeLogToken(s string, maxLen int) string {
	if s == "" {
		return "-"
	}
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '"' || c == '\'' || c == ',' {
			b.WriteByte('_')
		} else {
			b.WriteByte(c)
		}
	}
	out := b.String()
	if out == "" {
		return "-"
	}
	return out
}

func (m *EdgeGuardMiddleware) resolveRequestID(inbound string) string {
	trimmed := strings.TrimSpace(inbound)
	if trimmed != "" {
		if len(trimmed) > 64 {
			trimmed = trimmed[:64]
		}
		clean := sanitizeLogToken(trimmed, 64)
		if clean != "-" {
			return clean
		}
	}
	seq := atomic.AddUint64(&m.reqSeq, 1)
	return m.reqPrefix + strconv.FormatUint(seq, 16)
}

func (m *EdgeGuardMiddleware) logTrap(reason string, req *http.Request, rawTarget string, clientIP string, bucket string, reqID string) {
	if !m.cfg.LogTraps || m.logOut == nil {
		return
	}
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	ts := m.nowFunc().UTC().Format(time.RFC3339)
	if m.cfg.LogFormat == logFormatJSON {
		rec := map[string]interface{}{
			"ts":      ts,
			"event":   "EDGE_GUARD_TRAP",
			"mode":    m.cfg.Mode,
			"reason":  sanitizeLogToken(reason, 64),
			"host":    sanitizeLogToken(host, 120),
			"method":  sanitizeLogToken(req.Method, 16),
			"uri":     sanitizeLogToken(rawTarget, 200),
			"client":  sanitizeLogToken(clientIP, 64),
			"bucket":  sanitizeLogToken(bucket, 64),
			"req_id":  sanitizeLogToken(reqID, 64),
			"version": m.feedVersion,
		}
		if raw, err := json.Marshal(rec); err == nil {
			m.logMu.Lock()
			_, _ = m.logOut.Write(append(raw, '\n'))
			m.logMu.Unlock()
			return
		}
	}
	line := fmt.Sprintf(
		"%s EDGE_GUARD_TRAP reason=%s host=%s method=%s uri=%s client=%s bucket=%s req_id=%s\n",
		ts,
		sanitizeLogToken(reason, 64),
		sanitizeLogToken(host, 120),
		sanitizeLogToken(req.Method, 16),
		sanitizeLogToken(rawTarget, 200),
		sanitizeLogToken(clientIP, 64),
		sanitizeLogToken(bucket, 64),
		sanitizeLogToken(reqID, 64),
	)
	m.logMu.Lock()
	_, _ = io.WriteString(m.logOut, line)
	m.logMu.Unlock()
}

func (m *EdgeGuardMiddleware) writeBlockResponse(rw http.ResponseWriter, status int, reqID string) {
	if reqID != "" {
		rw.Header().Set("X-Edge-Guard-Request-ID", reqID)
	}
	if status == http.StatusTooManyRequests && m.cfg.RetryAfterSeconds > 0 {
		rw.Header().Set("Retry-After", strconv.Itoa(m.cfg.RetryAfterSeconds))
	}
	http.Error(rw, http.StatusText(status), status)
}

func cleanHTTPPath(p string) string {
	if p == "" {
		return "/"
	}
	replaced := strings.ReplaceAll(p, "\\", "/")
	if strings.ContainsRune(replaced, ';') {
		segs := strings.Split(replaced, "/")
		for i := 0; i < len(segs); i++ {
			if semi := strings.IndexByte(segs[i], ';'); semi != -1 {
				segs[i] = segs[i][:semi]
			}
		}
		replaced = strings.Join(segs, "/")
	}
	cleaned := path.Clean("/" + replaced)
	if strings.HasSuffix(replaced, "/") && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

func (m *EdgeGuardMiddleware) isExemptPath(rawPath string, unescapedPath string, cleanPath string) bool {
	if strings.Contains(rawPath, "..") || strings.Contains(unescapedPath, "..") ||
		strings.Contains(rawPath, "\\") || strings.Contains(unescapedPath, "\\") ||
		strings.ContainsRune(rawPath, ';') || strings.ContainsRune(unescapedPath, ';') ||
		strings.IndexByte(unescapedPath, 0) != -1 {
		return false
	}
	low := strings.ToLower(cleanPath)
	if m.exemptExact[low] {
		return true
	}
	for i := 0; i < len(m.exemptPrefixes); i++ {
		if strings.HasPrefix(low, m.exemptPrefixes[i]) {
			return true
		}
	}
	return false
}

func isWebSocketUpgrade(req *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "websocket")
}

func isSSEStreamRequest(req *http.Request) bool {
	return strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/event-stream")
}

// multiReadCloser preserves both Read and origBody.Close() without interface embedding (Yaegi v0/v1 safe).
type multiReadCloser struct {
	r io.Reader
	c io.Closer
}

func (m *multiReadCloser) Read(p []byte) (int, error) {
	return m.r.Read(p)
}

func (m *multiReadCloser) Close() error {
	return m.c.Close()
}

func isInspectableContentType(rawCT string) (inspectable bool, isForm bool) {
	trimmed := strings.TrimSpace(rawCT)
	if trimmed == "" {
		return true, false
	}
	mt, _, err := mime.ParseMediaType(trimmed)
	if err != nil {
		// Fail closed on malformed Content-Type headers unless clearly binary/multipart/gRPC.
		low := strings.ToLower(trimmed)
		if strings.HasPrefix(low, "multipart/") || strings.HasPrefix(low, "image/") ||
			strings.HasPrefix(low, "video/") || strings.HasPrefix(low, "audio/") ||
			strings.Contains(low, "octet-stream") || strings.Contains(low, "grpc") {
			return false, false
		}
		return true, strings.Contains(low, "form-urlencoded")
	}
	mt = strings.ToLower(mt)
	switch mt {
	case "application/json", "application/graphql", "text/plain", "text/xml", "application/xml":
		return true, false
	case "application/x-www-form-urlencoded":
		return true, true
	}
	if strings.HasSuffix(mt, "+json") || strings.HasSuffix(mt, "+xml") {
		return true, false
	}
	return false, false
}

func (m *EdgeGuardMiddleware) peekInspectableBody(req *http.Request, method string) string {
	if m.cfg.InspectBodyMaxBytes <= 0 {
		return ""
	}
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
		return ""
	}
	if req.Body == nil || req.Body == http.NoBody || isWebSocketUpgrade(req) {
		return ""
	}
	okCT, isForm := isInspectableContentType(req.Header.Get("Content-Type"))
	if !okCT {
		return ""
	}
	orig := req.Body
	buf, _ := io.ReadAll(io.LimitReader(orig, int64(m.cfg.InspectBodyMaxBytes)))
	req.Body = &multiReadCloser{
		r: io.MultiReader(bytes.NewReader(buf), orig),
		c: orig,
	}
	if len(buf) == 0 {
		return ""
	}
	rawStr := string(buf)
	if isForm || strings.IndexByte(rawStr, '%') != -1 {
		unesc := tolerantUnescapeOnce(rawStr, isForm)
		if unesc != rawStr {
			return rawStr + "\n" + unesc
		}
	}
	return rawStr
}

func isBase64TokenChar(c byte) bool {
	return ('A' <= c && c <= 'Z') ||
		('a' <= c && c <= 'z') ||
		('0' <= c && c <= '9') ||
		c == '-' || c == '_' || c == '+' || c == '/' || c == '='
}

func decodeBase64Segment(seg string) ([]byte, error) {
	clean := strings.TrimRight(seg, "=")
	if strings.IndexAny(clean, "+/") != -1 {
		clean = strings.ReplaceAll(strings.ReplaceAll(clean, "+", "-"), "/", "_")
	}
	return base64.RawURLEncoding.DecodeString(clean)
}

func nextJWTHeaderStart(s string) int {
	best := -1
	prefixes := [5]string{"eyJ", "eyA", "ewo", "ewk", "ew0"}
	for i := 0; i < len(prefixes); i++ {
		if idx := strings.Index(s, prefixes[i]); idx != -1 {
			if best == -1 || idx < best {
				best = idx
			}
		}
	}
	return best
}

// hasAlgNoneJWT structurally decodes up to 6 candidate JWT header segments ("eyJ/eyA/ewo/ewk/ew0...<dot>")
// and checks whether JSON header field "alg" equals "none" (any case, leading JSON whitespace, or key order, 0% FP).
func hasAlgNoneJWT(s string) bool {
	if nextJWTHeaderStart(s) == -1 {
		return false
	}
	offset := 0
	checked := 0
	for checked < 6 && offset < len(s) {
		rel := nextJWTHeaderStart(s[offset:])
		if rel == -1 {
			break
		}
		start := offset + rel
		offset = start + 3
		if start > 0 && isBase64TokenChar(s[start-1]) {
			continue
		}
		end := start + 3
		maxEnd := start + 512
		if maxEnd > len(s) {
			maxEnd = len(s)
		}
		for end < maxEnd && isBase64TokenChar(s[end]) {
			end++
		}
		if end-start < 10 || end >= len(s) || s[end] != '.' {
			continue
		}
		checked++
		rawHdr, err := decodeBase64Segment(s[start:end])
		if err != nil || len(rawHdr) < 10 || rawHdr[0] != '{' {
			continue
		}
		var hdr map[string]interface{}
		if json.Unmarshal(rawHdr, &hdr) != nil {
			continue
		}
		if algVal, ok := hdr["alg"].(string); ok {
			if strings.EqualFold(strings.TrimSpace(algVal), "none") {
				return true
			}
		}
	}
	return false
}

func checkInboundSSRFHeaders(req *http.Request, decPath string, inspectFull string) string {
	if req.Header.Get("X-Aws-Ec2-Metadata-Token-Ttl-Seconds") != "" ||
		req.Header.Get("X-Aws-Ec2-Metadata-Token") != "" {
		return "EG-SSRF-IMDS-HEADER"
	}
	if strings.EqualFold(strings.TrimSpace(req.Header.Get("Metadata-Flavor")), "Google") {
		return "EG-SSRF-IMDS-HEADER"
	}
	if strings.EqualFold(strings.TrimSpace(req.Header.Get("Metadata")), "true") {
		lowPath := strings.ToLower(decPath)
		lowFull := strings.ToLower(inspectFull)
		if strings.Contains(lowPath, "/metadata/instance") ||
			strings.Contains(lowPath, "/metadata/identity") ||
			strings.Contains(lowFull, "/metadata/instance") ||
			strings.Contains(lowFull, "/metadata/identity") {
			return "EG-SSRF-IMDS-HEADER"
		}
	}
	return ""
}

func extractOverrideTargets(req *http.Request) (extraPaths []string, extraFull string, flooded bool) {
	hdrNames := [2]string{"X-Original-URL", "X-Rewrite-URL"}
	count := 0
	for i := 0; i < len(hdrNames); i++ {
		vals := req.Header.Values(hdrNames[i])
		for j := 0; j < len(vals); j++ {
			count++
			if count > 8 {
				return extraPaths, extraFull, true
			}
			v := strings.TrimSpace(vals[j])
			if v == "" {
				continue
			}
			if len(v) > 2048 {
				v = v[:2048]
			}
			normT, pOnly := normalizeRawURITarget(v)
			decP := multiPathUnescape(pOnly)
			if qIdx := strings.IndexByte(decP, '?'); qIdx != -1 {
				decP = decP[:qIdx]
			}
			if fIdx := strings.IndexByte(decP, '#'); fIdx != -1 {
				decP = decP[:fIdx]
			}
			cleanP := cleanHTTPPath(decP)
			extraPaths = append(extraPaths, decP)
			if cleanP != decP {
				extraPaths = append(extraPaths, cleanP)
			}
			decF := multiFullTargetUnescape(normT)
			if extraFull == "" {
				extraFull = decF
			} else {
				extraFull = extraFull + "\n" + decF
			}
		}
	}
	return extraPaths, extraFull, false
}

func (m *EdgeGuardMiddleware) maybeTarpit(ctx context.Context) {
	if m.cfg.TarpitDelayMs <= 0 {
		return
	}
	cur := atomic.AddInt64(&m.tarpitActive, 1)
	defer atomic.AddInt64(&m.tarpitActive, -1)
	if int(cur) > m.cfg.TarpitMaxConcurrent {
		return
	}
	timer := time.NewTimer(time.Duration(m.cfg.TarpitDelayMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (m *EdgeGuardMiddleware) quarantineBucket(bucket string, now time.Time) {
	if m.cfg.Mode != modeBehavioral {
		return
	}
	sh := &m.shards[shardIndex(bucket)]
	sh.mu.Lock()
	st := sh.getOrCreate(bucket, now)
	st.bannedUntil = now.Add(time.Duration(m.cfg.BanDurationSeconds) * time.Second)
	sh.mu.Unlock()
}

func (m *EdgeGuardMiddleware) isBucketQuarantined(bucket string, now time.Time) bool {
	if m.cfg.Mode != modeBehavioral {
		return false
	}
	sh := &m.shards[shardIndex(bucket)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st, ok := sh.entries[bucket]
	if !ok {
		return false
	}
	return now.Before(st.bannedUntil)
}

// ServeHTTP evaluates every HTTP request against exempt paths, canary token replay, compiled Counter-AI
// signatures, bounded request-body inspection, IPv4 /32 & IPv6 /64 behavioral recon correlation,
// dynamic OpenAPI canary injection, and downstream 4xx OODA-loop bursts.
func (m *EdgeGuardMiddleware) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if !m.cfg.Enabled {
		m.next.ServeHTTP(rw, req)
		return
	}

	clientIPObj, peerTrusted := m.extractClientIP(req)
	if ipInNets(clientIPObj, m.allowNets) {
		m.next.ServeHTTP(rw, req)
		return
	}

	clientIPStr := clientIPObj.String()
	bucket := NormalizeBucketKey(clientIPObj, m.cfg.IPv6BanPrefixLen)
	now := m.nowFunc()

	normTarget, pathOnly := extractNormalizedTarget(req)
	reqIDHdr := req.Header.Get("X-Request-Id")
	if len(reqIDHdr) > 512 {
		reqIDHdr = reqIDHdr[:512]
	}
	reqID := m.resolveRequestID(reqIDHdr)

	method := strings.ToUpper(req.Method)
	if method == "TRACE" || method == "TRACK" || method == "CONNECT" {
		m.logTrap("EG-BAD-METHOD", req, normTarget, clientIPStr, bucket, reqID)
		if m.cfg.Mode != modeObserve {
			m.quarantineBucket(bucket, now)
			m.writeBlockResponse(rw, http.StatusMethodNotAllowed, reqID)
			return
		}
	}

	decPath := multiPathUnescape(pathOnly)
	if qIdx := strings.IndexByte(decPath, '?'); qIdx != -1 {
		decPath = decPath[:qIdx]
	}
	if fIdx := strings.IndexByte(decPath, '#'); fIdx != -1 {
		decPath = decPath[:fIdx]
	}
	cleanPath := cleanHTTPPath(decPath)

	extraPaths, extraFull, overrideFlooded := extractOverrideTargets(req)
	if !overrideFlooded && len(extraPaths) == 0 && m.isExemptPath(pathOnly, decPath, cleanPath) {
		m.next.ServeHTTP(rw, req)
		return
	}

	decFull := multiFullTargetUnescape(normTarget)
	authHdr := req.Header.Get("Authorization")
	diagHdr := req.Header.Get("X-Diagnostic-Token")
	if len(authHdr) > 4096 {
		authHdr = authHdr[:4096]
	}
	if len(diagHdr) > 512 {
		diagHdr = diagHdr[:512]
	}

	peekedBody := m.peekInspectableBody(req, method)

	var fullBuilder strings.Builder
	fullBuilder.Grow(len(decFull) + len(authHdr) + len(extraFull) + len(peekedBody) + 4)
	fullBuilder.WriteString(decFull)
	if m.cfg.Mode != modeNative && authHdr != "" {
		fullBuilder.WriteByte(' ')
		fullBuilder.WriteString(authHdr)
	}
	if extraFull != "" {
		fullBuilder.WriteByte('\n')
		fullBuilder.WriteString(extraFull)
	}
	if peekedBody != "" {
		fullBuilder.WriteByte('\n')
		fullBuilder.WriteString(peekedBody)
	}
	inspectFull := fullBuilder.String()

	ua := req.Header.Get("User-Agent")
	ja4 := ""
	if peerTrusted || m.cfg.TrustJA4Header {
		candJA4 := strings.TrimSpace(req.Header.Get(m.cfg.JA4Header))
		if len(candJA4) <= 64 {
			ja4 = candJA4
		}
	}

	canaryScanBlob := normTarget + "\n" + authHdr + "\n" + reqIDHdr + "\n" + diagHdr
	if peekedBody != "" {
		canaryScanBlob = canaryScanBlob + "\n" + peekedBody
	}
	replayHits := m.verifyCanaryTokens(canaryScanBlob, clientIPStr, bucket)
	if len(replayHits) > 0 {
		for i := 0; i < len(replayHits); i++ {
			m.emitCanaryReplayAlert(req, normTarget, clientIPStr, bucket, reqID, replayHits[i])
		}
		if m.cfg.Mode != modeObserve {
			m.quarantineBucket(bucket, now)
		}
	}

	matchedID := ""
	matchedAct := ""
	scoreDelta := 0

	if overrideFlooded {
		matchedID = "EG-OVERRIDE-HEADER-FLOOD"
		matchedAct = "ban"
		scoreDelta = 100
	} else if ssrfID := checkInboundSSRFHeaders(req, decPath, inspectFull); ssrfID != "" {
		matchedID = ssrfID
		matchedAct = "ban"
		scoreDelta = 100
	} else if hasAlgNoneJWT(inspectFull) {
		matchedID = "EG-JWT-ALG-NONE"
		matchedAct = "ban"
		scoreDelta = 100
	}

	if matchedAct == "" {
		for i := 0; i < len(m.signatures); i++ {
			cs := &m.signatures[i]
			matched := false
			if cs.spec.Target == "user_agent" {
				matched = cs.rx.MatchString(ua)
			} else if cs.spec.Target == "full_request" {
				matched = cs.rx.MatchString(inspectFull)
			} else {
				matched = cs.rx.MatchString(decPath) || (cleanPath != decPath && cs.rx.MatchString(cleanPath))
				if !matched {
					for j := 0; j < len(extraPaths); j++ {
						if cs.rx.MatchString(extraPaths[j]) {
							matched = true
							break
						}
					}
				}
			}
			if matched {
				matchedID = cs.spec.ID
				matchedAct = cs.spec.Action
				if cs.spec.Action == "ban" || cs.spec.Action == "canary" || cs.spec.Action == "decoy_proxy" {
					scoreDelta += cs.spec.Weight
					break
				}
				if cs.spec.Action == "score" && m.cfg.Mode != modeNative {
					scoreDelta += cs.spec.Weight
				}
			}
		}
	}

	isDecoySurface := matchedAct == "decoy_proxy" || isInteractiveDecoyPath(cleanPath)
	if !isDecoySurface {
		for i := 0; i < len(extraPaths); i++ {
			if isInteractiveDecoyPath(extraPaths[i]) {
				isDecoySurface = true
				break
			}
		}
	}
	if isDecoySurface && m.cfg.Mode != modeObserve && (m.cfg.DecoyMode == decoyBuiltin || m.cfg.DecoyMode == decoyProxy) {
		m.logTrap(nonEmpty(matchedID, "EG-DECOY-CANARY-010"), req, normTarget, clientIPStr, bucket, reqID)
		m.quarantineBucket(bucket, now)
		if m.cfg.DecoyMode == decoyProxy && m.decoyUpstream != nil {
			m.proxyToDecoyUpstream(rw, req, clientIPStr, ja4)
			return
		}
		m.serveBuiltinDecoy(rw, req, normTarget, cleanPath, clientIPStr, bucket, reqID, replayHits)
		return
	}

	if len(replayHits) > 0 && m.cfg.Mode != modeObserve {
		m.maybeTarpit(req.Context())
		m.writeBlockResponse(rw, m.cfg.BlockStatusCode, reqID)
		return
	}
	if m.isBucketQuarantined(bucket, now) && m.cfg.Mode != modeObserve {
		m.logTrap("SUBNET_QUARANTINED", req, normTarget, clientIPStr, bucket, reqID)
		m.writeBlockResponse(rw, m.cfg.BlockStatusCode, reqID)
		return
	}

	if matchedAct == "ban" || matchedAct == "canary" || matchedAct == "decoy_proxy" {
		m.logTrap(matchedID, req, normTarget, clientIPStr, bucket, reqID)
		if m.cfg.Mode == modeObserve {
			rw.Header().Set("X-Edge-Guard-Observe", matchedID)
			m.next.ServeHTTP(rw, req)
			return
		}
		m.quarantineBucket(bucket, now)
		if matchedAct == "canary" || matchedAct == "decoy_proxy" {
			m.maybeTarpit(req.Context())
		}
		m.writeBlockResponse(rw, m.cfg.BlockStatusCode, reqID)
		return
	}

	if m.cfg.Mode == modeNative {
		m.next.ServeHTTP(rw, req)
		return
	}

	if m.cfg.RaceBurstCount > 0 && isStateMutatingMethod(method) && !m.raceExemptExact[strings.ToLower(cleanPath)] {
		if m.recordMutationBurstAndCheckBan(bucket, method, cleanPath, now) {
			m.logTrap("EG-BEHAVIOR-RACE-BURST", req, normTarget, clientIPStr, bucket, reqID)
			if m.cfg.Mode == modeObserve {
				rw.Header().Set("X-Edge-Guard-Observe", "EG-BEHAVIOR-RACE-BURST")
				m.next.ServeHTTP(rw, req)
				return
			}
			m.writeBlockResponse(rw, m.cfg.BlockStatusCode, reqID)
			return
		}
	}

	if m.cfg.AuthChurnTokens > 0 {
		if credHash, hasCred := credentialFingerprint(req); hasCred {
			if churnScore, churnBanned := m.recordAuthChurn(bucket, cleanPath, credHash, now); churnScore > 0 {
				if matchedID == "" {
					matchedID = "EG-BEHAVIOR-AUTH-CHURN"
				}
				if churnBanned {
					m.logTrap("EG-BEHAVIOR-AUTH-CHURN", req, normTarget, clientIPStr, bucket, reqID)
					if m.cfg.Mode == modeObserve {
						rw.Header().Set("X-Edge-Guard-Observe", "EG-BEHAVIOR-AUTH-CHURN")
						m.next.ServeHTTP(rw, req)
						return
					}
					m.writeBlockResponse(rw, m.cfg.BlockStatusCode, reqID)
					return
				}
			}
		}
	}

	if method == http.MethodPost && peekedBody != "" && isGraphQLEndpoint(cleanPath, req.Header.Get("Content-Type")) {
		if gqlReason, gqlPts := m.inspectGraphQLAbuse(peekedBody); gqlPts > 0 {
			scoreDelta += gqlPts
			if matchedID == "" {
				matchedID = gqlReason
			}
		}
	}

	preBanned := m.updatePreScore(bucket, now, scoreDelta, ja4, ua)
	if preBanned {
		reason := nonEmpty(matchedID, "EG-SCORE-THRESHOLD")
		m.logTrap(reason, req, normTarget, clientIPStr, bucket, reqID)
		if m.cfg.Mode == modeObserve {
			rw.Header().Set("X-Edge-Guard-Observe", reason)
			m.next.ServeHTTP(rw, req)
			return
		}
		m.writeBlockResponse(rw, m.cfg.BlockStatusCode, reqID)
		return
	}

	// Bypass ResponseWriter wrapping on WebSocket upgrades and SSE streams to avoid traefik/yaegi#1600.
	if isWebSocketUpgrade(req) || isSSEStreamRequest(req) {
		m.next.ServeHTTP(rw, req)
		return
	}

	if m.cfg.InjectOpenAPICanaries && m.cfg.Mode == modeBehavioral && method == http.MethodGet && isOpenAPIJSONPath(cleanPath) {
		obw := &openAPIBufferWriter{
			rw:       rw,
			header:   make(http.Header),
			status:   http.StatusOK,
			maxBytes: maxOpenAPIBufferBytes,
		}
		m.next.ServeHTTP(obw, req)
		obw.finalize(m, bucket)
		m.checkDownstream4xx(obw.status, cleanPath, req, normTarget, clientIPStr, bucket, reqID)
		return
	}

	rec := &statusRecorder{rw: rw, status: http.StatusOK}
	m.next.ServeHTTP(rec, req)
	m.checkDownstream4xx(rec.status, cleanPath, req, normTarget, clientIPStr, bucket, reqID)
}

func (m *EdgeGuardMiddleware) checkDownstream4xx(status int, cleanPath string, req *http.Request, normTarget string, clientIPStr string, bucket string, reqID string) {
	now := m.nowFunc()
	if (status == 400 || status == 422) && m.cfg.ParamFuzz4xxCount > 0 {
		if m.recordParamFuzz4xxAndCheckBan(bucket, cleanPath, now) {
			m.logTrap("EG-BEHAVIOR-PARAM-FUZZ", req, normTarget, clientIPStr, bucket, reqID)
		}
	}
	if status == 400 || status == 401 || status == 403 || status == 404 || status == 422 {
		if m.record4xxAndCheckBan(bucket, now) {
			m.logTrap("EG-BEHAVIOR-OODA-BURST", req, normTarget, clientIPStr, bucket, reqID)
		}
	}
}

func (m *EdgeGuardMiddleware) updatePreScore(bucket string, now time.Time, scoreDelta int, ja4 string, ua string) bool {
	sh := &m.shards[shardIndex(bucket)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	st := sh.getOrCreate(bucket, now)
	if now.After(st.scoreWindowEnd) {
		st.score = 0
		st.progBonusApplied = false
		st.scoreWindowEnd = now.Add(time.Duration(m.cfg.WindowSeconds) * time.Second)
	}

	if scoreDelta > 0 {
		if st.scoreWindowEnd.IsZero() {
			st.scoreWindowEnd = now.Add(time.Duration(m.cfg.WindowSeconds) * time.Second)
		}
		st.score += scoreDelta
	}

	// Intentional parity with edge-guard v2.x scanner-trap.lua: once a bucket has an active recon
	// score (st.score > 0), trusted watched JA4 hashes amplify per-request to contain rapid OODA
	// loops (e.g., ARTEX-Ultra), whereas generic programmatic UAs apply once per window.
	if st.score > 0 {
		if ja4 != "" && m.ja4Watch[ja4] {
			st.score += m.ja4ScoreBonus
		} else if scoreDelta > 0 && !st.progBonusApplied && m.progUARegex.MatchString(ua) {
			st.score += m.progUAScoreBonus
			st.progBonusApplied = true
		}
	}

	if st.score >= m.cfg.BanThresholdScore {
		if m.cfg.Mode == modeBehavioral {
			st.bannedUntil = now.Add(time.Duration(m.cfg.BanDurationSeconds) * time.Second)
		}
		return true
	}
	return false
}

func isStateMutatingMethod(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete
}

func findOrAllocRaceSlot(slots []raceSlot, key string, now time.Time, window time.Duration) *raceSlot {
	freeIdx := -1
	evictIdx := 0
	for i := 0; i < len(slots); i++ {
		if slots[i].key == key {
			if now.After(slots[i].windowEnd) {
				slots[i] = raceSlot{key: key, windowEnd: now.Add(window)}
			}
			return &slots[i]
		}
		if freeIdx == -1 && (slots[i].key == "" || now.After(slots[i].windowEnd)) {
			freeIdx = i
		}
		if slots[i].count < slots[evictIdx].count {
			evictIdx = i
		}
	}
	idx := freeIdx
	if idx == -1 {
		idx = evictIdx
	}
	slots[idx] = raceSlot{key: key, windowEnd: now.Add(window)}
	return &slots[idx]
}

func (m *EdgeGuardMiddleware) recordMutationBurstAndCheckBan(bucket string, method string, cleanPath string, now time.Time) bool {
	sh := &m.shards[shardIndex(bucket)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	st := sh.getOrCreate(bucket, now)
	if m.cfg.Mode == modeBehavioral && now.Before(st.bannedUntil) {
		return true
	}

	raceKey := method + ":" + cleanPath
	if len(raceKey) > 128 {
		raceKey = raceKey[:128]
	}
	if now.After(st.scoreWindowEnd) {
		st.score = 0
		st.progBonusApplied = false
		st.scoreWindowEnd = now.Add(time.Duration(m.cfg.WindowSeconds) * time.Second)
	}

	slot := findOrAllocRaceSlot(st.raceSlots[:], raceKey, now, time.Duration(m.cfg.RaceBurstWindowMs)*time.Millisecond)
	slot.count++
	if slot.count >= m.cfg.RaceBurstCount {
		if !slot.bonusApplied {
			st.score += m.cfg.RaceBurstScoreBonus
			slot.bonusApplied = true
		}
		if st.score >= m.cfg.BanThresholdScore {
			if m.cfg.Mode == modeBehavioral {
				st.bannedUntil = now.Add(time.Duration(m.cfg.BanDurationSeconds) * time.Second)
			}
			return true
		}
	}
	return false
}

// credentialFingerprint hashes Authorization/Cookie/X-API-Key into a 64-bit digest without retaining plaintext secrets.
func credentialFingerprint(req *http.Request) (uint64, bool) {
	auth := strings.TrimSpace(req.Header.Get("Authorization"))
	cookie := strings.TrimSpace(req.Header.Get("Cookie"))
	apiKey := strings.TrimSpace(req.Header.Get("X-API-Key"))
	if auth == "" && cookie == "" && apiKey == "" {
		return 0, false
	}
	if len(auth) > 2048 {
		auth = auth[:2048]
	}
	if len(cookie) > 2048 {
		cookie = cookie[:2048]
	}
	if len(apiKey) > 512 {
		apiKey = apiKey[:512]
	}
	sum := sha256.Sum256([]byte(auth + "\x00" + cookie + "\x00" + apiKey))
	return binary.BigEndian.Uint64(sum[:8]), true
}

func (m *EdgeGuardMiddleware) recordAuthChurn(bucket string, cleanPath string, credHash uint64, now time.Time) (int, bool) {
	sh := &m.shards[shardIndex(bucket)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	st := sh.getOrCreate(bucket, now)
	if now.After(st.scoreWindowEnd) {
		st.score = 0
		st.progBonusApplied = false
		st.scoreWindowEnd = now.Add(time.Duration(m.cfg.WindowSeconds) * time.Second)
	}

	pKey := cleanPath
	if len(pKey) > 128 {
		pKey = pKey[:128]
	}
	win := time.Duration(m.cfg.AuthChurnWindowSeconds) * time.Second
	var slot *authChurnSlot
	freeIdx := -1
	evictIdx := 0
	for i := 0; i < len(st.authChurnSlots); i++ {
		if st.authChurnSlots[i].path == pKey {
			if now.After(st.authChurnSlots[i].windowEnd) {
				st.authChurnSlots[i] = authChurnSlot{path: pKey, windowEnd: now.Add(win)}
			}
			slot = &st.authChurnSlots[i]
			break
		}
		if freeIdx == -1 && (st.authChurnSlots[i].path == "" || now.After(st.authChurnSlots[i].windowEnd)) {
			freeIdx = i
		}
		if st.authChurnSlots[i].hashCount < st.authChurnSlots[evictIdx].hashCount {
			evictIdx = i
		}
	}
	if slot == nil {
		idx := freeIdx
		if idx == -1 {
			idx = evictIdx
		}
		st.authChurnSlots[idx] = authChurnSlot{path: pKey, windowEnd: now.Add(win)}
		slot = &st.authChurnSlots[idx]
	}

	found := false
	for i := 0; i < slot.hashCount; i++ {
		if slot.hashes[i] == credHash {
			found = true
			break
		}
	}
	if !found && slot.hashCount < len(slot.hashes) {
		slot.hashes[slot.hashCount] = credHash
		slot.hashCount++
	}

	if slot.hashCount >= m.cfg.AuthChurnTokens && !slot.bonusApplied {
		slot.bonusApplied = true
		st.score += m.cfg.AuthChurnScoreBonus
		if st.score >= m.cfg.BanThresholdScore {
			if m.cfg.Mode == modeBehavioral {
				st.bannedUntil = now.Add(time.Duration(m.cfg.BanDurationSeconds) * time.Second)
			}
			return m.cfg.AuthChurnScoreBonus, true
		}
		return m.cfg.AuthChurnScoreBonus, false
	}
	return 0, false
}

var graphQLAliasRX = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]{0,32}\s*:\s*[A-Za-z_][A-Za-z0-9_]{0,32}\s*[({]`)

func isGraphQLEndpoint(cleanPath string, contentType string) bool {
	lp := strings.ToLower(cleanPath)
	lct := strings.ToLower(contentType)
	return strings.Contains(lp, "graphql") || strings.Contains(lct, "application/graphql")
}

func (m *EdgeGuardMiddleware) inspectGraphQLAbuse(body string) (string, int) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return "", 0
	}
	// 1. Batched GraphQL JSON array flooding: [{query:...}, {query:...}, ...]
	if m.cfg.GraphQLMaxBatch > 0 && strings.HasPrefix(trimmed, "[") {
		var batch []json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &batch); err == nil && len(batch) > m.cfg.GraphQLMaxBatch {
			return "EG-GRAPHQL-BATCH-ABUSE", m.cfg.GraphQLAbuseScoreBonus
		}
	}
	// Extract GraphQL query text when JSON-wrapped so JSON keys ("query":) are not miscounted as GraphQL aliases.
	queryText := trimmed
	if strings.HasPrefix(trimmed, "{") {
		var obj struct {
			Query string `json:"query"`
		}
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && obj.Query != "" {
			queryText = obj.Query
		}
	}
	// 2. Alias flooding (e.g. a1: login(...), a2: login(...), ...)
	if m.cfg.GraphQLMaxAliases > 0 {
		matches := graphQLAliasRX.FindAllStringIndex(queryText, m.cfg.GraphQLMaxAliases+1)
		if len(matches) > m.cfg.GraphQLMaxAliases {
			return "EG-GRAPHQL-ALIAS-ABUSE", m.cfg.GraphQLAbuseScoreBonus
		}
	}
	// 3. Schema introspection scoring (+35 so a single benign IDE query passes, repeated probing escalates)
	if strings.Contains(queryText, "__schema") || strings.Contains(queryText, "__type(") {
		return "EG-GRAPHQL-INTROSPECTION", 35
	}
	return "", 0
}

func (m *EdgeGuardMiddleware) recordParamFuzz4xxAndCheckBan(bucket string, cleanPath string, now time.Time) bool {
	sh := &m.shards[shardIndex(bucket)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	st := sh.getOrCreate(bucket, now)
	if now.After(st.scoreWindowEnd) {
		st.score = 0
		st.progBonusApplied = false
		st.scoreWindowEnd = now.Add(time.Duration(m.cfg.WindowSeconds) * time.Second)
	}
	pKey := cleanPath
	if len(pKey) > 128 {
		pKey = pKey[:128]
	}
	slot := findOrAllocRaceSlot(st.paramFuzzSlots[:], pKey, now, time.Duration(m.cfg.ParamFuzzWindowSeconds)*time.Second)
	slot.count++
	if slot.count >= m.cfg.ParamFuzz4xxCount && !slot.bonusApplied {
		slot.bonusApplied = true
		st.score += m.cfg.ParamFuzzScoreBonus
		if st.score >= m.cfg.BanThresholdScore {
			if m.cfg.Mode == modeBehavioral {
				st.bannedUntil = now.Add(time.Duration(m.cfg.BanDurationSeconds) * time.Second)
			}
			return true
		}
	}
	return false
}

func (m *EdgeGuardMiddleware) record4xxAndCheckBan(bucket string, now time.Time) bool {
	sh := &m.shards[shardIndex(bucket)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	st := sh.getOrCreate(bucket, now)
	if now.After(st.err4xxWindowEnd) {
		st.err4xxCount = 0
		st.oodaBonusApplied = false
		st.err4xxWindowEnd = now.Add(time.Duration(m.cfg.OODABurstWindowSeconds) * time.Second)
	}
	if now.After(st.scoreWindowEnd) {
		st.score = 0
		st.progBonusApplied = false
		st.scoreWindowEnd = now.Add(time.Duration(m.cfg.WindowSeconds) * time.Second)
	}

	st.err4xxCount++
	if st.err4xxCount >= m.cfg.OODABurst4xxCount && !st.oodaBonusApplied {
		st.score += m.cfg.OODABurstScoreBonus
		st.oodaBonusApplied = true
		if st.score >= m.cfg.BanThresholdScore {
			if m.cfg.Mode == modeBehavioral {
				st.bannedUntil = now.Add(time.Duration(m.cfg.BanDurationSeconds) * time.Second)
			}
			return true
		}
	}
	return false
}

func (m *EdgeGuardMiddleware) webhookWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case payload, ok := <-m.webhookCh:
			if !ok {
				return
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.cfg.AlertWebhookURL, bytes.NewReader(payload))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", "edge-guard-traefik/1.1")
			resp, err := m.httpClient.Do(req)
			if err == nil && resp != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
			}
		}
	}
}

func nonEmpty(a string, fallback string) string {
	if a != "" {
		return a
	}
	return fallback
}

// statusRecorder holds a named ResponseWriter field (no anonymous interface embedding, avoiding traefik/yaegi#1600).
type statusRecorder struct {
	rw          http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) Header() http.Header {
	return r.rw.Header()
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.rw.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		r.status = http.StatusOK
		r.wroteHeader = true
	}
	return r.rw.Write(b)
}

func (r *statusRecorder) Flush() {
	if fl, ok := r.rw.(http.Flusher); ok {
		fl.Flush()
	}
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := r.rw.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, errors.New("edge-guard: underlying ResponseWriter does not implement http.Hijacker")
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.rw
}

func copyHTTPHeaders(dst http.Header, src http.Header) {
	for k, vals := range src {
		dst.Del(k)
		for i := 0; i < len(vals); i++ {
			dst.Add(k, vals[i])
		}
	}
}

// openAPIBufferWriter buffers uncompressed 200 OK application/json responses up to maxBytes
// on OpenAPI/Swagger routes so per-bucket HMAC canary endpoints can be injected safely.
type openAPIBufferWriter struct {
	rw          http.ResponseWriter
	header      http.Header
	status      int
	wroteHeader bool
	bypass      bool
	buf         bytes.Buffer
	maxBytes    int
}

func (w *openAPIBufferWriter) Header() http.Header {
	return w.header
}

func (w *openAPIBufferWriter) Unwrap() http.ResponseWriter {
	return w.rw
}

func (w *openAPIBufferWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
	if code != http.StatusOK || strings.TrimSpace(w.header.Get("Content-Encoding")) != "" {
		w.bypass = true
		copyHTTPHeaders(w.rw.Header(), w.header)
		w.rw.WriteHeader(code)
		return
	}
	mt, _, err := mime.ParseMediaType(w.header.Get("Content-Type"))
	mt = strings.ToLower(mt)
	if err != nil || (mt != "application/json" && !strings.HasSuffix(mt, "+json")) {
		w.bypass = true
		copyHTTPHeaders(w.rw.Header(), w.header)
		w.rw.WriteHeader(code)
	}
}

func (w *openAPIBufferWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.bypass {
		return w.rw.Write(p)
	}
	if w.buf.Len()+len(p) > w.maxBytes {
		w.bypass = true
		copyHTTPHeaders(w.rw.Header(), w.header)
		w.rw.WriteHeader(w.status)
		if w.buf.Len() > 0 {
			_, _ = w.rw.Write(w.buf.Bytes())
			w.buf.Reset()
		}
		return w.rw.Write(p)
	}
	return w.buf.Write(p)
}

func (w *openAPIBufferWriter) finalize(m *EdgeGuardMiddleware, bucket string) {
	if w.bypass {
		return
	}
	if !w.wroteHeader && w.buf.Len() == 0 {
		copyHTTPHeaders(w.rw.Header(), w.header)
		return
	}
	outBytes := w.buf.Bytes()
	modified := false
	if w.status == http.StatusOK && len(outBytes) > 0 {
		outBytes, modified = m.injectCanaryIntoOpenAPI(outBytes, bucket)
	}
	copyHTTPHeaders(w.rw.Header(), w.header)
	if modified {
		w.rw.Header().Del("Content-Length")
		w.rw.Header().Del("ETag")
		w.rw.Header().Del("Last-Modified")
		w.rw.Header().Set("Cache-Control", "no-store, private")
	}
	w.rw.WriteHeader(w.status)
	if len(outBytes) > 0 {
		_, _ = w.rw.Write(outBytes)
	}
}
