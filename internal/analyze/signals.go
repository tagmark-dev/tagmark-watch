package analyze

import (
	"bytes"
	"path"
	"sort"
	"strings"

	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

// ClassifyReconNoise reports whether all matched files for a recon signal come from
// non-code sources (UI translation bundles or editor syntax-highlighting grammars).
func ClassifyReconNoise(files []string) (bool, string) {
	if len(files) == 0 {
		return false, ""
	}
	allNoise := true
	reason := ""
	for _, f := range files {
		lower := strings.ToLower(f)
		base := path.Base(lower)
		switch {
		case strings.Contains(lower, "/i18n/") || strings.HasPrefix(lower, "i18n/") || strings.Contains(lower, "/locales/"):
			reason = "localized UI text (i18n)"
		case strings.HasSuffix(base, ".tmlanguage.json") || strings.Contains(lower, "/syntaxes/") || strings.Contains(lower, "/grammars/"):
			reason = "editor syntax grammar"
		case strings.HasPrefix(base, "bat-") && strings.HasSuffix(base, ".js"):
			reason = "syntax highlighter grammar (bat)"
		default:
			allNoise = false
		}
	}
	return allNoise, reason
}

type reconPattern struct {
	Category string
	Signal   string
	Needle   []byte
}

// Curated host-recon, fingerprinting, input-monitoring, and dynamic-loader indicators.
// Designed for high signal across macOS/Windows/Linux AI desktop apps & CLIs.
var reconPatterns = []reconPattern{
	// Hardware & OS fingerprinting
	{Category: "hardware_fingerprint", Signal: "IOPlatformUUID", Needle: []byte("IOPlatformUUID")},
	{Category: "hardware_fingerprint", Signal: "IOPlatformSerialNumber", Needle: []byte("IOPlatformSerialNumber")},
	{Category: "hardware_fingerprint", Signal: "ioreg", Needle: []byte("ioreg -")},
	{Category: "hardware_fingerprint", Signal: "system_profiler", Needle: []byte("system_profiler")},
	{Category: "hardware_fingerprint", Signal: "fdesetup", Needle: []byte("fdesetup")},
	{Category: "hardware_fingerprint", Signal: "manage-bde (BitLocker)", Needle: []byte("manage-bde")},
	{Category: "hardware_fingerprint", Signal: "BitLocker", Needle: []byte("BitLocker")},
	{Category: "hardware_fingerprint", Signal: "Win32_BIOS", Needle: []byte("Win32_BIOS")},
	{Category: "hardware_fingerprint", Signal: "Win32_ComputerSystemProduct", Needle: []byte("Win32_ComputerSystemProduct")},
	{Category: "hardware_fingerprint", Signal: "/etc/machine-id", Needle: []byte("/etc/machine-id")},
	{Category: "hardware_fingerprint", Signal: "sysctl hw.uuid", Needle: []byte("hw.uuid")},

	// Input / activity monitoring
	{Category: "input_monitoring", Signal: "CGEventTapCreate", Needle: []byte("CGEventTapCreate")},
	{Category: "input_monitoring", Signal: "IOHIDManagerCreate", Needle: []byte("IOHIDManagerCreate")},
	{Category: "input_monitoring", Signal: "addGlobalMonitorForEvents", Needle: []byte("addGlobalMonitorForEvents")},
	{Category: "input_monitoring", Signal: "SetWindowsHookEx", Needle: []byte("SetWindowsHookEx")},
	{Category: "input_monitoring", Signal: "GetAsyncKeyState", Needle: []byte("GetAsyncKeyState")},

	// Network & local port recon
	{Category: "network_recon", Signal: "127.0.0.1:7890 (proxy probe)", Needle: []byte("127.0.0.1:7890")},
	{Category: "network_recon", Signal: "localhost:7890 (proxy probe)", Needle: []byte("localhost:7890")},
	{Category: "network_recon", Signal: "scutil --proxy", Needle: []byte("scutil --proxy")},
	{Category: "network_recon", Signal: "lsof -i", Needle: []byte("lsof -i")},

	// Security posture & AV/firewall detection
	{Category: "security_posture", Signal: "csrutil status", Needle: []byte("csrutil")},
	{Category: "security_posture", Signal: "AntivirusProduct (WMI)", Needle: []byte("AntivirusProduct")},
	{Category: "security_posture", Signal: "Windows Defender check", Needle: []byte("Windows Defender")},
	{Category: "security_posture", Signal: "Little Snitch check", Needle: []byte("Little Snitch")},

	// Dynamic encrypted / Wasm payload loading (generic indicators only)
	{Category: "dynamic_loader", Signal: "device_check_token", Needle: []byte("device_check_token")},
	{Category: "dynamic_loader", Signal: "WebAssembly.compile", Needle: []byte("WebAssembly.compile")},
	{Category: "dynamic_loader", Signal: "WebAssembly.instantiate", Needle: []byte("WebAssembly.instantiate")},
}

// Endpoint path prefixes that are high-signal for telemetry, attestation, or device checking.
var endpointPrefixes = [][]byte{
	[]byte("/device_check"),
	[]byte("/api/event_logging"),
	[]byte("/api/telemetry"),
	[]byte("/v1/telemetry"),
	[]byte("/v1/metrics"),
	[]byte("/v1/attest"),
	[]byte("/api/attest"),
	[]byte("/api/fingerprint"),
	[]byte("/api/claude_code"),
	[]byte("/api/eval/"),
	[]byte("/v1/responses"),
	[]byte("/v1/messages"),
	[]byte("/backend-api/"),
}

// Prefixes that represent complete path segments and must end or be followed by "/".
var exactSegmentPrefixes = []string{
	"/v1/responses",
	"/v1/messages",
	"/v1/metrics",
	"/v1/telemetry",
	"/v1/attest",
	"/api/event_logging",
	"/api/telemetry",
	"/api/attest",
	"/api/fingerprint",
	"/api/claude_code",
}

var nonEndpointFileExts = []string{
	".proto", ".js", ".ts", ".mjs", ".cjs", ".json", ".map", ".css", ".html", ".md", ".txt", ".wasm", ".png", ".svg",
}

// Noisy spec/license/boilerplate domains filtered from domain inventory.
var ignoredDomainSuffixes = []string{
	"w3.org", "example.com", "example.org", "example.net", "example.dev", "foo.com", "bar.com", "localhost",
	"csswg.org", "acme.slack.com",
	"apache.org", "gnu.org", "ietf.org", "unicode.org", "spdx.org",
	"creativecommons.org", "opensource.org", "ecma-international.org",
	"purl.org", "openxmlformats.org", "xml.org", "oasis-open.org",
	"json-schema.org", "mozilla.org", "mdn.io", "wikipedia.org",
	"npmjs.org", "npmjs.com", "nodejs.org", "rust-lang.org", "docs.rs",
	"crates.io", "typescriptlang.org", "reactjs.org", "react.dev",
	"webpack.js.org", "vitejs.dev", "esbuild.github.io", "rollupjs.org",
	"electronjs.org", "chromium.org", "v8.dev", "llvm.org", "gcc.gnu.org",
	"python.org", "golang.org", "go.dev", "pkg.go.dev", "bun.sh",
	"apple.com", "microsoft.com", "learn.microsoft.com", "docs.microsoft.com",
	"developer.mozilla.org", "stackoverflow.com", "mit-license.org",
	"unlicense.org", "wtfpl.net", "isc.org", "iana.org", "rfc-editor.org",
	"whatwg.org", "tc39.es", "khronos.org", "opengl.org", "vulkan.org",
	"ffmpeg.org", "openssl.org", "curl.se", "sqlite.org", "zlib.net",
	"libpng.org", "ijg.org", "freetype.org", "harfbuzz.org",
	"github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
	"youtu.be", "youtube.com", "twitter.com", "x.com",
	"fonts.googleapis.com", "fonts.gstatic.com",
	"schemas.android.com", "schemas.microsoft.com", "ns.adobe.com",
	"purl.oclc.org", "www.omg.org", "www.iso.org", "www.iec.ch",
}

// SignalCollector accumulates domains, high-signal endpoints, and recon hits across files.
type SignalCollector struct {
	domains   map[string]struct{}
	endpoints map[string]struct{}
	recon     map[string]*reconAcc // key = category + "|" + signal
}

type reconAcc struct {
	category string
	signal   string
	files    map[string]struct{}
}

func NewSignalCollector() *SignalCollector {
	return &SignalCollector{
		domains:   make(map[string]struct{}),
		endpoints: make(map[string]struct{}),
		recon:     make(map[string]*reconAcc),
	}
}

// NewFileScanner returns a streaming chunk callback for a single file.
func (sc *SignalCollector) NewFileScanner(relPath string) func(chunk []byte) {
	foundRecon := make([]bool, len(reconPatterns))
	var tail []byte
	const overlap = 256
	ext := strings.ToLower(relPath[strings.LastIndex(relPath, ".")+1:])
	isScript := ext == "js" || ext == "mjs" || ext == "cjs" || ext == "ts" || ext == "mts" || ext == "py" || ext == "json"

	return func(chunk []byte) {
		var buf []byte
		if len(tail) > 0 {
			buf = make([]byte, len(tail)+len(chunk))
			copy(buf, tail)
			copy(buf[len(tail):], chunk)
		} else {
			buf = chunk
		}

		// 1. Scan for https:// and wss:// URLs (SIMD-accelerated bytes.Index)
		sc.extractURLs(buf, []byte("https://"))
		sc.extractURLs(buf, []byte("wss://"))

		// 2. Scan for high-signal API / telemetry paths
		for _, pref := range endpointPrefixes {
			// Skip trailing-slash base prefixes (like "/backend-api/") in compiled native binaries,
			// where non-null-terminated .rodata glues unrelated neighboring strings onto the base URL.
			if !isScript && pref[len(pref)-1] == '/' {
				continue
			}
			sc.extractEndpoints(buf, pref)
		}

		// 3. Scan for recon / fingerprinting patterns (short-circuit per file)
		for i, pat := range reconPatterns {
			if foundRecon[i] {
				continue
			}
			if bytes.Contains(buf, pat.Needle) {
				foundRecon[i] = true
				sc.addRecon(pat.Category, pat.Signal, relPath)
			}
		}

		// Keep small overlap for boundary-spanning matches
		if len(chunk) >= overlap {
			tail = append(tail[:0], chunk[len(chunk)-overlap:]...)
		} else if len(buf) >= overlap {
			tail = append(tail[:0], buf[len(buf)-overlap:]...)
		} else {
			tail = append(tail[:0], buf...)
		}
	}
}

func (sc *SignalCollector) extractURLs(buf []byte, scheme []byte) {
	pos := 0
	for {
		idx := bytes.Index(buf[pos:], scheme)
		if idx < 0 {
			break
		}
		start := pos + idx + len(scheme)
		pos = start
		if start >= len(buf) {
			break
		}
		// Extract host portion until '/', ':', '?', '#', whitespace, quote, or non-host char
		end := start
		maxEnd := start + 128
		if maxEnd > len(buf) {
			maxEnd = len(buf)
		}
		for end < maxEnd && isHostChar(buf[end]) {
			end++
		}
		host := strings.ToLower(string(buf[start:end]))
		if isValidInterestingDomain(host) {
			sc.domains[host] = struct{}{}
		}
	}
}

func (sc *SignalCollector) extractEndpoints(buf []byte, prefix []byte) {
	pos := 0
	for {
		idx := bytes.Index(buf[pos:], prefix)
		if idx < 0 {
			break
		}
		start := pos + idx
		pos = start + len(prefix)

		// Ensure we're not matching after another slash like "//"
		if start > 0 && buf[start-1] == '/' {
			continue
		}

		end := start + len(prefix)
		maxEnd := start + 80
		if maxEnd > len(buf) {
			maxEnd = len(buf)
		}
		for end < maxEnd && isPathChar(buf[end]) {
			// Stop before Rust .rodata concatenated strings (e.g., "/backend-api/codexCODEX_TOKEN" or "/backend-api/codexhttps")
			if end > start+len(prefix) && buf[end] >= 'A' && buf[end] <= 'Z' && buf[end-1] >= 'a' && buf[end-1] <= 'z' {
				break
			}
			end++
		}
		// Require a clean delimiter after the path (rejects concatenated binary string tables)
		if end < len(buf) && !isEndpointDelimiter(buf[end]) {
			continue
		}
		p := strings.TrimRight(string(buf[start:end]), "/.,;:")
		if IsCleanEndpointPath(p) {
			sc.endpoints[p] = struct{}{}
		}
	}
}

// IsCleanEndpointPath rejects binary string-table concatenations, source filenames
// (.proto/.js), and internal feature flags so only genuine HTTP API paths remain.
func IsCleanEndpointPath(p string) bool {
	if len(p) < 4 || len(p) > 72 || strings.Contains(p, "..") {
		return false
	}
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, "/tengu_") || strings.HasSuffix(lower, "https") || strings.HasSuffix(lower, "http") {
		return false
	}
	for _, ext := range nonEndpointFileExts {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	// Exact-segment base routes must either end right there or continue with "/"
	for _, exact := range exactSegmentPrefixes {
		if strings.HasPrefix(p, exact) && len(p) > len(exact) && p[len(exact)] != '/' {
			return false
		}
	}
	// Reject segments with camelCase/UPPER mashups or overly long concatenated binary strings
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if len(seg) > 26 {
			return false
		}
		for i := 0; i < len(seg); i++ {
			if seg[i] >= 'A' && seg[i] <= 'Z' {
				return false
			}
		}
	}
	return true
}

func (sc *SignalCollector) addRecon(category, signal, relPath string) {
	key := category + "|" + signal
	acc, ok := sc.recon[key]
	if !ok {
		acc = &reconAcc{
			category: category,
			signal:   signal,
			files:    make(map[string]struct{}),
		}
		sc.recon[key] = acc
	}
	if len(acc.files) < 5 {
		acc.files[relPath] = struct{}{}
	}
}

func (sc *SignalCollector) Domains() []string {
	out := make([]string, 0, len(sc.domains))
	for d := range sc.domains {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func (sc *SignalCollector) Endpoints() []string {
	out := make([]string, 0, len(sc.endpoints))
	for e := range sc.endpoints {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}

func (sc *SignalCollector) ReconSignals() []model.ReconSignal {
	out := make([]model.ReconSignal, 0, len(sc.recon))
	for _, acc := range sc.recon {
		files := make([]string, 0, len(acc.files))
		for f := range acc.files {
			files = append(files, f)
		}
		sort.Strings(files)
		out = append(out, model.ReconSignal{
			Category: acc.category,
			Signal:   acc.signal,
			Files:    files,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Signal < out[j].Signal
	})
	return out
}

func isHostChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '-'
}

func isAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9')
}

func isPathChar(b byte) bool {
	return isAlphaNum(b) || b == '/' || b == '_' || b == '-' || b == '.'
}

func isEndpointDelimiter(b byte) bool {
	switch b {
	case 0, ' ', '\t', '\n', '\r', '"', '\'', '`', '?', '#', '&', ')', '}', ']', ',', ';', '>', '$', '\\', ':':
		return true
	}
	return false
}

var knownTLDs = map[string]bool{
	"com": true, "org": true, "net": true, "io": true, "ai": true, "dev": true,
	"app": true, "co": true, "gov": true, "edu": true, "sh": true, "me": true,
	"cloud": true, "gg": true, "xyz": true, "tv": true, "so": true, "to": true,
	"info": true, "biz": true, "us": true, "uk": true, "de": true, "fr": true,
	"jp": true, "ca": true, "au": true, "eu": true, "ch": true, "nl": true,
	"se": true, "in": true, "kr": true, "cn": true, "br": true, "it": true,
	"es": true, "ms": true, "ly": true, "gl": true, "is": true, "it.com": true,
	"tech": true, "tools": true, "store": true, "site": true, "online": true,
	"page": true, "link": true, "run": true, "build": true, "codes": true,
	"software": true, "systems": true, "security": true, "network": true,
	"services": true, "digital": true, "studio": true, "design": true,
	"media": true, "news": true, "blog": true, "docs": true, "chat": true,
	"bot": true, "pro": true, "live": true, "work": true, "team": true,
	"space": true, "zone": true, "world": true, "health": true, "internal": true,
	"local": true, "corp": true, "lan": true, "cc": true, "ac": true,
}

// IsIgnoredDomain reports whether host is a known spec/license/placeholder domain.
func IsIgnoredDomain(host string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	for _, bad := range ignoredDomainSuffixes {
		if lower == bad || strings.HasSuffix(lower, "."+bad) {
			return true
		}
	}
	return false
}

func isValidInterestingDomain(host string) bool {
	if len(host) < 4 || len(host) > 100 {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	if strings.HasPrefix(host, "-") || strings.HasSuffix(host, "-") {
		return false
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return false
	}
	tld := parts[len(parts)-1]
	// Reject non-TLD strings (including Rust .rodata concatenated strings like "cominvalid" / "comghec" and RFC 2606 ".invalid")
	if !knownTLDs[tld] {
		return false
	}
	for _, bad := range ignoredDomainSuffixes {
		if host == bad || strings.HasSuffix(host, "."+bad) {
			return false
		}
	}
	return true
}
