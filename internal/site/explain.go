package site

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/tagmark-dev/tagmark-watch/internal/analyze"
	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

type Capability struct {
	Name        string
	Level       string // "sensitive" or "standard"
	Explanation string
	VendorNote  string
	Keys        []string
}

type ReconView struct {
	Category    string
	Signal      string
	Label       string
	Explanation string
	LikelyNoise bool
	NoiseReason string
	Files       []string
}

type Verdict struct {
	Tone     string // "clean", "medium", "high", "critical"
	Badge    string // human-readable badge e.g. "ROUTINE UPDATE", "WORTH REVIEWING"
	Headline string
	Body     string
}

type EndpointGroup struct {
	Name  string
	Items []string
}

// BuildCapabilities merges macOS entitlements and Info.plist privacy usage descriptions
// into deduplicated, plain-English capabilities sorted with most sensitive first.
func BuildCapabilities(snap *model.Snapshot) []Capability {
	if snap == nil {
		return nil
	}
	type capDef struct {
		name        string
		level       string
		explanation string
		entKeys     []string
		plistKeys   []string
	}
	defs := []capDef{
		{
			name:        "Control Other Apps (Apple Events)",
			level:       "sensitive",
			explanation: "Allows the app to send AppleScript / automation commands to control other macOS apps (Finder, Terminal, browsers, Mail).",
			entKeys:     []string{"com.apple.security.automation.apple-events"},
			plistKeys:   []string{"NSAppleEventsUsageDescription"},
		},
		{
			name:        "Screen Recording",
			level:       "sensitive",
			explanation: "Can capture screenshots or live screen contents of other windows when granted in macOS Privacy settings.",
			entKeys:     []string{"com.apple.security.device.screen-capture"},
			plistKeys:   []string{"NSScreenCaptureUsageDescription"},
		},
		{
			name:        "Location",
			level:       "sensitive",
			explanation: "Can request your device's geographic location via macOS Location Services.",
			entKeys:     []string{"com.apple.security.personal-information.location"},
			plistKeys:   []string{"NSLocationUsageDescription", "NSLocationWhenInUseUsageDescription"},
		},
		{
			name:        "Camera",
			level:       "sensitive",
			explanation: "Can access your Mac's camera when granted in macOS Privacy settings.",
			entKeys:     []string{"com.apple.security.device.camera"},
			plistKeys:   []string{"NSCameraUsageDescription"},
		},
		{
			name:        "Microphone & Audio Capture",
			level:       "sensitive",
			explanation: "Can record audio from your microphone or system audio capture when granted.",
			entKeys:     []string{"com.apple.security.device.audio-input"},
			plistKeys:   []string{"NSMicrophoneUsageDescription", "NSAudioCaptureUsageDescription"},
		},
		{
			name:        "Photos Library",
			level:       "sensitive",
			explanation: "Can request read/write access to your Apple Photos library.",
			entKeys:     []string{"com.apple.security.personal-information.photos-library"},
			plistKeys:   []string{"NSPhotoLibraryUsageDescription"},
		},
		{
			name:        "Calendars & Reminders",
			level:       "sensitive",
			explanation: "Can request access to read or modify Apple Calendar events and Reminders.",
			plistKeys:   []string{"NSCalendarsFullAccessUsageDescription", "NSCalendarsUsageDescription", "NSCalendarsWriteOnlyAccessUsageDescription", "NSRemindersFullAccessUsageDescription", "NSRemindersUsageDescription"},
		},
		{
			name:        "Disabled Library Validation",
			level:       "sensitive",
			explanation: "Relaxes macOS Hardened Runtime so the app can load third-party or differently-signed native plugins/dylibs into its process.",
			entKeys:     []string{"com.apple.security.cs.disable-library-validation"},
		},
		{
			name:        "Local Network Access",
			level:       "standard",
			explanation: "Can discover and connect to devices or development servers on your local LAN.",
			plistKeys:   []string{"NSLocalNetworkUsageDescription"},
		},
		{
			name:        "User Folders (Desktop / Documents / Downloads)",
			level:       "standard",
			explanation: "Can request macOS TCC permission to read/write files in your Desktop, Documents, or Downloads folders.",
			plistKeys:   []string{"NSDesktopFolderUsageDescription", "NSDocumentsFolderUsageDescription", "NSDownloadsFolderUsageDescription"},
		},
		{
			name:        "Bluetooth",
			level:       "standard",
			explanation: "Can scan for or connect to nearby Bluetooth peripherals.",
			entKeys:     []string{"com.apple.security.device.bluetooth"},
			plistKeys:   []string{"NSBluetoothAlwaysUsageDescription", "NSBluetoothPeripheralUsageDescription"},
		},
		{
			name:        "USB & Hardware Devices",
			level:       "standard",
			explanation: "Can communicate with connected USB peripherals (such as security keys or hardware controllers).",
			entKeys:     []string{"com.apple.security.device.usb"},
		},
		{
			name:        "Network & Removable Volumes",
			level:       "standard",
			explanation: "Can request access to external USB drives and mounted network file shares.",
			plistKeys:   []string{"NSNetworkVolumesUsageDescription", "NSRemovableVolumesUsageDescription"},
		},
		{
			name:        "Speech Recognition",
			level:       "standard",
			explanation: "Can use macOS on-device/Apple Speech recognition for voice dictation.",
			plistKeys:   []string{"NSSpeechRecognitionUsageDescription"},
		},
		{
			name:        "Local Virtualization (VMs)",
			level:       "standard",
			explanation: "Can spin up lightweight Apple Virtualization Framework Linux VMs locally (commonly used for sandboxed tool execution).",
			entKeys:     []string{"com.apple.security.virtualization"},
		},
		{
			name:        "Unsigned Executable Memory / JIT",
			level:       "standard",
			explanation: "Allows JIT compilation or writable-executable memory pages (standard for Electron/V8/Wasm runtimes).",
			entKeys:     []string{"com.apple.security.cs.allow-unsigned-executable-memory"},
		},
	}

	var out []Capability
	for _, d := range defs {
		var matchedKeys []string
		var vendorNote string
		for _, ek := range d.entKeys {
			if _, ok := snap.Entitlements[ek]; ok {
				matchedKeys = append(matchedKeys, ek)
			}
		}
		for _, pk := range d.plistKeys {
			if val, ok := snap.PrivacyKeys[pk]; ok {
				matchedKeys = append(matchedKeys, pk)
				if vendorNote == "" && val != "" {
					vendorNote = val
				}
			}
		}
		if len(matchedKeys) > 0 {
			out = append(out, Capability{
				Name:        d.name,
				Level:       d.level,
				Explanation: d.explanation,
				VendorNote:  vendorNote,
				Keys:        matchedKeys,
			})
		}
	}
	return out
}

func CountSensitiveCapabilities(caps []Capability) int {
	n := 0
	for _, c := range caps {
		if c.Level == "sensitive" {
			n++
		}
	}
	return n
}

// ExplainRecon splits raw signals into real code hits vs. filtered non-code string hits
// (translations, syntax grammars) so the primary list stays high-signal and non-contradictory.
func ExplainRecon(signals []model.ReconSignal) (realHits []ReconView, filteredHits []ReconView) {
	for _, r := range signals {
		label, expl := reconDescription(r.Signal, r.Category)
		likelyNoise, reason := analyze.ClassifyReconNoise(r.Files)
		rv := ReconView{
			Category:    r.Category,
			Signal:      r.Signal,
			Label:       label,
			Explanation: expl,
			LikelyNoise: likelyNoise,
			NoiseReason: reason,
			Files:       r.Files,
		}
		if likelyNoise {
			rv.Explanation = fmt.Sprintf("Matched inside %s rather than executable app code—kept here for transparency, not an active host check.", reason)
			filteredHits = append(filteredHits, rv)
		} else {
			realHits = append(realHits, rv)
		}
	}
	return realHits, filteredHits
}

func reconDescription(signal, category string) (string, string) {
	switch signal {
	case "CGEventTapCreate":
		return "Global Input Tap Reference (macOS)", "Contains a static reference to macOS global input-event monitoring APIs (requires Input Monitoring / Accessibility permission if invoked). Used for global shortcuts or Computer Use; runtime behavior is unverified."
	case "addGlobalMonitorForEvents":
		return "Global Keyboard/Mouse Monitor Reference (macOS)", "Contains a static reference to the AppKit API for observing global input events outside the app window (commonly used for global shortcuts or popup dismissal). Runtime behavior is unverified."
	case "IOHIDManagerCreate":
		return "HID Hardware API Reference (macOS)", "Contains a static reference to macOS USB/HID hardware APIs (used for security keys, macro pads, or input devices). Runtime access is unverified."
	case "GetAsyncKeyState", "SetWindowsHookEx":
		return "Global Key State API Reference (Windows)", "Contains a static reference to Windows global key-state APIs (often bundled in cross-platform Electron shortcut libraries). Runtime execution is unverified."
	case "IOPlatformUUID":
		return "macOS Hardware UUID Reference", "Contains a static reference to the macOS hardware UUID identifier (commonly referenced by OpenTelemetry, MSAL, licensing SDKs, or device-check routines). Runtime access is unverified."
	case "IOPlatformSerialNumber":
		return "macOS Hardware Serial Number Reference", "Contains a static reference to the macOS hardware serial number identifier (sometimes referenced by enterprise auth libraries like MSAL or device-check routines). Runtime access is unverified."
	case "ioreg":
		return "IOKit Registry Reference (ioreg)", "Contains a static reference to the macOS ioreg command (used to query IOKit hardware properties if executed). Runtime execution is unverified."
	case "system_profiler":
		return "macOS Hardware/OS Profiler Reference", "Contains a static reference to the macOS system_profiler utility (used to query hardware, GPU, or OS details if executed). Runtime execution is unverified."
	case "fdesetup":
		return "FileVault Reference (fdesetup)", "Contains a static reference to the macOS FileVault command (fdesetup). Runtime execution is unverified."
	case "BitLocker", "manage-bde (BitLocker)":
		return "BitLocker Disk Encryption Reference", "Contains a static reference to Windows BitLocker disk encryption identifiers. Runtime execution is unverified."
	case "/etc/machine-id":
		return "Linux Machine ID Reference", "Contains a static reference to the Linux machine-id path (commonly present in cross-platform libraries such as GLib or OpenTelemetry). Runtime access is unverified."
	case "lsof -i":
		return "Local Listening Port Reference (lsof)", "Contains a static reference to the lsof -i socket inspection command. Runtime execution is unverified."
	case "127.0.0.1:7890 (proxy probe)", "localhost:7890 (proxy probe)":
		return "Local Port Reference (:7890)", "Contains a static reference to local port 7890 (commonly associated with local proxy or tunneling tools). Runtime network activity is unverified."
	case "Windows Defender check":
		return "Windows Defender Reference", "Contains a static reference to Windows Defender identifiers. Runtime execution is unverified."
	case "WebAssembly.instantiate", "WebAssembly.compile":
		return "Dynamic WebAssembly Loader Reference", "Contains a static reference to WebAssembly loading APIs (commonly used for syntax, PDF, or document workers). Runtime behavior is unverified."
	case "device_check_token", "umber-finch":
		return "Device-Attestation Token Reference", "Contains a static reference matching device-attestation or grant-token naming patterns. Runtime behavior is unverified."
	default:
		return signal, fmt.Sprintf("Contains a static %s reference (%s) in bundled files. Runtime behavior is unverified.", category, signal)
	}
}

// FlaggedOpaqueFiles returns all high-entropy opaque binary entries in snap.
func FlaggedOpaqueFiles(snap *model.Snapshot) []model.FileEntry {
	if snap == nil {
		return nil
	}
	var out []model.FileEntry
	for _, f := range snap.Files {
		if f.HighEntropy {
			out = append(out, f)
		}
	}
	return out
}

// CleanEndpoints scrubs binary string-table artifacts, source filenames, and feature flags
// from both fresh and previously saved snapshots.
func CleanEndpoints(endpoints []string) []string {
	seen := make(map[string]struct{}, len(endpoints))
	out := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		if !analyze.IsCleanEndpointPath(ep) {
			continue
		}
		if _, ok := seen[ep]; ok {
			continue
		}
		seen[ep] = struct{}{}
		out = append(out, ep)
	}
	sort.Strings(out)
	return out
}

// Plural returns singular when n == 1, else plural.
func Plural(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

// ExplainFinding adds a 1-sentence "why this matters" note for diff report findings.
func ExplainFinding(f model.Finding) string {
	switch f.Category {
	case "correlated_alert":
		return "Multiple high-signal indicators changed together in the same release (e.g. opaque payload + telemetry or host-recon). Compound changes warrant immediate manual review."
	case "notable_removal":
		return "A previously flagged capability, opaque binary, telemetry path, or recon signal is no longer present in this release."
	case "artifact_replaced":
		return "The upstream vendor replaced the downloadable archive/installer under an already-published version number—always inspect the diff to verify what changed."
	case "signing_changed":
		return "The Apple Developer Team ID signing this binary changed compared to the previous release—verify this was an intentional vendor transfer or re-signing."
	case "signing_invalid":
		return "macOS strict code-signature verification failed on the unpacked bundle."
	case "opaque_payload":
		return "High-entropy unknown binaries (entropy >= 7.5) can indicate encrypted or packed payloads that cannot be inspected statically—always verify what this file is."
	case "wasm_module":
		if strings.Contains(f.Title, "new WebAssembly modules added in") {
			return "Bulk WebAssembly additions inside an assets folder are often syntax-highlighting or document workers, representing new executable bytecode in the bundle."
		}
		return "A new standalone WebAssembly module was added to the bundle—confirm it aligns with a documented feature. Runtime execution is unverified."
	case "native_binary":
		return "New native binaries (Mach-O / .dylib / .node) can run outside the JS sandbox with user-level OS privileges when invoked."
	case "entitlements_reduced":
		return "A previously declared macOS entitlement was disabled or removed—this reduces the app's OS capability surface."
	case "host_recon_noise":
		return "String matched only inside UI translations or syntax-highlighting grammar files—not executable app logic."
	case "entitlements":
		return "macOS code-signing entitlements control which OS hardware, sandboxes, and sensitive user data APIs the binary is permitted to use."
	case "privacy_permissions":
		return "New Info.plist usage descriptions mean the app now declares intent to request this macOS privacy permission from you."
	case "host_recon":
		return "A new static reference to system-info, input-monitoring, or local-network APIs appeared in this release—verify whether it matches a documented feature. Runtime behavior is unverified."
	case "network_domain":
		return "The app binary or bundle now references a domain that was not present in the previous release."
	case "api_endpoint":
		return "A new API or telemetry path appeared in the bundle—watch closely for undocumented device-check, attestation, or event-logging routes."
	case "binary_asset":
		return "A new structured binary data file (low entropy, not encrypted) was added to the app resources."
	case "url_schemes":
		return "Registers a new custom deep-link URL protocol handler on your OS."
	default:
		return ""
	}
}

// TargetVerdict generates an at-a-glance, non-alarmist summary banner for a client's surface page.
func TargetVerdict(ts TargetSummary) Verdict {
	if ts.Snapshot == nil {
		return Verdict{
			Tone:     "clean",
			Badge:    "PENDING",
			Headline: "Awaiting first upstream scan",
			Body:     "No release snapshot has been captured for this client yet.",
		}
	}
	if ts.Snapshot.ScanStatus == model.ScanStatusPartial || ts.Snapshot.ScanStatus == model.ScanStatusFailed {
		return Verdict{
			Tone:     "high",
			Badge:    "INCOMPLETE SCAN",
			Headline: fmt.Sprintf("Scan for v%s finished with status %s", ts.Snapshot.Version, ts.Snapshot.ScanStatus),
			Body:     "One or more files or ASAR archives could not be fully read during analysis. Do not interpret missing findings as a clean verdict.",
		}
	}
	if len(ts.Diffs) == 0 {
		if ts.Snapshot.Stats.OpaqueHighEnt > 0 {
			return Verdict{
				Tone:     "medium",
				Badge:    "BASELINE",
				Headline: fmt.Sprintf("Baseline captured for v%s (%d high-entropy opaque file)", ts.Snapshot.Version, ts.Snapshot.Stats.OpaqueHighEnt),
				Body:     "This is the first recorded snapshot, so there is no previous version to diff yet. Future updates will automatically compare against this baseline.",
			}
		}
		return Verdict{
			Tone:     "clean",
			Badge:    "BASELINE",
			Headline: fmt.Sprintf("Baseline captured for v%s — no encrypted opaque payloads detected", ts.Snapshot.Version),
			Body:     "This is the first recorded snapshot for this client. Once the next update ships, Tagmark Watch will automatically diff any new permissions, binaries, domains, or telemetry paths.",
		}
	}

	latest := ts.Diffs[0].Report
	if latest.ScanStatus == model.ScanStatusPartial || latest.ScanStatus == model.ScanStatusFailed {
		return Verdict{
			Tone:     "high",
			Badge:    "INCOMPLETE SCAN — UNVERIFIED",
			Headline: fmt.Sprintf("Latest diff (%s → %s) had an incomplete scan", latest.FromVersion, latest.ToVersion),
			Body:     "One or more artifacts failed to parse during this comparison, so a routine-update verdict cannot be guaranteed. Inspect the warnings on the diff page.",
		}
	}
	switch latest.RiskLevel {
	case model.SeverityCritical:
		return Verdict{
			Tone:     "critical",
			Badge:    "CRITICAL — REVIEW BEFORE UPDATING",
			Headline: fmt.Sprintf("Latest tracked diff (%s → %s) observed %s", latest.FromVersion, latest.ToVersion, Plural(latest.Summary.Critical, "high-impact change", "high-impact changes")),
			Body:     "A CRITICAL badge does not mean confirmed malware—it means a high-impact capability changed between these two snapshots (such as a new encrypted binary, new sensitive OS privacy permission, standalone Wasm module, or global input hook). Review the diff below against the official changelog.",
		}
	case model.SeverityHigh:
		return Verdict{
			Tone:     "high",
			Badge:    "HIGH — NOTABLE SURFACE CHANGE",
			Headline: fmt.Sprintf("Latest tracked diff (%s → %s) observed %s", latest.FromVersion, latest.ToVersion, Plural(latest.Summary.High, "notable change", "notable changes")),
			Body:     "A HIGH badge means new native binaries, bulk Wasm modules, telemetry endpoints, or host-recon signals changed between these snapshots—not necessarily malicious, just worth a quick look before updating.",
		}
	case model.SeverityMedium:
		return Verdict{
			Tone:     "medium",
			Badge:    "MEDIUM — MINOR SURFACE CHANGE",
			Headline: fmt.Sprintf("Latest tracked diff (%s → %s) observed %s", latest.FromVersion, latest.ToVersion, Plural(latest.Summary.Medium, "minor change", "minor changes")),
			Body:     "No new encrypted binaries, sensitive OS permissions, or host-recon hooks were added—only new external domains, general API paths, or non-encrypted data files.",
		}
	default:
		return Verdict{
			Tone:     "clean",
			Badge:    "INFO — ROUTINE UPDATE",
			Headline: fmt.Sprintf("Latest tracked diff (%s → %s) looks routine", latest.FromVersion, latest.ToVersion),
			Body:     "No new permissions, opaque/encrypted binaries, external domains, telemetry endpoints, or host-recon indicators were observed between these snapshots.",
		}
	}
}

// IsIncompleteDiff returns true when either side of a diff had a PARTIAL or FAILED scan.
func IsIncompleteDiff(r *model.DiffReport) bool {
	if r == nil {
		return false
	}
	return r.ScanStatus == model.ScanStatusPartial || r.ScanStatus == model.ScanStatusFailed
}

// DiffBadgeLabel returns a consistent status label across homepage, target history, RSS, and JSON feeds.
func DiffBadgeLabel(r *model.DiffReport) string {
	if IsIncompleteDiff(r) {
		return "INCOMPLETE"
	}
	if r.CorrelatedAlert {
		return "CRITICAL · CORRELATED"
	}
	if len(r.Findings) == 0 && len(r.NotableRemovals) > 0 {
		return "REMOVALS"
	}
	return strings.ToUpper(string(r.RiskLevel))
}

// DiffBadgeClass maps a DiffReport to its CSS badge class consistently across all pages.
func DiffBadgeClass(r *model.DiffReport) string {
	if IsIncompleteDiff(r) {
		return "badge-high"
	}
	if r.CorrelatedAlert || r.RiskLevel == model.SeverityCritical {
		return "badge-critical"
	}
	if r.RiskLevel == model.SeverityHigh {
		return "badge-high"
	}
	if r.RiskLevel == model.SeverityMedium {
		return "badge-medium"
	}
	if len(r.Findings) == 0 && len(r.NotableRemovals) > 0 {
		return "badge-clean"
	}
	return "badge-info"
}

// DiffVerdict generates a plain-English "What this means for you" callout on a diff report page.
func DiffVerdict(r *model.DiffReport) Verdict {
	if IsIncompleteDiff(r) {
		return Verdict{
			Tone:     "high",
			Badge:    "INCOMPLETE SCAN",
			Headline: fmt.Sprintf("Comparison for %s → %s is incomplete (%s)", r.FromVersion, r.ToVersion, r.ScanStatus),
			Body:     "One or more files or archives could not be read cleanly. Missing findings should NOT be treated as a routine-update reassurance—see the scan warnings below.",
		}
	}
	if r.CorrelatedAlert {
		return Verdict{
			Tone:     "critical",
			Badge:    "CORRELATED ALERT — PRIORITY INVESTIGATION",
			Headline: fmt.Sprintf("Multiple co-occurring security signals changed in %s → %s", r.FromVersion, r.ToVersion),
			Body:     "This release combined multiple independent risk signals (such as an unknown high-entropy binary paired with new telemetry or host-recon code). Prioritize manual verification against the vendor's disclosure before updating.",
		}
	}
	if len(r.Findings) == 0 && len(r.NotableRemovals) > 0 {
		return Verdict{
			Tone:     "clean",
			Badge:    "NOTABLE REMOVALS",
			Headline: fmt.Sprintf("%s removed in %s → %s", Plural(len(r.NotableRemovals), "previously flagged item", "previously flagged items"), r.FromVersion, r.ToVersion),
			Body:     "No new security or telemetry surface was added, and one or more previously flagged binaries, permissions, or recon signals were removed in this release.",
		}
	}
	switch r.RiskLevel {
	case model.SeverityCritical:
		return Verdict{
			Tone:     "critical",
			Badge:    "REVIEW BEFORE UPDATING",
			Headline: fmt.Sprintf("%s detected in %s → %s", Plural(r.Summary.Critical, "critical surface change", "critical surface changes"), r.FromVersion, r.ToVersion),
			Body:     "CRITICAL flags high-impact changes (new encrypted/high-entropy payloads, new sensitive OS permissions, standalone Wasm, or input-monitoring hooks)—not a confirmed malware verdict. Check the findings below against the vendor's changelog.",
		}
	case model.SeverityHigh:
		return Verdict{
			Tone:     "high",
			Badge:    "NOTABLE SURFACE CHANGE",
			Headline: fmt.Sprintf("%s detected in %s → %s", Plural(r.Summary.High, "notable change", "notable changes"), r.FromVersion, r.ToVersion),
			Body:     "HIGH indicates new native binaries, bulk WebAssembly additions, telemetry hosts/endpoints, or host-recon signals. Usually benign feature additions, but worth verifying.",
		}
	case model.SeverityMedium:
		return Verdict{
			Tone:     "medium",
			Badge:    "MINOR SURFACE CHANGE",
			Headline: fmt.Sprintf("%s detected in %s → %s", Plural(r.Summary.Medium, "minor change", "minor changes"), r.FromVersion, r.ToVersion),
			Body:     "No new sensitive permissions, encrypted binaries, or recon hooks. Only new external domains, general API paths, or structured data files.",
		}
	default:
		return Verdict{
			Tone:     "clean",
			Badge:    "ROUTINE UPDATE",
			Headline: fmt.Sprintf("No new security or telemetry surface in %s → %s", r.FromVersion, r.ToVersion),
			Body:     "This looks like a routine code/bugfix update—zero new permissions, opaque payloads, domains, telemetry endpoints, or host-recon hooks.",
		}
	}
}

// SummarizeDiffOneLiner creates a concise plain-English summary for Release Diff list rows.
// High-signal removals (such as removing a previously flagged high-entropy binary) are
// surfaced prominently ahead of minor findings like routine domain references.
func SummarizeDiffOneLiner(r *model.DiffReport) string {
	if IsIncompleteDiff(r) {
		return "Incomplete scan — one or more artifacts failed to parse; verdict unverified."
	}

	// Check if a previously flagged high-entropy binary was removed (always lead with it),
	// or if there are notable removals alongside only medium/info findings.
	hasOpaqueRemoval := false
	for _, rm := range r.NotableRemovals {
		if strings.Contains(rm.Title, "high-entropy binary removed") {
			hasOpaqueRemoval = true
			break
		}
	}

	if len(r.Findings) == 0 {
		if len(r.NotableRemovals) > 0 {
			first := shortenFindingTitle(r.NotableRemovals[0].Title)
			if len(r.NotableRemovals) > 1 {
				return fmt.Sprintf("%s (+%d more removals)", first, len(r.NotableRemovals)-1)
			}
			return first
		}
		return "Routine update — no new permissions, opaque payloads, domains, or telemetry endpoints."
	}

	parts := make([]string, 0, 3)
	if hasOpaqueRemoval || (r.RiskLevel != model.SeverityCritical && r.RiskLevel != model.SeverityHigh && len(r.NotableRemovals) > 0) {
		rmText := shortenFindingTitle(r.NotableRemovals[0].Title)
		if len(r.NotableRemovals) > 1 {
			rmText += fmt.Sprintf(" (+%s)", Plural(len(r.NotableRemovals)-1, "other removal", "other removals"))
		}
		parts = append(parts, rmText)
	}

	limit := 2
	if len(parts) > 0 {
		limit = 1
	}
	seen := make(map[string]bool, limit)
	shown := 0
	for _, f := range r.Findings {
		if shown >= limit {
			break
		}
		short := shortenFindingTitle(f.Title)
		if seen[short] {
			continue
		}
		seen[short] = true
		parts = append(parts, short)
		shown++
	}
	res := strings.Join(parts, " · ")
	if len(r.Findings) > shown {
		res += fmt.Sprintf(" (+%d more)", len(r.Findings)-shown)
	}
	if r.FrameworkMigration != "" {
		res = "Framework migration: " + res
	}
	return res
}

func shortenFindingTitle(t string) string {
	replacements := []struct{ old, new string }{
		{"Previously flagged high-entropy binary removed: ", "Removed high-entropy binary: "},
		{"Modified high-entropy/encrypted binary: ", "Modified encrypted binary: "},
		{"New high-entropy/encrypted binary added: ", "Encrypted/high-entropy file: "},
		{"Investigate unknown high-entropy asset: ", "High-entropy asset: "},
		{"Sensitive telemetry/device-check endpoint removed: ", "Removed endpoint: "},
		{"macOS privacy permission prompt removed: ", "Removed permission: "},
		{"macOS entitlement removed: ", "Removed entitlement: "},
		{"Host-recon signal removed ", "Removed signal "},
		{"New native binary/module added: ", "New native binary: "},
		{"New binary data file added: ", "New data file: "},
		{"New external domain referenced: ", "New domain: "},
		{"Added macOS privacy permission request: ", "New privacy permission: "},
		{"Added/enabled macOS entitlement: ", "New entitlement: "},
		{"Added/changed macOS entitlement: ", "New entitlement: "},
		{"New input_monitoring indicator: ", "Input hook: "},
		{"New dynamic_loader indicator: ", "Dynamic loader: "},
		{"New hardware_fingerprint indicator: ", "Hardware ID: "},
	}
	for _, r := range replacements {
		if strings.HasPrefix(t, r.old) {
			rest := strings.TrimPrefix(t, r.old)
			// Shorten deep macOS bundle paths to basename for row summaries
			if strings.Contains(rest, "/") && !strings.HasPrefix(rest, "/") {
				rest = path.Base(rest)
			}
			return r.new + rest
		}
	}
	return t
}

// GroupEndpoints organizes raw API paths into human-readable categories.
func GroupEndpoints(endpoints []string) []EndpointGroup {
	var telemetry, analytics, core []string
	for _, ep := range endpoints {
		lower := strings.ToLower(ep)
		switch {
		case strings.Contains(lower, "event_logging") || strings.Contains(lower, "telemetry") || strings.Contains(lower, "device_check") || strings.Contains(lower, "attest") || strings.Contains(lower, "fingerprint") || strings.Contains(lower, "metrics") || strings.Contains(lower, "tengu"):
			telemetry = append(telemetry, ep)
		case strings.Contains(lower, "analytics") || strings.Contains(lower, "insights") || strings.Contains(lower, "value") || strings.Contains(lower, "calibration"):
			analytics = append(analytics, ep)
		default:
			core = append(core, ep)
		}
	}
	var groups []EndpointGroup
	if len(telemetry) > 0 {
		groups = append(groups, EndpointGroup{Name: "Telemetry, Metrics & Event Logging", Items: telemetry})
	}
	if len(analytics) > 0 {
		groups = append(groups, EndpointGroup{Name: "Usage Analytics & Insights", Items: analytics})
	}
	if len(core) > 0 {
		groups = append(groups, EndpointGroup{Name: "Product & Model APIs", Items: core})
	}
	return groups
}

// IsSameSizeModified returns true if a modified file kept the exact same byte size
// while its SHA-256 hash changed. We do NOT assume this is routine re-signing without
// signature-stripped binary comparison; same-size modified files are always kept expandable.
func IsSameSizeModified(f model.FileDiff) bool {
	return f.NewSize == f.OldSize
}

func SameSizeModifiedFiles(files []model.FileDiff) []model.FileDiff {
	var out []model.FileDiff
	for _, f := range files {
		if IsSameSizeModified(f) {
			out = append(out, f)
		}
	}
	return out
}

func ShortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
