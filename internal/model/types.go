package model

import "time"

const AnalyzerVersion = "0.5.0"

const (
	ScanStatusComplete = "COMPLETE"
	ScanStatusPartial  = "PARTIAL"
	ScanStatusFailed   = "FAILED"
)

const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// ArtifactProvenance records the independently verified identity of the downloaded
// upstream installer or archive before unpacking.
type ArtifactProvenance struct {
	ArtifactSHA256 string    `json:"artifact_sha256,omitempty"`
	ArtifactSize   int64     `json:"artifact_size,omitempty"`
	DownloadURL    string    `json:"download_url,omitempty"`
	PublishedAt    time.Time `json:"published_at,omitzero"`
	ETag           string    `json:"etag,omitempty"`
	LastModified   string    `json:"last_modified,omitempty"`
	Channel        string    `json:"channel,omitempty"`
	Arch           string    `json:"arch,omitempty"`
}

// SigningInfo captures macOS code-signing identity and verification status.
type SigningInfo struct {
	TeamID         string `json:"team_id,omitempty"`
	Authority      string `json:"authority,omitempty"`
	Identifier     string `json:"identifier,omitempty"`
	SignatureValid *bool  `json:"signature_valid,omitempty"`
	VerifyDetail   string `json:"verify_detail,omitempty"`
}

// Snapshot captures the security-relevant static surface of an AI client release.
// It stores only structural metadata, hashes, permissions, domains, API paths,
// and recon signature indicators—never raw proprietary source code or user data.
type Snapshot struct {
	SchemaVersion   string              `json:"schema_version"`
	AnalyzerVersion string              `json:"analyzer_version,omitempty"`
	Target           string              `json:"target"`
	Version          string              `json:"version"`
	UpstreamVersion  string              `json:"upstream_version,omitempty"`  // clean upstream version tag (without revision suffix)
	ArtifactRevision int                 `json:"artifact_revision,omitempty"` // 1, 2, 3... increments on same-version replacement
	BundleID         string              `json:"bundle_id,omitempty"`
	SourcePath      string              `json:"source_path"`
	SourceType      string              `json:"source_type,omitempty"` // npm, github_release, squirrel_json, sparkle_appcast, json_api, homebrew_cask, local
	Kind            string              `json:"kind"`                  // "macos_app", "directory", "binary", "tarball"
	Arch            string              `json:"arch,omitempty"`        // arm64, x64, universal, noarch
	ScanStatus      string              `json:"scan_status,omitempty"` // COMPLETE, PARTIAL, FAILED
	ScanErrors      []string            `json:"scan_errors,omitempty"`
	Provenance      *ArtifactProvenance `json:"provenance,omitempty"`
	Signing         *SigningInfo        `json:"signing,omitempty"`
	ScannedAt       time.Time           `json:"scanned_at"`
	Retrospective   bool                `json:"retrospective,omitempty"` // true when backfilled after release date
	DurationMS      int64               `json:"duration_ms"`

	Entitlements map[string]string `json:"entitlements,omitempty"` // key -> value summary
	PrivacyKeys  map[string]string `json:"privacy_keys,omitempty"` // NS*UsageDescription -> string
	URLSchemes   []string          `json:"url_schemes,omitempty"`

	Files []FileEntry `json:"files"`
	Stats ScanStats   `json:"stats"`

	Domains      []string      `json:"domains,omitempty"`
	Endpoints    []string      `json:"endpoints,omitempty"`
	ReconSignals []ReconSignal `json:"recon_signals,omitempty"`
}

type ScanStats struct {
	TotalFiles     int   `json:"total_files"`
	TotalBytes     int64 `json:"total_bytes"`
	AsarArchives   int   `json:"asar_archives"`
	AsarEntries    int   `json:"asar_entries"`
	NativeBinaries int   `json:"native_binaries"`
	WasmModules    int   `json:"wasm_modules"`
	OpaqueHighEnt  int   `json:"opaque_high_entropy"`
	// Files in stock runtime frameworks and localization bundles: hashed and entropy-checked,
	// but not listed or searched for strings, and not counted in TotalFiles.
	ContentCheckOnly int `json:"content_check_only,omitempty"`
}

type FileEntry struct {
	Path        string  `json:"path"`                   // relative path, or "app.asar::inner/path"
	Kind        string  `json:"kind"`                   // macho, wasm, node_addon, dylib, asar, opaque_bin, binary, script, other
	Size        int64   `json:"size"`
	SHA256      string  `json:"sha256"`
	Entropy     float64 `json:"entropy"`                // Shannon entropy 0..8
	HighEntropy bool    `json:"high_entropy,omitempty"` // true if opaque/unknown binary with entropy >= 7.5
}

type ReconSignal struct {
	Category string   `json:"category"` // hardware_fingerprint, input_monitoring, network_recon, security_posture, dynamic_loader
	Signal   string   `json:"signal"`   // canonical indicator name
	Files    []string `json:"files"`    // sample file paths (capped for readability)
}

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type FindingEvidence struct {
	Location      string `json:"location,omitempty"`
	EvidenceType  string `json:"evidence_type,omitempty"`
	RuntimeStatus string `json:"runtime_status,omitempty"`
}

type Finding struct {
	Severity   Severity         `json:"severity"`
	Confidence string           `json:"confidence,omitempty"` // high, medium, low
	Category   string           `json:"category"`
	Title      string           `json:"title"`
	Detail     string           `json:"detail,omitempty"`
	Path       string           `json:"path,omitempty"`
	Evidence   *FindingEvidence `json:"evidence,omitempty"`
}

type DiffReport struct {
	Target              string    `json:"target"`
	FromVersion         string    `json:"from_version"`
	ToVersion           string    `json:"to_version"`
	PublishedAt         time.Time `json:"published_at,omitzero"`  // when vendor released ToVersion
	GeneratedAt         time.Time `json:"generated_at"`            // when Tagmark Watch actually analyzed this diff
	Retrospective       bool      `json:"retrospective,omitempty"` // true when ToVersion was backfilled after release
	RiskLevel           Severity  `json:"risk_level"`
	ScanStatus          string    `json:"scan_status,omitempty"` // COMPLETE, PARTIAL, FAILED
	ScanWarnings        []string  `json:"scan_warnings,omitempty"`
	BaselineReset       bool      `json:"baseline_reset,omitempty"`
	BaselineResetReason string    `json:"baseline_reset_reason,omitempty"`
	ArtifactReplaced    bool      `json:"artifact_replaced,omitempty"`
	CorrelatedAlert     bool      `json:"correlated_alert,omitempty"`
	FrameworkMigration  string    `json:"framework_migration,omitempty"`

	Summary         DiffSummary `json:"summary"`
	Findings        []Finding   `json:"findings"`
	NotableRemovals []Finding   `json:"notable_removals,omitempty"`

	AddedEntitlements   map[string]string `json:"added_entitlements,omitempty"`
	RemovedEntitlements map[string]string `json:"removed_entitlements,omitempty"`
	AddedPrivacyKeys    map[string]string `json:"added_privacy_keys,omitempty"`
	RemovedPrivacyKeys  map[string]string `json:"removed_privacy_keys,omitempty"`
	AddedURLSchemes     []string          `json:"added_url_schemes,omitempty"`

	AddedFiles    []FileEntry `json:"added_files,omitempty"`
	RemovedFiles  []FileEntry `json:"removed_files,omitempty"`
	ModifiedFiles []FileDiff  `json:"modified_files,omitempty"`

	AddedDomains   []string `json:"added_domains,omitempty"`
	RemovedDomains []string `json:"removed_domains,omitempty"`

	AddedEndpoints   []string `json:"added_endpoints,omitempty"`
	RemovedEndpoints []string `json:"removed_endpoints,omitempty"`

	AddedRecon   []ReconSignal `json:"added_recon,omitempty"`
	RemovedRecon []ReconSignal `json:"removed_recon,omitempty"`
}

type FileDiff struct {
	Path       string  `json:"path"`
	Kind       string  `json:"kind"`
	OldSize    int64   `json:"old_size"`
	NewSize    int64   `json:"new_size"`
	OldEntropy float64 `json:"old_entropy"`
	NewEntropy float64 `json:"new_entropy"`
	OldSHA256  string  `json:"old_sha256"`
	NewSHA256  string  `json:"new_sha256"`
}

type DiffSummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// HealthReport tracks upstream monitoring status across all configured targets.
type HealthReport struct {
	UpdatedAt time.Time               `json:"updated_at"`
	Targets   map[string]TargetHealth `json:"targets"`
}

type TargetHealth struct {
	TargetID      string    `json:"target_id"`
	Status        string    `json:"status"` // OK, ERROR, STALE
	LatestVersion string    `json:"latest_version,omitempty"`
	SourceType    string    `json:"source_type,omitempty"`
	LastCheckedAt time.Time `json:"last_checked_at"`
	LastSuccessAt time.Time `json:"last_success_at,omitempty"`
	Error         string    `json:"error,omitempty"`
}
