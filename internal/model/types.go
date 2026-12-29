package model

import "time"

// Snapshot captures the security-relevant static surface of an AI client release.
// It stores only structural metadata, hashes, permissions, domains, API paths,
// and recon signature indicators—never raw proprietary source code or user data.
type Snapshot struct {
	SchemaVersion string            `json:"schema_version"`
	Target        string            `json:"target"`
	Version       string            `json:"version"`
	BundleID      string            `json:"bundle_id,omitempty"`
	SourcePath    string            `json:"source_path"`
	Kind          string            `json:"kind"` // "macos_app", "directory", "binary", "tarball"
	ScannedAt     time.Time         `json:"scanned_at"`
	DurationMS    int64             `json:"duration_ms"`

	Entitlements  map[string]string `json:"entitlements,omitempty"`  // key -> value summary
	PrivacyKeys   map[string]string `json:"privacy_keys,omitempty"`  // NS*UsageDescription -> string
	URLSchemes    []string          `json:"url_schemes,omitempty"`

	Files         []FileEntry       `json:"files"`
	Stats         ScanStats         `json:"stats"`

	Domains       []string          `json:"domains,omitempty"`
	Endpoints     []string          `json:"endpoints,omitempty"`
	ReconSignals  []ReconSignal     `json:"recon_signals,omitempty"`
}

type ScanStats struct {
	TotalFiles      int   `json:"total_files"`
	TotalBytes      int64 `json:"total_bytes"`
	AsarArchives    int   `json:"asar_archives"`
	AsarEntries     int   `json:"asar_entries"`
	NativeBinaries  int   `json:"native_binaries"`
	WasmModules     int   `json:"wasm_modules"`
	OpaqueHighEnt   int   `json:"opaque_high_entropy"`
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

type Finding struct {
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
	Path     string   `json:"path,omitempty"`
}

type DiffReport struct {
	Target      string    `json:"target"`
	FromVersion string    `json:"from_version"`
	ToVersion   string    `json:"to_version"`
	GeneratedAt time.Time `json:"generated_at"`
	RiskLevel   Severity  `json:"risk_level"`

	Summary  DiffSummary `json:"summary"`
	Findings []Finding   `json:"findings"`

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
