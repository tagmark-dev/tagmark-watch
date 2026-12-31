package diff_test

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark-watch/internal/analyze"
	"github.com/tagmark-dev/tagmark-watch/internal/diff"
	"github.com/tagmark-dev/tagmark-watch/internal/model"
	"github.com/tagmark-dev/tagmark-watch/internal/report"
)

func TestUmberFinchRegression(t *testing.T) {
	v1Dir := t.TempDir()
	v2Dir := t.TempDir()

	// Baseline clean release
	writeFile(t, filepath.Join(v1Dir, "main.js"), []byte(`
		const API = "https://api.anthropic.com/v1/messages";
		console.log("hello");
	`))

	// Updated release introducing an encrypted .bin blob + device_check_token + proxy port probe
	writeFile(t, filepath.Join(v2Dir, "main.js"), []byte(`
		const API = "https://api.anthropic.com/v1/messages";
		const CHECK = "https://api.anthropic.com/device_check_token";
		const PROBE = "127.0.0.1:7890";
		// loads encrypted umber-finch.bin
	`))
	encBlob := make([]byte, 255*1024)
	if _, err := rand.Read(encBlob); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(v2Dir, "resources", "umber-finch.bin"), encBlob)

	s1, err := analyze.ScanPath(v1Dir, analyze.Options{TargetName: "Claude Desktop", Version: "20.3155.0"})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := analyze.ScanPath(v2Dir, analyze.Options{TargetName: "Claude Desktop", Version: "20.3155.1"})
	if err != nil {
		t.Fatal(err)
	}

	rep := diff.Compare(s1, s2)
	if rep.RiskLevel != model.SeverityCritical {
		t.Fatalf("expected CRITICAL risk level, got %s", rep.RiskLevel)
	}
	if rep.Summary.Critical < 2 {
		t.Fatalf("expected at least 2 critical findings (encrypted bin + device_check_token), got %d", rep.Summary.Critical)
	}

	md := report.RenderDiffMarkdown(rep)
	for _, want := range []string{"umber-finch.bin", "/device_check_token", "127.0.0.1:7890", "[CRITICAL · high confidence]"} {
		if !strings.Contains(md, want) {
			t.Errorf("expected markdown report to contain %q\n%s", want, md)
		}
	}
	t.Logf("\n%s", md)
}

func TestViteContentHashedWasmNotCritical(t *testing.T) {
	s1 := &model.Snapshot{
		Target:  "OpenCode",
		Version: "2.3.1",
		Files: []model.FileEntry{
			{Path: "Contents/Resources/app.asar::assets/docx_edit_bg-D7N4HOOt.wasm", Kind: "wasm", Size: 100000, SHA256: "aaa", Entropy: 5.6},
		},
	}
	s2 := &model.Snapshot{
		Target:  "OpenCode",
		Version: "2.3.2",
		Files: []model.FileEntry{
			{Path: "Contents/Resources/app.asar::assets/docx_edit_bg-X9K2LMNp.wasm", Kind: "wasm", Size: 100500, SHA256: "bbb", Entropy: 5.6},
		},
	}
	rep := diff.Compare(s1, s2)
	if rep.Summary.Critical != 0 {
		t.Fatalf("expected 0 critical findings for content-hashed wasm rebuild, got %d: %+v", rep.Summary.Critical, rep.Findings)
	}
	if len(rep.ModifiedFiles) != 1 || len(rep.AddedFiles) != 0 || len(rep.RemovedFiles) != 0 {
		t.Fatalf("expected 1 modified, 0 added, 0 removed; got mod=%d add=%d rem=%d", len(rep.ModifiedFiles), len(rep.AddedFiles), len(rep.RemovedFiles))
	}
}

func TestEntitlementReductionIsInfoNotCritical(t *testing.T) {
	s1 := &model.Snapshot{
		Target: "TestApp", Version: "1.0.0", Kind: "macos_app",
		Entitlements: map[string]string{
			"com.apple.security.device.camera":              "true",
			"com.apple.security.personal-information.location": "true",
		},
	}
	s2 := &model.Snapshot{
		Target: "TestApp", Version: "1.1.0", Kind: "macos_app",
		Entitlements: map[string]string{
			"com.apple.security.device.camera": "false",
		},
	}
	rep := diff.Compare(s1, s2)
	if rep.RiskLevel != model.SeverityInfo {
		t.Fatalf("expected INFO risk when permissions are only disabled/removed, got %s: %+v", rep.RiskLevel, rep.Findings)
	}
	if rep.Summary.Critical != 0 || rep.Summary.High != 0 {
		t.Fatalf("expected 0 critical/high findings for permission reductions, got crit=%d high=%d", rep.Summary.Critical, rep.Summary.High)
	}
	if len(rep.RemovedEntitlements) != 2 {
		t.Fatalf("expected 2 reduced/removed entitlements recorded, got %d", len(rep.RemovedEntitlements))
	}
}

func TestGrammarReconNoiseScoresInfoLowConfidence(t *testing.T) {
	s1 := &model.Snapshot{Target: "Cursor", Version: "1.0.0", Kind: "macos_app"}
	s2 := &model.Snapshot{
		Target: "Cursor", Version: "1.1.0", Kind: "macos_app",
		ReconSignals: []model.ReconSignal{
			{
				Category: "hardware_fingerprint",
				Signal:   "manage-bde (BitLocker)",
				Files:    []string{"Contents/Resources/app/extensions/bat/syntaxes/batchfile.tmLanguage.json"},
			},
		},
	}
	rep := diff.Compare(s1, s2)
	if rep.RiskLevel != model.SeverityInfo {
		t.Fatalf("expected INFO risk for syntax-grammar BitLocker match, got %s", rep.RiskLevel)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Confidence != model.ConfidenceLow {
		t.Fatalf("expected 1 low-confidence INFO finding, got %+v", rep.Findings)
	}
}

func TestIncompatiblePackagingRefusesDiff(t *testing.T) {
	s1 := &model.Snapshot{Target: "Claude Code", Version: "2.1.358", Kind: "macos_app", SourceType: "local"}
	s2 := &model.Snapshot{Target: "Claude Code", Version: "2.1.359", Kind: "tarball", SourceType: "npm"}
	rep := diff.Compare(s1, s2)
	if !rep.BaselineReset || rep.ScanStatus != model.ScanStatusPartial {
		t.Fatalf("expected BaselineReset=true and ScanStatus=PARTIAL, got reset=%v status=%s", rep.BaselineReset, rep.ScanStatus)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("expected 0 bogus findings on incompatible channel diff, got %d", len(rep.Findings))
	}
}

func TestPartialScanPropagatesToDiff(t *testing.T) {
	s1 := &model.Snapshot{Target: "App", Version: "1.0.0", Kind: "macos_app", ScanStatus: model.ScanStatusComplete}
	s2 := &model.Snapshot{
		Target: "App", Version: "1.0.1", Kind: "macos_app",
		ScanStatus: model.ScanStatusPartial,
		ScanErrors: []string{"failed parsing ASAR archive Contents/Resources/app.asar: invalid header"},
	}
	rep := diff.Compare(s1, s2)
	if rep.ScanStatus != model.ScanStatusPartial || len(rep.ScanWarnings) == 0 {
		t.Fatalf("expected PARTIAL status and warnings propagated to diff, got status=%s warnings=%v", rep.ScanStatus, rep.ScanWarnings)
	}
}

func TestResourcePackHighEntropyIsHighNotCritical(t *testing.T) {
	s1 := &model.Snapshot{Target: "OpenCode", Version: "2.3.2", Kind: "macos_app"}
	s2 := &model.Snapshot{
		Target: "OpenCode", Version: "2.7.0", Kind: "macos_app",
		Files: []model.FileEntry{
			{Path: "Contents/Resources/sounds.pack", Kind: "opaque_bin", Size: 400000, SHA256: "abc", Entropy: 7.968, HighEntropy: true},
		},
	}
	rep := diff.Compare(s1, s2)
	if rep.RiskLevel != model.SeverityHigh || rep.Summary.Critical != 0 {
		t.Fatalf("expected HIGH (0 critical) for sounds.pack asset, got risk=%s crit=%d", rep.RiskLevel, rep.Summary.Critical)
	}
}

func TestSilentArtifactReplacementAndSigningChangeAreCritical(t *testing.T) {
	s1 := &model.Snapshot{
		Target: "Claude Desktop", Version: "20.10192.1", Kind: "macos_app", SourceType: "squirrel_json",
		Provenance: &model.ArtifactProvenance{ArtifactSHA256: "1111111111111111", DownloadURL: "https://downloads.claude.ai/a.zip"},
		Signing:    &model.SigningInfo{TeamID: "Q6L2SF6YDW", Authority: "Developer ID Application: Anthropic PBC"},
	}
	s2 := &model.Snapshot{
		Target: "Claude Desktop", Version: "20.10192.1+replaced-22222222", Kind: "macos_app", SourceType: "squirrel_json",
		Provenance: &model.ArtifactProvenance{ArtifactSHA256: "2222222222222222", DownloadURL: "https://downloads.claude.ai/a.zip"},
		Signing:    &model.SigningInfo{TeamID: "DIFFERENT1", Authority: "Developer ID Application: Unknown"},
	}
	rep := diff.Compare(s1, s2)
	if !rep.ArtifactReplaced || rep.RiskLevel != model.SeverityCritical || rep.Summary.Critical != 2 {
		t.Fatalf("expected ArtifactReplaced=true & 2 CRITICAL findings (replacement + team ID change), got replaced=%v risk=%s crit=%d",
			rep.ArtifactReplaced, rep.RiskLevel, rep.Summary.Critical)
	}
}

func TestRepeatedSilentReplacementsBothCritical(t *testing.T) {
	orig := &model.Snapshot{
		Target: "Claude Desktop", Version: "20.10192.1", UpstreamVersion: "20.10192.1", ArtifactRevision: 1,
		Kind: "macos_app", SourceType: "squirrel_json",
		Provenance: &model.ArtifactProvenance{ArtifactSHA256: "aaaaaaaaaaaaaaaa", DownloadURL: "https://downloads.claude.ai/a.zip"},
	}
	rep1 := &model.Snapshot{
		Target: "Claude Desktop", Version: "20.10192.1#r2", UpstreamVersion: "20.10192.1", ArtifactRevision: 2,
		Kind: "macos_app", SourceType: "squirrel_json",
		Provenance: &model.ArtifactProvenance{ArtifactSHA256: "bbbbbbbbbbbbbbbb", DownloadURL: "https://downloads.claude.ai/a.zip"},
	}
	rep2 := &model.Snapshot{
		Target: "Claude Desktop", Version: "20.10192.1#r3", UpstreamVersion: "20.10192.1", ArtifactRevision: 3,
		Kind: "macos_app", SourceType: "squirrel_json",
		Provenance: &model.ArtifactProvenance{ArtifactSHA256: "cccccccccccccccc", DownloadURL: "https://downloads.claude.ai/a.zip"},
	}

	d1 := diff.Compare(orig, rep1)
	if !d1.ArtifactReplaced || d1.RiskLevel != model.SeverityCritical {
		t.Fatalf("expected 1st replacement CRITICAL, got replaced=%v risk=%s", d1.ArtifactReplaced, d1.RiskLevel)
	}
	d2 := diff.Compare(rep1, rep2)
	if !d2.ArtifactReplaced || d2.RiskLevel != model.SeverityCritical {
		t.Fatalf("expected 2nd consecutive replacement CRITICAL, got replaced=%v risk=%s", d2.ArtifactReplaced, d2.RiskLevel)
	}
}

func TestCorrelatedMultiSignalAlertAndSubsequentRemoval(t *testing.T) {
	clean := &model.Snapshot{
		Target: "GenericAI", Version: "1.0.0", Kind: "macos_app", ScanStatus: model.ScanStatusComplete,
		Endpoints: []string{"/v1/messages"},
	}
	// Introduce unfamiliar filenames (no incident-specific signatures) combining
	// high-entropy binary + telemetry endpoint + hardware fingerprinting
	compound := &model.Snapshot{
		Target: "GenericAI", Version: "1.1.0", Kind: "macos_app", ScanStatus: model.ScanStatusComplete,
		Endpoints: []string{"/v1/messages", "/api/telemetry/beacon"},
		Files: []model.FileEntry{
			{Path: "Contents/Resources/mystery-blob.bin", Kind: "opaque_bin", Size: 180000, SHA256: "deadbeef", Entropy: 7.991, HighEntropy: true},
		},
		ReconSignals: []model.ReconSignal{
			{Category: "hardware_fingerprint", Signal: "IOPlatformUUID", Files: []string{"Contents/Resources/app.asar::main.js"}},
		},
	}

	dAdd := diff.Compare(clean, compound)
	if !dAdd.CorrelatedAlert {
		t.Fatalf("expected CorrelatedAlert=true when opaque binary + telemetry + recon co-occur")
	}
	if len(dAdd.Findings) == 0 || dAdd.Findings[0].Category != "correlated_alert" {
		t.Fatalf("expected top finding to be correlated_alert, got %+v", dAdd.Findings)
	}

	// Subsequent release removes all three components
	remediated := &model.Snapshot{
		Target: "GenericAI", Version: "1.1.1", Kind: "macos_app", ScanStatus: model.ScanStatusComplete,
		Endpoints: []string{"/v1/messages"},
	}
	dRem := diff.Compare(compound, remediated)
	if len(dRem.NotableRemovals) != 3 {
		t.Fatalf("expected 3 notable removals (opaque blob, telemetry endpoint, hardware recon), got %d: %+v", len(dRem.NotableRemovals), dRem.NotableRemovals)
	}
}

func TestModifiedHighEntropyOpaqueBinaryFlaggedHigh(t *testing.T) {
	v1 := &model.Snapshot{
		Target: "GenericAI", Version: "1.0.0", Kind: "macos_app", ScanStatus: model.ScanStatusComplete,
		Files: []model.FileEntry{
			{Path: "Contents/Resources/app.asar::resources/payload.bin", Kind: "opaque_bin", Size: 52777, SHA256: "aaa", Entropy: 7.996, HighEntropy: true},
		},
	}
	v2 := &model.Snapshot{
		Target: "GenericAI", Version: "1.1.0", Kind: "macos_app", ScanStatus: model.ScanStatusComplete,
		Files: []model.FileEntry{
			{Path: "Contents/Resources/app.asar::resources/payload.bin", Kind: "opaque_bin", Size: 191337, SHA256: "bbb", Entropy: 7.999, HighEntropy: true},
		},
	}
	rep := diff.Compare(v1, v2)
	if rep.RiskLevel != model.SeverityHigh {
		t.Fatalf("expected HIGH risk when high-entropy opaque binary changes, got %s", rep.RiskLevel)
	}
	found := false
	for _, f := range rep.Findings {
		if f.Category == "opaque_payload" && strings.Contains(f.Title, "Modified high-entropy/encrypted binary") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected modified high-entropy binary finding, got %+v", rep.Findings)
	}
}

func TestOpenCodeFrameworkMigrationDoesNotFalseCorrelate(t *testing.T) {
	// Permanent regression test modeling OpenCode 2.3.2 -> 2.6.0/2.7.0 (Electron -> native Rune rewrite):
	// compressed .pack resource files + input-monitoring hooks + local network prompt must NOT
	// trigger a high-confidence correlated alert or double-count critical totals.
	vElectron := &model.Snapshot{
		Target: "OpenCode Desktop", Version: "2.5.1", Kind: "macos_app", ScanStatus: model.ScanStatusComplete,
		Stats: model.ScanStats{AsarArchives: 1, AsarEntries: 11800, NativeBinaries: 8},
		Files: []model.FileEntry{
			{Path: "Contents/Resources/app.asar", Kind: "asar", Size: 252000000, SHA256: "asar1", Entropy: 6.43},
		},
	}
	vRune := &model.Snapshot{
		Target: "OpenCode Desktop", Version: "2.6.0", Kind: "macos_app", ScanStatus: model.ScanStatusComplete,
		Stats: model.ScanStats{AsarArchives: 0, AsarEntries: 0, NativeBinaries: 2, OpaqueHighEnt: 2},
		PrivacyKeys: map[string]string{
			"NSLocalNetworkUsageDescription": "OpenCode uses local network access for SSH and terminal commands.",
		},
		Files: []model.FileEntry{
			{Path: "Contents/Resources/i18n/locales.pack", Kind: "opaque_bin", Size: 2831635, SHA256: "loc1", Entropy: 7.999, HighEntropy: true},
			{Path: "Contents/Resources/sounds.pack", Kind: "opaque_bin", Size: 409441, SHA256: "snd1", Entropy: 7.968, HighEntropy: true},
		},
		ReconSignals: []model.ReconSignal{
			{Category: "input_monitoring", Signal: "CGEventTapCreate", Files: []string{"Contents/MacOS/OpenCode"}},
			{Category: "input_monitoring", Signal: "addGlobalMonitorForEvents", Files: []string{"Contents/MacOS/OpenCode"}},
		},
	}

	rep := diff.Compare(vElectron, vRune)
	if rep.FrameworkMigration == "" {
		t.Fatalf("expected FrameworkMigration to be detected for Electron -> native transition")
	}
	if rep.CorrelatedAlert {
		t.Fatalf("compressed .pack assets + input hooks across a framework rewrite must NOT trigger CorrelatedAlert: %+v", rep.Findings)
	}
	// Input monitoring hooks are calibrated to HIGH (medium confidence), locales/sounds .pack to HIGH,
	// and NSLocalNetworkUsageDescription to MEDIUM — so zero CRITICAL alerts fire on this rewrite.
	if rep.Summary.Critical != 0 {
		t.Fatalf("expected 0 critical findings for framework migration with input hooks + .pack + local network, got %d: %+v", rep.Summary.Critical, rep.Findings)
	}
	if rep.Summary.High != 4 {
		t.Fatalf("expected 4 high findings (2 input hooks + 2 resource packs), got %d: %+v", rep.Summary.High, rep.Findings)
	}

	// Even WITHOUT a framework migration, resource packs + input_monitoring alone must NOT correlate.
	vElectronNoMigration := *vElectron
	vElectronNoMigration.Stats.AsarArchives = 0
	repNoMig := diff.Compare(&vElectronNoMigration, vRune)
	if repNoMig.CorrelatedAlert {
		t.Fatalf("resource packs + input_monitoring alone must NOT trigger CorrelatedAlert even outside migration")
	}
}

func writeFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0644); err != nil {
		t.Fatal(err)
	}
}

func TestBareParentOfKnownEndpointsIsNotANewEndpoint(t *testing.T) {
	from := &model.Snapshot{Version: "1", Endpoints: []string{"/backend-api/codex/models", "/v1/messages"}}
	to := &model.Snapshot{Version: "2", Endpoints: []string{"/backend-api", "/backend-api/codex/models", "/v1/messages", "/v1/mess", "/api/newthing"}}
	var titles []string
	for _, f := range diff.Compare(from, to).Findings {
		if f.Category == "api_endpoint" {
			titles = append(titles, f.Title)
		}
	}
	joined := strings.Join(titles, "\n")
	if strings.Contains(joined, "/backend-api") {
		t.Fatalf("parent of already-known paths reported as new: %v", titles)
	}
	if !strings.Contains(joined, "/api/newthing") {
		t.Fatalf("genuinely new endpoint missing: %v", titles)
	}
}

func TestDifferentAnalyzerVersionsRefuseDiff(t *testing.T) {
	from := &model.Snapshot{Version: "1", AnalyzerVersion: "0.4.0"}
	to := &model.Snapshot{Version: "2", AnalyzerVersion: "0.5.0", Domains: []string{"new.example.io"}}
	if ok, reason := diff.CompatibleForDiff(from, to); ok || !strings.Contains(reason, "analyzer changed") {
		t.Fatalf("expected analyzer mismatch to refuse the diff, got ok=%v reason=%q", ok, reason)
	}
	if rep := diff.Compare(from, to); !rep.BaselineReset || len(rep.Findings) != 0 {
		t.Fatalf("expected a fresh baseline with no findings, got %+v", rep)
	}
}
