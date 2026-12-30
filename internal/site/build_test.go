package site_test

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark-watch/internal/diff"
	"github.com/tagmark-dev/tagmark-watch/internal/fetch"
	"github.com/tagmark-dev/tagmark-watch/internal/model"
	"github.com/tagmark-dev/tagmark-watch/internal/report"
	"github.com/tagmark-dev/tagmark-watch/internal/site"
	"github.com/tagmark-dev/tagmark-watch/internal/store"
)

func TestBuildGeneratesValidHTMLRSSAndJSONFeed(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	outDir := filepath.Join(t.TempDir(), "site")
	st := store.New(dataDir)

	cfg := &fetch.Config{
		SiteTitle:       "Tagmark Watch",
		SiteURL:         "https://watch.tagmark.dev",
		SiteDescription: "AI client release security tracker",
		Targets: []fetch.TargetConfig{
			{ID: "claude-desktop", Name: "Claude Desktop", Vendor: "Anthropic", Category: "desktop", Homepage: "https://claude.ai/download"},
		},
	}

	s1 := &model.Snapshot{
		Target:    "Claude Desktop",
		Version:   "20.3155.0",
		Kind:      "macos_app",
		ScannedAt: time.Now().UTC().Add(-time.Hour),
		Domains:   []string{"api.anthropic.com"},
	}
	s2 := &model.Snapshot{
		Target:    "Claude Desktop",
		Version:   "20.3155.1",
		Kind:      "macos_app",
		ScannedAt: time.Now().UTC(),
		Domains:   []string{"api.anthropic.com"},
		Endpoints: []string{"/device_check_token"},
		Files: []model.FileEntry{
			{Path: "Contents/Resources/umber-finch.bin", Kind: "opaque_bin", Size: 261120, SHA256: "abc", Entropy: 7.998, HighEntropy: true},
		},
		Stats: model.ScanStats{OpaqueHighEnt: 1},
	}

	if _, err := st.SaveSnapshot("claude-desktop", s1); err != nil {
		t.Fatal(err)
	}
	prev, err := st.SaveSnapshot("claude-desktop", s2)
	if err != nil {
		t.Fatal(err)
	}
	rep := diff.Compare(prev, s2)
	if _, err := st.SaveDiff("claude-desktop", rep, report.RenderDiffMarkdown(rep)); err != nil {
		t.Fatal(err)
	}

	if err := site.Build(cfg, st, outDir); err != nil {
		t.Fatalf("site.Build failed: %v", err)
	}

	// Verify index.html
	idx, err := os.ReadFile(filepath.Join(outDir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CRITICAL", "Claude Desktop", "Compare clients", `id="diff-empty"`, `<meta name="color-scheme" content="light dark">`, `data-theme-toggle`, `href="/favicon.svg"`, `class="brand-mark"`} {
		if !strings.Contains(string(idx), want) {
			t.Fatalf("index.html missing expected content %q", want)
		}
	}
	if _, err := os.Stat(filepath.Join(outDir, "favicon.svg")); err != nil {
		t.Fatalf("expected favicon.svg: %v", err)
	}

	// Verify unified header & breadcrumbs across deeper pages
	for _, check := range []struct {
		rel  string
		want []string
	}{
		{"targets/claude-desktop.html", []string{"Tagmark Watch", ">Compare<", `class="crumb"`, `class="kv-table"`}},
		{"about.html", []string{"Tagmark Watch", `aria-current="page"`, `class="crumb"`, "What static analysis can and cannot prove", `id="legal"`, "security@tagmark.dev"}},
		{"matrix.html", []string{"Tagmark Watch", "Compare clients", `aria-current="page"`, `class="crumb"`}},
	} {
		b, err := os.ReadFile(filepath.Join(outDir, check.rel))
		if err != nil {
			t.Fatalf("read %s: %v", check.rel, err)
		}
		for _, w := range check.want {
			if !strings.Contains(string(b), w) {
				t.Fatalf("%s missing expected content %q", check.rel, w)
			}
		}
	}

	// Verify feed.xml is valid XML RSS
	rssBytes, err := os.ReadFile(filepath.Join(outDir, "feed.xml"))
	if err != nil {
		t.Fatal(err)
	}
	var parsedXML any
	if err := xml.Unmarshal(rssBytes, &parsedXML); err != nil {
		t.Fatalf("feed.xml invalid XML: %v", err)
	}
	if !strings.Contains(string(rssBytes), "[CRITICAL · CORRELATED] Claude Desktop") {
		t.Fatalf("feed.xml missing expected correlated critical title:\n%s", string(rssBytes))
	}

	// Verify feed.json is valid JSON Feed 1.1
	jfBytes, err := os.ReadFile(filepath.Join(outDir, "feed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var jf map[string]any
	if err := json.Unmarshal(jfBytes, &jf); err != nil {
		t.Fatalf("feed.json invalid JSON: %v", err)
	}
	if jf["version"] != "https://jsonfeed.org/version/1.1" {
		t.Fatalf("unexpected json feed version: %v", jf["version"])
	}

	// Verify CNAME and about.html were generated
	cname, err := os.ReadFile(filepath.Join(outDir, "CNAME"))
	if err != nil {
		t.Fatalf("expected CNAME file: %v", err)
	}
	if strings.TrimSpace(string(cname)) != "watch.tagmark.dev" {
		t.Fatalf("unexpected CNAME: %q", string(cname))
	}
	if _, err := os.Stat(filepath.Join(outDir, "about.html")); err != nil {
		t.Fatalf("expected about.html: %v", err)
	}

	// Verify elevated alerts-only feeds (alerts.xml & alerts.json)
	alertRSS, err := os.ReadFile(filepath.Join(outDir, "alerts.xml"))
	if err != nil {
		t.Fatalf("expected alerts.xml: %v", err)
	}
	if err := xml.Unmarshal(alertRSS, &parsedXML); err != nil {
		t.Fatalf("alerts.xml invalid XML: %v", err)
	}
	if !strings.Contains(string(alertRSS), "[CRITICAL · CORRELATED] Claude Desktop") {
		t.Fatalf("alerts.xml missing critical correlated alert:\n%s", string(alertRSS))
	}
	alertJSON, err := os.ReadFile(filepath.Join(outDir, "alerts.json"))
	if err != nil {
		t.Fatalf("expected alerts.json: %v", err)
	}
	var ajf map[string]any
	if err := json.Unmarshal(alertJSON, &ajf); err != nil {
		t.Fatalf("alerts.json invalid JSON: %v", err)
	}

	// Verify matrix.html was generated with legend, grouping, dialog inspector, and neutral high-entropy styling
	matBytes, err := os.ReadFile(filepath.Join(outDir, "matrix.html"))
	if err != nil {
		t.Fatalf("expected matrix.html: %v", err)
	}
	matStr := string(matBytes)
	for _, want := range []string{"Compare clients", "No matching declaration detected", "Desktop Applications", `id="cap-dialog"`, "Claude Desktop", `class="matrix-shell"`, `data-label="Claude Desktop"`} {
		if !strings.Contains(matStr, want) {
			t.Fatalf("matrix.html missing expected content %q", want)
		}
	}
	if strings.Contains(matStr, `class="badge badge-critical"`) {
		t.Fatalf("matrix.html should not use red badge-critical styling for high-entropy counts")
	}
}

func TestIncompleteScanNeverShowsRoutineOrInfoAcrossSiteAndFeeds(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	outDir := filepath.Join(t.TempDir(), "site")
	st := store.New(dataDir)

	cfg := &fetch.Config{
		SiteTitle:       "Tagmark Watch",
		SiteURL:         "https://watch.tagmark.dev",
		SiteDescription: "AI client tracker",
		Targets: []fetch.TargetConfig{
			{ID: "broken-app", Name: "Broken App", Vendor: "Test", Category: "desktop"},
		},
	}

	s1 := &model.Snapshot{Target: "Broken App", Version: "1.0.0", Kind: "macos_app", ScanStatus: model.ScanStatusComplete, ScannedAt: time.Now().UTC().Add(-time.Hour)}
	s2 := &model.Snapshot{
		Target: "Broken App", Version: "1.0.1", Kind: "macos_app",
		ScanStatus: model.ScanStatusPartial,
		ScanErrors: []string{"failed parsing ASAR archive Contents/Resources/app.asar: invalid header"},
		ScannedAt:  time.Now().UTC(),
	}
	_, _ = st.SaveSnapshot("broken-app", s1)
	prev, _ := st.SaveSnapshot("broken-app", s2)
	rep := diff.Compare(prev, s2)
	_, _ = st.SaveDiff("broken-app", rep, report.RenderDiffMarkdown(rep))

	if err := site.Build(cfg, st, outDir); err != nil {
		t.Fatal(err)
	}

	idx, _ := os.ReadFile(filepath.Join(outDir, "index.html"))
	if strings.Contains(string(idx), "Routine update") {
		t.Fatalf("index.html must NOT describe an incomplete scan as 'Routine update'")
	}
	if !strings.Contains(string(idx), "INCOMPLETE") {
		t.Fatalf("index.html must display INCOMPLETE badge for partial scan diff")
	}

	rss, _ := os.ReadFile(filepath.Join(outDir, "feed.xml"))
	if !strings.Contains(string(rss), "[INCOMPLETE] Broken App") || strings.Contains(string(rss), "[INFO] Broken App") {
		t.Fatalf("feed.xml must label incomplete scan [INCOMPLETE], not [INFO]:\n%s", string(rss))
	}

	jfBytes, _ := os.ReadFile(filepath.Join(outDir, "feed.json"))
	if !strings.Contains(string(jfBytes), `"incomplete"`) || strings.Contains(string(jfBytes), `[INFO] Broken App`) {
		t.Fatalf("feed.json must classify incomplete scan as incomplete, not info:\n%s", string(jfBytes))
	}
}

func TestRetrospectiveBackfillTimestampsAndAlertExclusion(t *testing.T) {
	dataDir := t.TempDir()
	outDir := t.TempDir()
	st := store.New(dataDir)
	cfg := &fetch.Config{
		SiteTitle:       "Tagmark Watch",
		SiteURL:         "https://watch.tagmark.dev",
		SiteDescription: "AI client tracker",
		Targets: []fetch.TargetConfig{
			{ID: "claude-desktop", Name: "Claude Desktop", Vendor: "Anthropic", Category: "desktop"},
		},
	}

	released := time.Date(2026, 12, 15, 18, 46, 0, 0, time.UTC)
	scanned := time.Date(2026, 12, 30, 4, 19, 0, 0, time.UTC)

	s1 := &model.Snapshot{
		Target: "Claude Desktop", Version: "19.9903.1", Kind: "macos_app",
		ScanStatus: model.ScanStatusComplete, ScannedAt: scanned, Retrospective: true,
		Provenance: &model.ArtifactProvenance{PublishedAt: time.Date(2026, 12, 11, 2, 55, 0, 0, time.UTC)},
	}
	s2 := &model.Snapshot{
		Target: "Claude Desktop", Version: "19.28495.1", Kind: "macos_app",
		ScanStatus: model.ScanStatusComplete, ScannedAt: scanned, Retrospective: true,
		Provenance: &model.ArtifactProvenance{PublishedAt: released},
		Files: []model.FileEntry{
			{Path: "Contents/Resources/app.asar::resources/payload.bin", Kind: "opaque_bin", Size: 52777, SHA256: "abc", Entropy: 7.996, HighEntropy: true},
		},
	}
	_, _ = st.SaveSnapshot("claude-desktop", s1)
	prev, _ := st.SaveSnapshot("claude-desktop", s2)
	rep := diff.Compare(prev, s2)
	if !rep.Retrospective || !rep.PublishedAt.Equal(released) {
		t.Fatalf("expected retrospective=true and PublishedAt=%v, got retro=%v pub=%v", released, rep.Retrospective, rep.PublishedAt)
	}
	_, _ = st.SaveDiff("claude-desktop", rep, report.RenderDiffMarkdown(rep))

	if err := site.Build(cfg, st, outDir); err != nil {
		t.Fatal(err)
	}

	repHTML, _ := os.ReadFile(filepath.Join(outDir, "reports/claude-desktop/19.9903.1__to__19.28495.1.html"))
	for _, want := range []string{"RETROSPECTIVE", "Retrospective analysis:", "2026-12-15 18:46 UTC", "Scanned/Analyzed"} {
		if !strings.Contains(string(repHTML), want) {
			t.Fatalf("report HTML missing %q", want)
		}
	}

	alertRSS, _ := os.ReadFile(filepath.Join(outDir, "alerts.xml"))
	if strings.Contains(string(alertRSS), "19.28495.1") {
		t.Fatalf("retrospective backfill should not appear in live alerts.xml:\n%s", string(alertRSS))
	}
	allFeed, _ := os.ReadFile(filepath.Join(outDir, "feed.json"))
	if !strings.Contains(string(allFeed), `[RETROSPECTIVE]`) || !strings.Contains(string(allFeed), `"retrospective": true`) {
		t.Fatalf("feed.json missing retrospective labeling:\n%s", string(allFeed))
	}
}
