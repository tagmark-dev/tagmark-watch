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
	if !strings.Contains(string(idx), "CRITICAL") || !strings.Contains(string(idx), "Claude Desktop") {
		t.Fatalf("index.html missing expected content")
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
	if !strings.Contains(string(rssBytes), "[CRITICAL] Claude Desktop") {
		t.Fatalf("feed.xml missing expected title:\n%s", string(rssBytes))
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
	if !strings.Contains(string(alertRSS), "[CRITICAL] Claude Desktop") {
		t.Fatalf("alerts.xml missing critical alert")
	}
	alertJSON, err := os.ReadFile(filepath.Join(outDir, "alerts.json"))
	if err != nil {
		t.Fatalf("expected alerts.json: %v", err)
	}
	var ajf map[string]any
	if err := json.Unmarshal(alertJSON, &ajf); err != nil {
		t.Fatalf("alerts.json invalid JSON: %v", err)
	}

	// Verify matrix.html was generated with client comparison columns
	matBytes, err := os.ReadFile(filepath.Join(outDir, "matrix.html"))
	if err != nil {
		t.Fatalf("expected matrix.html: %v", err)
	}
	if !strings.Contains(string(matBytes), "Declared Capabilities Matrix") || !strings.Contains(string(matBytes), "Claude Desktop") {
		t.Fatalf("matrix.html missing expected content")
	}
}
