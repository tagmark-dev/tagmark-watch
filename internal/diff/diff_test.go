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
	for _, want := range []string{"umber-finch.bin", "/device_check_token", "127.0.0.1:7890", "[CRITICAL]"} {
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

func writeFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0644); err != nil {
		t.Fatal(err)
	}
}
