package analyze_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/tagmark-dev/tagmark-watch/internal/analyze"
	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

func TestScanTarballExtractsMetadataAndCleansEndpoints(t *testing.T) {
	tgzPath := filepath.Join(t.TempDir(), "claude-code-2.1.358.tgz")
	writeTarGz(t, tgzPath, map[string][]byte{
		"package/package.json": []byte(`{"name":"@anthropic-ai/claude-code","version":"2.1.358"}`),
		"package/cli.js": []byte(`
			const ep1 = "https://api.anthropic.com/v1/messages";
			const ep2 = "https://api.anthropic.com/api/event_logging/batch";
			const noiseProto = "/v1/metrics.proto";
			const noiseConcat = "/v1/responsesDirectory";
			const noiseFlag = "/tengu_ultrathink";
			const recon = "IOPlatformUUID";
		`),
		"package/i18n/en-US.json": []byte(`{"disk":"BitLocker encryption"}`),
	})

	snap, err := analyze.ScanPath(tgzPath, analyze.Options{SourceType: "npm"})
	if err != nil {
		t.Fatalf("ScanPath tarball failed: %v", err)
	}
	if snap.Kind != "tarball" || snap.Version != "2.1.358" || snap.SourceType != "npm" {
		t.Fatalf("unexpected snapshot metadata: kind=%s ver=%s src=%s", snap.Kind, snap.Version, snap.SourceType)
	}
	if snap.ScanStatus != model.ScanStatusComplete {
		t.Fatalf("expected COMPLETE scan status, got %s (errors=%v)", snap.ScanStatus, snap.ScanErrors)
	}
	// Verify clean endpoints kept & noisy endpoints rejected
	epSet := map[string]bool{}
	for _, ep := range snap.Endpoints {
		epSet[ep] = true
	}
	if !epSet["/v1/messages"] || !epSet["/api/event_logging/batch"] {
		t.Fatalf("missing expected endpoints: %v", snap.Endpoints)
	}
	for _, bad := range []string{"/v1/metrics.proto", "/v1/responsesDirectory", "/tengu_ultrathink"} {
		if epSet[bad] {
			t.Fatalf("unexpected noisy endpoint leaked through: %s", bad)
		}
	}
	// Verify i18n/en-US.json was skipped from recon scanning while cli.js IOPlatformUUID was caught
	foundUUID := false
	for _, r := range snap.ReconSignals {
		if r.Signal == "BitLocker" {
			t.Fatalf("i18n/en-US.json should have been skipped from recon scanning")
		}
		if r.Signal == "IOPlatformUUID" {
			foundUUID = true
		}
	}
	if !foundUUID {
		t.Fatalf("expected IOPlatformUUID recon hit in cli.js")
	}
}

func TestScanMacOSAppWithMalformedASARMarksPartial(t *testing.T) {
	appDir := filepath.Join(t.TempDir(), "Broken.app")
	resDir := filepath.Join(appDir, "Contents", "Resources")
	if err := os.MkdirAll(resDir, 0755); err != nil {
		t.Fatal(err)
	}
	// Write valid XML Info.plist
	plistXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.broken</string>
  <key>CFBundleName</key><string>Broken</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>NSCameraUsageDescription</key><string>Camera access</string>
</dict></plist>`
	if err := os.WriteFile(filepath.Join(appDir, "Contents", "Info.plist"), []byte(plistXML), 0644); err != nil {
		t.Fatal(err)
	}
	// Write malformed ASAR archive
	if err := os.WriteFile(filepath.Join(resDir, "app.asar"), []byte("corrupt-asar-bytes"), 0644); err != nil {
		t.Fatal(err)
	}

	snap, err := analyze.ScanPath(appDir, analyze.Options{})
	if err != nil {
		t.Fatalf("unexpected fatal error: %v", err)
	}
	if snap.ScanStatus != model.ScanStatusPartial {
		t.Fatalf("expected PARTIAL scan status for malformed ASAR, got %s", snap.ScanStatus)
	}
	if len(snap.ScanErrors) == 0 {
		t.Fatalf("expected ScanErrors to record malformed ASAR")
	}
}

func TestScanMacOSAppWithValidASARAndEncryptedBlob(t *testing.T) {
	appDir := filepath.Join(t.TempDir(), "Clean.app")
	resDir := filepath.Join(appDir, "Contents", "Resources")
	if err := os.MkdirAll(resDir, 0755); err != nil {
		t.Fatal(err)
	}
	plistXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.clean</string>
  <key>CFBundleName</key><string>Clean</string>
  <key>CFBundleShortVersionString</key><string>2.0.0</string>
</dict></plist>`
	if err := os.WriteFile(filepath.Join(appDir, "Contents", "Info.plist"), []byte(plistXML), 0644); err != nil {
		t.Fatal(err)
	}
	writeMiniASAR(t, filepath.Join(resDir, "app.asar"), map[string][]byte{
		"main.js": []byte(`fetch("https://api.example.io/device_check_token")`),
	})
	enc := make([]byte, 32*1024)
	_, _ = rand.Read(enc)
	if err := os.WriteFile(filepath.Join(resDir, "secret.bin"), enc, 0644); err != nil {
		t.Fatal(err)
	}

	snap, err := analyze.ScanPath(appDir, analyze.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if snap.ScanStatus != model.ScanStatusComplete {
		t.Fatalf("expected COMPLETE scan status, got %s (%v)", snap.ScanStatus, snap.ScanErrors)
	}
	if snap.Stats.AsarArchives != 1 || snap.Stats.AsarEntries != 1 {
		t.Fatalf("expected 1 asar with 1 entry, got %+v", snap.Stats)
	}
	if snap.Stats.OpaqueHighEnt != 1 {
		t.Fatalf("expected 1 high-entropy opaque file, got %d", snap.Stats.OpaqueHighEnt)
	}
}

func TestExpectationsMarkMissingNativeBinaryPartial(t *testing.T) {
	tgzPath := filepath.Join(t.TempDir(), "wrapper-only-1.0.0.tgz")
	writeTarGz(t, tgzPath, map[string][]byte{
		"package/package.json": []byte(`{"name":"@example/wrapper","version":"1.0.0"}`),
		"package/index.js":     []byte(`console.log("installer wrapper only");`),
	})

	snap, err := analyze.ScanPath(tgzPath, analyze.Options{
		SourceType:        "npm",
		MinNativeBinaries: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if snap.ScanStatus != model.ScanStatusPartial {
		t.Fatalf("expected PARTIAL when MinNativeBinaries=1 is unmet, got %s", snap.ScanStatus)
	}
	if len(snap.ScanErrors) == 0 {
		t.Fatalf("expected expectation error recorded in ScanErrors")
	}
}

func writeTarGz(t *testing.T, dest string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for name, data := range files {
		hdr := &tar.Header{Name: name, Mode: 0644, Size: int64(len(data))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gw.Close()
}

func writeMiniASAR(t *testing.T, dest string, files map[string][]byte) {
	t.Helper()
	type node struct {
		Files  map[string]*node `json:"files,omitempty"`
		Size   int64            `json:"size,omitempty"`
		Offset string           `json:"offset,omitempty"`
	}
	root := &node{Files: map[string]*node{}}
	var payload bytes.Buffer
	for name, content := range files {
		offBytes, _ := json.Marshal(payload.Len())
		payload.Write(content)
		root.Files[name] = &node{Size: int64(len(content)), Offset: string(offBytes)}
	}
	hdrJSON, _ := json.Marshal(root)
	padded := (len(hdrJSON) + 3) &^ 3
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	_ = binary.Write(&out, binary.LittleEndian, uint32(8+padded))
	_ = binary.Write(&out, binary.LittleEndian, uint32(4+padded))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(hdrJSON)))
	out.Write(hdrJSON)
	for i := len(hdrJSON); i < padded; i++ {
		out.WriteByte(0)
	}
	out.Write(payload.Bytes())
	if err := os.WriteFile(dest, out.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
}
