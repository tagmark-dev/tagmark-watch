package analyze_test

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/tagmark-dev/tagmark-watch/internal/analyze"
	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

// encryptedPayload returns random bytes whose first byte can't start any recognized format,
// so results don't depend on chance.
func encryptedPayload(t *testing.T, size int) []byte {
	t.Helper()
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[0] = 0xee
	return b
}

func highEntropyPaths(snap *model.Snapshot) map[string]bool {
	out := map[string]bool{}
	for _, f := range snap.Files {
		if f.HighEntropy {
			out[f.Path] = true
		}
	}
	return out
}

var disguises = []string{
	"payload.bin", "payload.dat", "payload", "payload.txt", "payload.js", "payload.json",
	"logo.png", "photo.jpg", "font.woff2", "clip.mp4", "archive.zip", "doc.pdf", "icon.ico",
	"sound.mp3", "locale.pak", "icudtl.dat", "v8_context_snapshot.arm64.bin", "addon.node", "lib.dylib",
}

func TestEncryptedPayloadFlaggedWhateverItsNameInDirectory(t *testing.T) {
	dir := t.TempDir()
	for _, name := range disguises {
		if err := os.WriteFile(filepath.Join(dir, name), encryptedPayload(t, 64*1024), 0644); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := analyze.ScanPath(dir, analyze.Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := highEntropyPaths(snap)
	for _, name := range disguises {
		if !got[name] {
			t.Errorf("encrypted payload named %q was not flagged", name)
		}
	}
	if snap.Stats.OpaqueHighEnt != len(disguises) {
		t.Errorf("OpaqueHighEnt = %d, want %d", snap.Stats.OpaqueHighEnt, len(disguises))
	}
}

func TestEncryptedPayloadFlaggedWhateverItsNameInASAR(t *testing.T) {
	dir := t.TempDir()
	files := map[string][]byte{}
	for _, name := range disguises {
		files[name] = encryptedPayload(t, 64*1024)
	}
	writeMiniASAR(t, filepath.Join(dir, "app.asar"), files)
	snap, err := analyze.ScanPath(dir, analyze.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := highEntropyPaths(snap); len(got) != len(disguises) {
		t.Fatalf("flagged %d of %d disguised payloads inside app.asar: %v", len(got), len(disguises), got)
	}
}

func TestEncryptedPayloadFlaggedInsideRuntimeDirectories(t *testing.T) {
	app := filepath.Join(t.TempDir(), "Example.app")
	hidden := []string{
		"Contents/Frameworks/Electron Framework.framework/Versions/A/Resources/x.pak",
		"Contents/Frameworks/Codex Framework.framework/Versions/A/Resources/data",
		"Contents/Frameworks/Squirrel.framework/Versions/A/Resources/logo.png",
		"Contents/Resources/en.lproj/InfoPlist.strings",
		"Contents/_CodeSignature/extra.bin",
	}
	ordinary := "Contents/Frameworks/Electron Framework.framework/Versions/A/Resources/readme.txt"
	for _, rel := range append([]string{ordinary}, hidden...) {
		p := filepath.Join(app, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		data := encryptedPayload(t, 64*1024)
		if rel == ordinary {
			data = []byte("plain runtime file")
		}
		if err := os.WriteFile(p, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := analyze.ScanPath(app, analyze.Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := highEntropyPaths(snap)
	if len(got) != len(hidden) || snap.Stats.OpaqueHighEnt != len(hidden) {
		t.Fatalf("flagged %d payloads (stat %d), want %d: %v", len(got), snap.Stats.OpaqueHighEnt, len(hidden), got)
	}
	if snap.Stats.ContentCheckOnly != len(hidden)+1 {
		t.Fatalf("ContentCheckOnly = %d, want %d", snap.Stats.ContentCheckOnly, len(hidden)+1)
	}
	if len(snap.Files) != len(hidden) {
		t.Fatalf("ordinary runtime files should not be listed; got %d files", len(snap.Files))
	}
}

func TestRecognizedContentIsNotFlagged(t *testing.T) {
	dir := t.TempDir()
	headers := map[string][]byte{
		"a.png": {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'},
		// Genuine formats stay exempt under an unusual name...
		"b.skill": {'P', 'K', 0x03, 0x04},
		"c.webp":  []byte("RIFF\x00\x00\x01\x00WEBP"),
		"d.woff2": []byte("wOF2"),
		// ...and short, generic headers count only with the matching extension.
		"e.ttf":   {0x00, 0x01, 0x00, 0x00},
		"f.node":  {0xcf, 0xfa, 0xed, 0xfe},
		"not-ttf": {0x00, 0x01, 0x00, 0x00},
		"g.icns":  []byte("icns"),
		"h.gif":   []byte("GIF89a"),
		"i.plist": []byte("bplist00"),
		// Apple's notarization ticket.
		"CodeResources": []byte("s8ch"),
		"tiny.bin":      nil,
	}
	for name, hdr := range headers {
		size := 64 * 1024
		if name == "tiny.bin" {
			size = 4095
		}
		data := encryptedPayload(t, size)
		copy(data, hdr)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := analyze.ScanPath(dir, analyze.Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := highEntropyPaths(snap)
	if len(got) != 1 || !got["not-ttf"] {
		t.Fatalf("only not-ttf should be flagged, got %v", got)
	}
}
