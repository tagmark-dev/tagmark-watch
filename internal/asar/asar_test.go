package asar_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/tagmark-dev/tagmark-watch/internal/asar"
)

// BuildASARFixture writes a valid Electron ASAR archive to destPath for testing.
func buildASARFixture(t *testing.T, destPath string, files map[string][]byte) {
	t.Helper()
	type node struct {
		Files  map[string]*node `json:"files,omitempty"`
		Size   int64            `json:"size,omitempty"`
		Offset string           `json:"offset,omitempty"`
	}
	root := &node{Files: map[string]*node{}}
	var payload bytes.Buffer
	for name, content := range files {
		off := payload.Len()
		payload.Write(content)
		root.Files[name] = &node{
			Size:   int64(len(content)),
			Offset: intToStr(off),
		}
	}
	hdrJSON, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	// Chromium Pickle alignment (4-byte padded)
	paddedLen := (len(hdrJSON) + 3) &^ 3
	headerPicklePayload := uint32(4 + paddedLen)
	headerPickleTotal := uint32(4 + headerPicklePayload)

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	_ = binary.Write(&out, binary.LittleEndian, headerPickleTotal)
	_ = binary.Write(&out, binary.LittleEndian, headerPicklePayload)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(hdrJSON)))
	out.Write(hdrJSON)
	for i := len(hdrJSON); i < paddedLen; i++ {
		out.WriteByte(0)
	}
	out.Write(payload.Bytes())

	if err := os.WriteFile(destPath, out.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
}

func intToStr(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestOpenValidASARAndStreamEntries(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.asar")
	buildASARFixture(t, p, map[string][]byte{
		"index.js": []byte(`const url = "https://api.example.io/v1/telemetry";`),
		"mod.wasm": {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00},
	})

	arc, err := asar.Open(p)
	if err != nil {
		t.Fatalf("expected valid asar, got error: %v", err)
	}
	defer arc.Close()

	if len(arc.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(arc.Entries))
	}
	got := map[string]string{}
	for _, e := range arc.Entries {
		b, err := io.ReadAll(arc.Reader(e))
		if err != nil {
			t.Fatal(err)
		}
		got[e.Path] = string(b)
	}
	if got["index.js"] != `const url = "https://api.example.io/v1/telemetry";` {
		t.Fatalf("unexpected index.js payload: %q", got["index.js"])
	}
	if len(got["mod.wasm"]) != 8 || got["mod.wasm"][:4] != "\x00asm" {
		t.Fatalf("unexpected mod.wasm payload")
	}
}

func TestOpenMalformedASARReturnsError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "broken.asar")
	if err := os.WriteFile(p, []byte("not-a-valid-asar-archive"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := asar.Open(p); err == nil {
		t.Fatalf("expected error opening malformed ASAR")
	}
}
