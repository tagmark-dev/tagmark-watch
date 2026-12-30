package analyze

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math"
	"path/filepath"
	"strings"
)

// FileDigest holds streaming hash, byte size, entropy, and magic classification.
type FileDigest struct {
	Kind        string
	Size        int64
	SHA256      string
	Entropy     float64
	HighEntropy bool
}

var compressedAssetExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".ico": true, ".icns": true, ".car": true, ".woff": true, ".woff2": true,
	".ttf": true, ".otf": true, ".eot": true, ".ttc": true, ".pfb": true,
	".mp3": true, ".mp4": true, ".wav": true, ".aac": true, ".m4a": true,
	".mov": true, ".avi": true, ".flac": true, ".opus": true, ".ogg": true,
	".webm": true, ".glb": true, ".gltf": true, ".usdz": true,
	".gz": true, ".zip": true, ".bz2": true, ".xz": true, ".zst": true,
	".pdf": true, ".asar": true, ".pak": true, ".sig": true,
}

var scriptExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".mts": true,
	".py": true, ".sh": true, ".bash": true, ".zsh": true, ".ps1": true,
}

var opaqueExts = map[string]bool{
	".bin": true, ".dat": true, ".enc": true, ".blob": true, ".img": true,
	".payload": true,
}

// Known benign Chromium/Electron/macOS runtime data files.
var ignoredKnownFiles = map[string]bool{
	"coderesources":                true,
	"icudtl.dat":                   true,
	"snapshot_blob.bin":            true,
	"v8_context_snapshot.bin":      true,
	"v8_context_snapshot.arm64.bin": true,
	"v8_context_snapshot.x86_64.bin": true,
	"gpu_shader_cache.bin":         true,
}

// ClassifyAndDigest streams a reader once to compute SHA-256, Shannon entropy,
// and magic-byte classification, optionally feeding each chunk to an onChunk callback
// (used for single-pass string/signal scanning).
func ClassifyAndDigest(name string, r io.Reader, onChunk func(chunk []byte)) (FileDigest, error) {
	hasher := sha256.New()
	var counts [256]int64
	var total int64
	var header [16]byte
	var headerLen int

	buf := make([]byte, 512*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if headerLen < len(header) {
				copied := copy(header[headerLen:], chunk)
				headerLen += copied
			}
			hasher.Write(chunk)
			for _, b := range chunk {
				counts[b]++
			}
			total += int64(n)
			if onChunk != nil {
				onChunk(chunk)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return FileDigest{}, err
		}
	}

	ent := shannonEntropy(counts, total)
	kind := classifyFile(name, header[:headerLen], ent)
	ext := strings.ToLower(filepath.Ext(name))

	// Flag opaque/unknown/encrypted payloads with high Shannon entropy (>= 7.5)
	// that are NOT standard compressed media/font/archive formats.
	highEnt := false
	if total >= 4096 && ent >= 7.5 && !compressedAssetExts[ext] {
		if kind == "opaque_bin" || kind == "binary" || kind == "wasm" {
			highEnt = true
		}
	}

	return FileDigest{
		Kind:        kind,
		Size:        total,
		SHA256:      hex.EncodeToString(hasher.Sum(nil)),
		Entropy:     math.Round(ent*1000) / 1000,
		HighEntropy: highEnt,
	}, nil
}

func shannonEntropy(counts [256]int64, total int64) float64 {
	if total == 0 {
		return 0
	}
	var ent float64
	ftotal := float64(total)
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / ftotal
		ent -= p * math.Log2(p)
	}
	return ent
}

func classifyFile(name string, hdr []byte, entropy float64) string {
	ext := strings.ToLower(filepath.Ext(name))
	if ext == ".asar" {
		return "asar"
	}
	if ext == ".wasm" || (len(hdr) >= 4 && bytes.Equal(hdr[:4], []byte{0x00, 0x61, 0x73, 0x6d})) {
		return "wasm"
	}
	if ext == ".node" {
		return "node_addon"
	}
	if ext == ".dylib" || ext == ".so" || ext == ".dll" {
		return "dylib"
	}
	if isMachO(hdr) {
		return "macho"
	}
	if len(hdr) >= 4 && bytes.Equal(hdr[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return "elf"
	}
	if len(hdr) >= 2 && hdr[0] == 'M' && hdr[1] == 'Z' && (ext == ".exe" || ext == ".dll") {
		return "pe"
	}
	// Standard compressed archives/media/3D by magic bytes (even with custom extensions like .skill)
	if isStandardArchiveOrMedia(hdr) {
		return "asset"
	}
	if ignoredKnownFiles[strings.ToLower(filepath.Base(name))] {
		return "asset"
	}
	if opaqueExts[ext] {
		return "opaque_bin"
	}
	if scriptExts[ext] {
		return "script"
	}
	if compressedAssetExts[ext] {
		return "asset"
	}
	if entropy >= 7.4 && len(hdr) > 0 && hasNullBytes(hdr) {
		return "opaque_bin"
	}
	if len(hdr) > 0 && hasNullBytes(hdr) {
		return "binary"
	}
	return "other"
}

func isStandardArchiveOrMedia(hdr []byte) bool {
	if len(hdr) < 4 {
		return false
	}
	if len(hdr) >= 8 && bytes.Equal(hdr[4:8], []byte("ftyp")) {
		return true // MP4 / M4A / MOV / HEIC
	}
	return bytes.Equal(hdr[:4], []byte{'P', 'K', 0x03, 0x04}) || // ZIP (.skill, .docx, .xlsx, .pptx)
		bytes.Equal(hdr[:2], []byte{0x1f, 0x8b}) || // GZIP
		bytes.Equal(hdr[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}) || // ZSTD
		bytes.Equal(hdr[:4], []byte{0x89, 'P', 'N', 'G'}) || // PNG
		bytes.Equal(hdr[:3], []byte{0xff, 0xd8, 0xff}) || // JPEG
		bytes.Equal(hdr[:4], []byte{'%', 'P', 'D', 'F'}) || // PDF
		bytes.Equal(hdr[:4], []byte{'w', 'O', 'F', '2'}) || // WOFF2
		bytes.Equal(hdr[:4], []byte{'w', 'O', 'F', 'F'}) || // WOFF
		bytes.Equal(hdr[:4], []byte("glTF")) // GLB 3D model
}

func isMachO(hdr []byte) bool {
	if len(hdr) < 4 {
		return false
	}
	// Mach-O 32/64 little & big endian + Fat/Universal binaries
	m := hdr[:4]
	return bytes.Equal(m, []byte{0xfe, 0xed, 0xfa, 0xce}) ||
		bytes.Equal(m, []byte{0xce, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(m, []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.Equal(m, []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(m, []byte{0xca, 0xfe, 0xba, 0xbe}) ||
		bytes.Equal(m, []byte{0xbe, 0xba, 0xfe, 0xca})
}

func hasNullBytes(b []byte) bool {
	return bytes.IndexByte(b, 0x00) >= 0
}

// IsInterestingFile returns true if this file should be kept in the Snapshot.Files manifest.
func IsInterestingFile(kind string, relPath string, highEntropy bool) bool {
	if highEntropy {
		return true
	}
	switch kind {
	case "macho", "elf", "pe", "wasm", "node_addon", "dylib", "asar", "opaque_bin":
		return true
	}
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".plist" && strings.HasSuffix(relPath, "Info.plist") {
		return true
	}
	return false
}

// ShouldScanStrings returns true if a file should be scanned for URLs, endpoints, and recon signals.
func ShouldScanStrings(relPath string, size int64) bool {
	if size == 0 {
		return false
	}
	lower := strings.ToLower(relPath)
	// Skip obvious media, fonts, localization dictionaries, i18n bundles, and maps
	if strings.Contains(lower, ".lproj/") || strings.Contains(lower, "/i18n/") || strings.HasPrefix(lower, "i18n/") || strings.Contains(lower, "/locales/") || strings.HasSuffix(lower, ".map") {
		return false
	}
	ext := strings.ToLower(filepath.Ext(lower))
	if compressedAssetExts[ext] || ext == ".svg" || ext == ".css" || ext == ".scss" || ext == ".html" || ext == ".md" || ext == ".txt" || ext == ".strings" {
		return false
	}
	return true
}
