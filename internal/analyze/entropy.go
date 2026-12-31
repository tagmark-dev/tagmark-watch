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

const (
	highEntropyMinSize   = 4096
	highEntropyThreshold = 7.5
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

// Known Chromium/Electron/macOS runtime data files, listed so ordinary builds don't report
// them as unknown data. The name does not exempt them from the high-entropy check.
var ignoredKnownFiles = map[string]bool{
	"coderesources":                  true,
	"icudtl.dat":                     true,
	"snapshot_blob.bin":              true,
	"v8_context_snapshot.bin":        true,
	"v8_context_snapshot.arm64.bin":  true,
	"v8_context_snapshot.x86_64.bin": true,
	"gpu_shader_cache.bin":           true,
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
	hdr := header[:headerLen]
	kind := classifyFile(name, hdr, ent)

	// Flag unexplained high-entropy content. A filename or extension is never enough to
	// explain it: only recognized content (native code, or a known media/font/archive
	// header) is exempt, so an encrypted payload named "logo.png" is flagged like any other.
	highEnt := false
	if total >= highEntropyMinSize && ent >= highEntropyThreshold {
		switch kind {
		case "wasm":
			highEnt = true
		case "asar":
			// Entries are classified individually; an unparseable archive marks the scan PARTIAL.
		default:
			if !isNativeCode(hdr) && !isStandardArchiveOrMedia(hdr) && !matchesDeclaredFormat(name, hdr) {
				kind = "opaque_bin"
				highEnt = true
			}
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

// isStandardArchiveOrMedia recognizes formats whose header is distinctive enough to trust
// whatever the file is called.
func isStandardArchiveOrMedia(hdr []byte) bool {
	for _, magic := range standardMagics {
		if bytes.HasPrefix(hdr, magic) {
			return true
		}
	}
	if len(hdr) >= 8 && bytes.Equal(hdr[4:8], []byte("ftyp")) {
		return true // MP4 / M4A / MOV / HEIC
	}
	if len(hdr) >= 12 && bytes.Equal(hdr[:4], []byte("RIFF")) {
		switch string(hdr[8:12]) {
		case "WEBP", "WAVE", "AVI ":
			return true
		}
	}
	return false
}

var standardMagics = [][]byte{
	{'P', 'K', 0x03, 0x04},             // ZIP (.skill, .docx, .xlsx, .pptx, .usdz)
	{0x1f, 0x8b},                       // GZIP
	{0x28, 0xb5, 0x2f, 0xfd},           // ZSTD
	{0xfd, '7', 'z', 'X', 'Z', 0x00},   // XZ
	{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}, // 7z
	[]byte("BZh"),                      // BZIP2
	{0x89, 'P', 'N', 'G', '\r', '\n'},  // PNG
	{0xff, 0xd8, 0xff},                 // JPEG
	[]byte("GIF87a"), []byte("GIF89a"), // GIF
	[]byte("icns"),     // Apple icon
	[]byte("BOMStore"), // Apple asset catalog (.car)
	[]byte("bplist00"),
	[]byte("%PDF"),                 // PDF
	[]byte("wOF2"), []byte("wOFF"), // WOFF2 / WOFF
	[]byte("OTTO"), []byte("ttcf"), // OpenType / TrueType collection
	[]byte("glTF"),                 // GLB 3D model
	[]byte("ID3"),                  // MP3 with tags
	[]byte("OggS"), []byte("fLaC"), // OGG / Opus / FLAC
	{0x1a, 0x45, 0xdf, 0xa3}, // WebM / Matroska
}

// matchesDeclaredFormat covers formats whose header is too short or generic to trust on its
// own: the extension and the header must agree.
func matchesDeclaredFormat(name string, hdr []byte) bool {
	has := func(magics ...[]byte) bool {
		for _, m := range magics {
			if bytes.HasPrefix(hdr, m) {
				return true
			}
		}
		return false
	}
	if filepath.Base(name) == "CodeResources" {
		return has([]byte("s8ch")) // Apple notarization ticket stapled to the bundle
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".ttf":
		return has([]byte{0x00, 0x01, 0x00, 0x00}, []byte("true"))
	case ".ico":
		return has([]byte{0x00, 0x00, 0x01, 0x00})
	case ".mp3":
		return has([]byte{0xff, 0xfb}, []byte{0xff, 0xfa}, []byte{0xff, 0xf3}, []byte{0xff, 0xf2})
	case ".aac":
		return has([]byte{0xff, 0xf1}, []byte{0xff, 0xf9}, []byte("ADIF"))
	case ".pfb":
		return has([]byte{0x80, 0x01})
	case ".pak":
		return has([]byte{4, 0, 0, 0}, []byte{5, 0, 0, 0}) // Chromium resource pack v4 / v5
	}
	return false
}

// isNativeCode reports whether the header is a Mach-O, ELF, or PE executable.
func isNativeCode(hdr []byte) bool {
	return isMachO(hdr) || bytes.HasPrefix(hdr, []byte{0x7f, 'E', 'L', 'F'}) || bytes.HasPrefix(hdr, []byte{'M', 'Z'})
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
