package analyze

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark-watch/internal/asar"
	machoent "github.com/tagmark-dev/tagmark-watch/internal/macho"
	"github.com/tagmark-dev/tagmark-watch/internal/model"
	"github.com/tagmark-dev/tagmark-watch/internal/plist"
)

type Options struct {
	TargetName        string // optional override
	Version           string // optional override
	UpstreamVersion   string // clean upstream version tag (without replacement suffix)
	ArtifactRevision  int    // 1, 2, 3...
	SourceType        string // optional upstream channel (npm, github_release, squirrel_json, etc.)
	Arch              string // optional architecture tag (arm64, universal, noarch)
	MinNativeBinaries int    // optional per-target expectation; fewer triggers PARTIAL scan
	MinFiles          int    // optional per-target expectation; fewer triggers PARTIAL scan
}

// ScanPath inspects a macOS .app bundle, directory, standalone binary, or .tgz/.tar.gz archive
// and produces a normalized Snapshot with explicit completeness status.
func ScanPath(inputPath string, opts Options) (*model.Snapshot, error) {
	start := time.Now()
	absPath, err := filepath.Abs(inputPath)
	if err != nil {
		return nil, err
	}
	// Resolve top-level symlink (e.g. ~/.local/bin/claude -> bundles/.../claude)
	resolved, err := filepath.EvalSymlinks(absPath)
	if err == nil {
		absPath = resolved
	}

	fi, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}

	snap := &model.Snapshot{
		SchemaVersion:    "2",
		AnalyzerVersion:  model.AnalyzerVersion,
		Target:           opts.TargetName,
		Version:          opts.Version,
		UpstreamVersion:  opts.UpstreamVersion,
		ArtifactRevision: opts.ArtifactRevision,
		SourcePath:       absPath,
		SourceType:       opts.SourceType,
		Arch:             opts.Arch,
		ScanStatus:       model.ScanStatusComplete,
		ScannedAt:        time.Now().UTC(),
		Entitlements:     make(map[string]string),
		PrivacyKeys:      make(map[string]string),
	}

	sc := NewSignalCollector()

	switch {
	case !fi.IsDir() && (strings.HasSuffix(strings.ToLower(absPath), ".tgz") || strings.HasSuffix(strings.ToLower(absPath), ".tar.gz")):
		snap.Kind = "tarball"
		if snap.Arch == "" {
			snap.Arch = InferArchFromName(filepath.Base(absPath))
		}
		if err := scanTarGz(absPath, snap, sc); err != nil {
			return nil, err
		}
	case !fi.IsDir():
		snap.Kind = "binary"
		if snap.Target == "" {
			snap.Target = filepath.Base(absPath)
		}
		if err := scanSingleBinary(absPath, snap, sc); err != nil {
			return nil, err
		}
	case strings.HasSuffix(absPath, ".app"):
		snap.Kind = "macos_app"
		if err := scanMacOSApp(absPath, snap, sc); err != nil {
			return nil, err
		}
	default:
		snap.Kind = "directory"
		if snap.Target == "" {
			snap.Target = filepath.Base(absPath)
		}
		if err := scanDirectory(absPath, snap, sc); err != nil {
			return nil, err
		}
	}

	if snap.Target == "" {
		snap.Target = strings.TrimSuffix(filepath.Base(absPath), ".app")
	}
	if snap.Version == "" {
		snap.Version = "unknown"
	}
	if snap.UpstreamVersion == "" {
		snap.UpstreamVersion = snap.Version
	}
	if snap.ArtifactRevision == 0 {
		snap.ArtifactRevision = 1
	}

	if snap.Stats.TotalFiles == 0 && len(snap.Files) == 0 {
		snap.ScanStatus = model.ScanStatusFailed
		snap.ScanErrors = append(snap.ScanErrors, "zero files were scanned")
	} else {
		if opts.MinNativeBinaries > 0 && snap.Stats.NativeBinaries < opts.MinNativeBinaries {
			addScanError(snap, "expectation failed: expected at least %d native binary, found %d (possible wrapper-only package)", opts.MinNativeBinaries, snap.Stats.NativeBinaries)
		}
		if opts.MinFiles > 0 && snap.Stats.TotalFiles < opts.MinFiles {
			addScanError(snap, "expectation failed: expected at least %d files, found %d", opts.MinFiles, snap.Stats.TotalFiles)
		}
		if len(snap.ScanErrors) > 0 && snap.ScanStatus == model.ScanStatusComplete {
			snap.ScanStatus = model.ScanStatusPartial
		}
	}

	snap.Domains = sc.Domains()
	snap.Endpoints = sc.Endpoints()
	snap.ReconSignals = sc.ReconSignals()
	sort.Slice(snap.Files, func(i, j int) bool {
		return snap.Files[i].Path < snap.Files[j].Path
	})
	snap.DurationMS = time.Since(start).Milliseconds()

	if len(snap.Entitlements) == 0 {
		snap.Entitlements = nil
	}
	if len(snap.PrivacyKeys) == 0 {
		snap.PrivacyKeys = nil
	}
	return snap, nil
}

func addScanError(snap *model.Snapshot, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if len(snap.ScanErrors) < 25 {
		snap.ScanErrors = append(snap.ScanErrors, msg)
	}
	if snap.ScanStatus == model.ScanStatusComplete {
		snap.ScanStatus = model.ScanStatusPartial
	}
}

func InferArchFromName(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "universal"):
		return "universal"
	case strings.Contains(lower, "arm64") || strings.Contains(lower, "aarch64"):
		return "arm64"
	case strings.Contains(lower, "x64") || strings.Contains(lower, "x86_64") || strings.Contains(lower, "amd64"):
		return "x64"
	default:
		return ""
	}
}

func detectMachOArch(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	var hdr [8]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return ""
	}
	// Fat / Universal Mach-O
	if (hdr[0] == 0xca && hdr[1] == 0xfe && hdr[2] == 0xba && hdr[3] == 0xbe) ||
		(hdr[0] == 0xbe && hdr[1] == 0xba && hdr[2] == 0xfe && hdr[3] == 0xca) {
		return "universal"
	}
	// 64-bit little-endian Mach-O (0xfeedfacf -> cf fa ed fe)
	if hdr[0] == 0xcf && hdr[1] == 0xfa && hdr[2] == 0xed && hdr[3] == 0xfe {
		cpu := uint32(hdr[4]) | uint32(hdr[5])<<8 | uint32(hdr[6])<<16 | uint32(hdr[7])<<24
		switch cpu {
		case 0x0100000c:
			return "arm64"
		case 0x01000007:
			return "x64"
		}
	}
	return ""
}

func scanMacOSApp(appPath string, snap *model.Snapshot, sc *SignalCollector) error {
	plistPath := filepath.Join(appPath, "Contents", "Info.plist")
	if info, err := plist.ParseInfoPlist(plistPath); err == nil {
		snap.BundleID = info.BundleID
		if snap.Target == "" && info.BundleName != "" {
			snap.Target = info.BundleName
		}
		if snap.Version == "" {
			if info.ShortVersion != "" {
				snap.Version = info.ShortVersion
			} else if info.BundleVersion != "" {
				snap.Version = info.BundleVersion
			}
		}
		for k, v := range info.PrivacyKeys {
			snap.PrivacyKeys[k] = v
		}
		snap.URLSchemes = info.URLSchemes

		if info.Executable != "" {
			mainBin := filepath.Join(appPath, "Contents", "MacOS", info.Executable)
			if snap.Arch == "" {
				snap.Arch = detectMachOArch(mainBin)
			}
			if ent, err := machoent.ExtractEntitlements(mainBin); err == nil {
				for k, v := range ent {
					snap.Entitlements[k] = v
				}
			}
		}
	} else {
		addScanError(snap, "failed reading Info.plist: %v", err)
	}

	if sig := machoent.InspectSigning(appPath, snap.Entitlements); sig != nil {
		snap.Signing = sig
	}

	return scanDirectory(appPath, snap, sc)
}

func scanSingleBinary(binPath string, snap *model.Snapshot, sc *SignalCollector) error {
	if ent, err := machoent.ExtractEntitlements(binPath); err == nil {
		for k, v := range ent {
			snap.Entitlements[k] = v
		}
	}
	if sig := machoent.InspectSigning(binPath, snap.Entitlements); sig != nil {
		snap.Signing = sig
	}
	f, err := os.Open(binPath)
	if err != nil {
		return err
	}
	defer f.Close()

	base := filepath.Base(binPath)
	digest, err := ClassifyAndDigest(base, f, sc.NewFileScanner(base))
	if err != nil {
		return err
	}
	recordFile(snap, base, digest)
	return nil
}

func scanDirectory(root string, snap *model.Snapshot, sc *SignalCollector) error {
	// Opportunistically read version from package.json or codex-package.json if unknown
	if snap.Version == "" {
		for _, metaName := range []string{"package.json", "codex-package.json"} {
			if b, err := os.ReadFile(filepath.Join(root, metaName)); err == nil {
				var m map[string]any
				if json.Unmarshal(b, &m) == nil {
					if v, ok := m["version"].(string); ok && v != "" {
						snap.Version = v
						break
					}
				}
			}
		}
	}

	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			addScanError(snap, "walk error at %s: %v", p, err)
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = p
		}
		rel = filepath.ToSlash(rel)

		info, err := d.Info()
		if err != nil {
			addScanError(snap, "failed reading metadata for %s: %v", rel, err)
			return nil
		}

		// Stock runtime frameworks and localization bundles get the content check only.
		if isContentCheckOnly(rel) && !strings.HasSuffix(strings.ToLower(rel), ".asar") {
			snap.Stats.ContentCheckOnly++
			f, err := os.Open(p)
			if err != nil {
				addScanError(snap, "failed opening %s: %v", rel, err)
				return nil
			}
			defer f.Close()
			digest, err := ClassifyAndDigest(rel, f, nil)
			if err != nil {
				addScanError(snap, "failed scanning %s: %v", rel, err)
				return nil
			}
			if digest.HighEntropy {
				recordFile(snap, rel, digest)
			}
			return nil
		}

		snap.Stats.TotalFiles++
		snap.Stats.TotalBytes += info.Size()

		// Handle Electron .asar archives via streaming parser
		if strings.HasSuffix(strings.ToLower(rel), ".asar") {
			snap.Stats.AsarArchives++
			if err := scanAsarArchive(p, rel, snap, sc); err != nil {
				addScanError(snap, "failed parsing ASAR archive %s: %v", rel, err)
				fmt.Fprintf(os.Stderr, "warn: failed parsing asar %s: %v\n", rel, err)
			}
			// Also record the outer .asar digest
			if f, ferr := os.Open(p); ferr == nil {
				digest, derr := ClassifyAndDigest(rel, f, nil)
				f.Close()
				if derr == nil {
					recordFile(snap, rel, digest)
				} else {
					addScanError(snap, "failed digesting ASAR %s: %v", rel, derr)
				}
			} else {
				addScanError(snap, "failed opening ASAR %s: %v", rel, ferr)
			}
			return nil
		}

		f, err := os.Open(p)
		if err != nil {
			addScanError(snap, "failed opening %s: %v", rel, err)
			return nil
		}
		defer f.Close()

		var chunkCB func([]byte)
		if ShouldScanStrings(rel, info.Size()) {
			chunkCB = sc.NewFileScanner(rel)
		}
		digest, err := ClassifyAndDigest(rel, f, chunkCB)
		if err != nil {
			addScanError(snap, "failed scanning %s: %v", rel, err)
			return nil
		}

		// Extract entitlements, arch & code signing from any Mach-O binaries inside the directory
		if digest.Kind == "macho" {
			if snap.Arch == "" {
				snap.Arch = detectMachOArch(p)
			}
			if len(snap.Entitlements) == 0 {
				if ent, eerr := machoent.ExtractEntitlements(p); eerr == nil {
					for k, v := range ent {
						snap.Entitlements[k] = v
					}
				}
			}
			if snap.Signing == nil {
				if sig := machoent.InspectSigning(p, snap.Entitlements); sig != nil {
					snap.Signing = sig
				}
			}
		}

		recordFile(snap, rel, digest)
		return nil
	})
}

// isContentCheckOnly reports whether a file sits in a stock Electron/Chromium framework
// (including vendor-renamed ones like "Codex Framework.framework"), a localization bundle, or
// the code-signature directory. Listing every file and string in there would bury vendor
// changes in upstream Chromium noise, so these files are hashed and entropy-checked but only
// reported when they hold unexplained high-entropy content.
func isContentCheckOnly(rel string) bool {
	parts := strings.Split(rel, "/")
	for i, name := range parts[:len(parts)-1] {
		switch name {
		case "_CodeSignature", "Electron Framework.framework", "Squirrel.framework", "ReactiveObjC.framework", "Mantle.framework":
			return true
		}
		if strings.HasSuffix(name, ".lproj") {
			return true
		}
		if i > 0 && parts[i-1] == "Frameworks" && strings.HasSuffix(name, " Framework.framework") {
			return true
		}
	}
	return false
}

func scanAsarArchive(asarPath, relAsar string, snap *model.Snapshot, sc *SignalCollector) error {
	arc, err := asar.Open(asarPath)
	if err != nil {
		return err
	}
	defer arc.Close()

	for _, entry := range arc.Entries {
		snap.Stats.AsarEntries++
		if entry.Unpacked || entry.Size <= 0 {
			continue
		}
		virtualPath := relAsar + "::" + entry.Path
		var chunkCB func([]byte)
		if ShouldScanStrings(entry.Path, entry.Size) {
			chunkCB = sc.NewFileScanner(virtualPath)
		}

		digest, err := ClassifyAndDigest(entry.Path, arc.Reader(entry), chunkCB)
		if err != nil {
			addScanError(snap, "failed reading ASAR entry %s: %v", virtualPath, err)
			continue
		}
		recordFile(snap, virtualPath, digest)
	}
	return nil
}

func scanTarGz(tarPath string, snap *model.Snapshot, sc *SignalCollector) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		rel := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "package/")
		snap.Stats.TotalFiles++
		snap.Stats.TotalBytes += hdr.Size

		if rel == "package.json" && (snap.Version == "" || snap.Target == "") {
			data, rerr := io.ReadAll(io.LimitReader(tr, 2*1024*1024))
			if rerr == nil {
				var pkg map[string]any
				if json.Unmarshal(data, &pkg) == nil {
					if snap.Target == "" {
						if n, ok := pkg["name"].(string); ok {
							snap.Target = n
						}
					}
					if snap.Version == "" {
						if v, ok := pkg["version"].(string); ok {
							snap.Version = v
						}
					}
				}
			}
			continue
		}

		var chunkCB func([]byte)
		if ShouldScanStrings(rel, hdr.Size) {
			chunkCB = sc.NewFileScanner(rel)
		}

		// Peek first 4 bytes to check if this tarball entry is a Mach-O binary so we can
		// also extract embedded LC_CODE_SIGNATURE entitlements from .tar.gz releases.
		var magic [4]byte
		mn, _ := io.ReadFull(tr, magic[:])
		var reader io.Reader = io.MultiReader(bytes.NewReader(magic[:mn]), tr)

		var tmpMachO *os.File
		if mn == 4 && isMachO(magic[:]) && len(snap.Entitlements) == 0 && hdr.Size > 0 && hdr.Size <= 512*1024*1024 {
			if tf, terr := os.CreateTemp("", "tagmark-watch-macho-*"); terr == nil {
				tmpMachO = tf
				reader = io.TeeReader(reader, tmpMachO)
			}
		}

		digest, err := ClassifyAndDigest(rel, reader, chunkCB)
		if tmpMachO != nil {
			tmpPath := tmpMachO.Name()
			tmpMachO.Close()
			if err == nil {
				if ent, eerr := machoent.ExtractEntitlements(tmpPath); eerr == nil {
					for k, v := range ent {
						snap.Entitlements[k] = v
					}
				}
				if snap.Signing == nil {
					if sig := machoent.InspectSigning(tmpPath, snap.Entitlements); sig != nil {
						snap.Signing = sig
					}
				}
			}
			_ = os.Remove(tmpPath)
		}
		if err != nil {
			addScanError(snap, "failed reading tarball entry %s: %v", rel, err)
			continue
		}
		recordFile(snap, rel, digest)
	}
	return nil
}

func recordFile(snap *model.Snapshot, relPath string, digest FileDigest) {
	switch digest.Kind {
	case "macho", "elf", "pe", "node_addon", "dylib":
		snap.Stats.NativeBinaries++
	case "wasm":
		snap.Stats.WasmModules++
	}
	if digest.HighEntropy {
		snap.Stats.OpaqueHighEnt++
	}
	if IsInterestingFile(digest.Kind, relPath, digest.HighEntropy) {
		snap.Files = append(snap.Files, model.FileEntry{
			Path:        relPath,
			Kind:        digest.Kind,
			Size:        digest.Size,
			SHA256:      digest.SHA256,
			Entropy:     digest.Entropy,
			HighEntropy: digest.HighEntropy,
		})
	}
}
