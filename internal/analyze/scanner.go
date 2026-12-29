package analyze

import (
	"archive/tar"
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
	TargetName string // optional override
	Version    string // optional override
}

// ScanPath inspects a macOS .app bundle, directory, standalone binary, or .tgz/.tar.gz archive
// and produces a normalized Snapshot.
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
		SchemaVersion: "1",
		Target:        opts.TargetName,
		Version:       opts.Version,
		SourcePath:    absPath,
		ScannedAt:     time.Now().UTC(),
		Entitlements:  make(map[string]string),
		PrivacyKeys:   make(map[string]string),
	}

	sc := NewSignalCollector()

	switch {
	case !fi.IsDir() && (strings.HasSuffix(strings.ToLower(absPath), ".tgz") || strings.HasSuffix(strings.ToLower(absPath), ".tar.gz")):
		snap.Kind = "tarball"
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
			if ent, err := machoent.ExtractEntitlements(mainBin); err == nil {
				for k, v := range ent {
					snap.Entitlements[k] = v
				}
			}
		}
	}

	return scanDirectory(appPath, snap, sc)
}

func scanSingleBinary(binPath string, snap *model.Snapshot, sc *SignalCollector) error {
	if ent, err := machoent.ExtractEntitlements(binPath); err == nil {
		for k, v := range ent {
			snap.Entitlements[k] = v
		}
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
			return nil // keep going on unreadable subpaths
		}
		if d.IsDir() {
			name := d.Name()
			// Skip macOS localization bundles & Electron Chromium framework noise
			if strings.HasSuffix(name, ".lproj") || name == "_CodeSignature" {
				return filepath.SkipDir
			}
			// Skip huge stock Electron/Chromium framework internals (including vendor-renamed ones like "Codex Framework.framework")
			if name == "Electron Framework.framework" || name == "Squirrel.framework" || name == "ReactiveObjC.framework" || name == "Mantle.framework" ||
				(strings.HasSuffix(name, " Framework.framework") && filepath.Base(filepath.Dir(p)) == "Frameworks") {
				return filepath.SkipDir
			}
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
			return nil
		}
		snap.Stats.TotalFiles++
		snap.Stats.TotalBytes += info.Size()

		// Handle Electron .asar archives via streaming parser
		if strings.HasSuffix(strings.ToLower(rel), ".asar") {
			snap.Stats.AsarArchives++
			if err := scanAsarArchive(p, rel, snap, sc); err != nil {
				// Still record the .asar file itself even if parsing fails
				fmt.Fprintf(os.Stderr, "warn: failed parsing asar %s: %v\n", rel, err)
			}
			// Also record the outer .asar digest
			if f, ferr := os.Open(p); ferr == nil {
				digest, derr := ClassifyAndDigest(rel, f, nil)
				f.Close()
				if derr == nil {
					recordFile(snap, rel, digest)
				}
			}
			return nil
		}

		// Skip inspecting tiny/irrelevant static assets to stay fast
		ext := strings.ToLower(filepath.Ext(rel))
		if compressedAssetExts[ext] && ext != ".asar" {
			return nil
		}

		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()

		var chunkCB func([]byte)
		if ShouldScanStrings(rel, info.Size()) {
			chunkCB = sc.NewFileScanner(rel)
		}
		digest, err := ClassifyAndDigest(rel, f, chunkCB)
		if err != nil {
			return nil
		}

		// Extract entitlements from any Mach-O binaries inside the directory
		if digest.Kind == "macho" && len(snap.Entitlements) == 0 {
			if ent, eerr := machoent.ExtractEntitlements(p); eerr == nil {
				for k, v := range ent {
					snap.Entitlements[k] = v
				}
			}
		}

		recordFile(snap, rel, digest)
		return nil
	})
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
		ext := strings.ToLower(filepath.Ext(entry.Path))
		if compressedAssetExts[ext] {
			continue
		}

		var chunkCB func([]byte)
		if ShouldScanStrings(entry.Path, entry.Size) {
			chunkCB = sc.NewFileScanner(virtualPath)
		}

		digest, err := ClassifyAndDigest(entry.Path, arc.Reader(entry), chunkCB)
		if err != nil {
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
		digest, err := ClassifyAndDigest(rel, tr, chunkCB)
		if err != nil {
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
