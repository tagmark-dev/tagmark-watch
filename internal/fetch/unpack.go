package fetch

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// PreparedArtifact points to a scannable path (an .app bundle, directory, binary, or .tgz)
// along with a cleanup callback that unmounts DMGs and removes temporary extraction directories.
type PreparedArtifact struct {
	ScanPath string
	Cleanup  func()
}

// PrepareForScan unpacks .zip or mounts .dmg artifacts so analyze.ScanPath can inspect them.
// .tgz / .tar.gz files are scanned natively by analyze.ScanPath without unpacking.
func PrepareForScan(artifactPath string) (*PreparedArtifact, error) {
	lower := strings.ToLower(artifactPath)
	switch {
	case strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz"):
		return &PreparedArtifact{
			ScanPath: artifactPath,
			Cleanup:  func() {},
		}, nil
	case strings.HasSuffix(lower, ".zip"):
		return unpackZip(artifactPath)
	case strings.HasSuffix(lower, ".dmg"):
		return mountOrExtractDMG(artifactPath)
	default:
		return &PreparedArtifact{
			ScanPath: artifactPath,
			Cleanup:  func() {},
		}, nil
	}
}

// PrepareCombinedTarballs unpacks multiple .tgz/.tar.gz archives (e.g. an npm JS wrapper
// plus its platform-specific native binary package) into a single directory so both
// wrapper code and native executable are scanned and verified together.
func PrepareCombinedTarballs(primaryPath, companionPath string) (*PreparedArtifact, error) {
	tmpDir, err := os.MkdirTemp("", "tagmark-watch-npmbundle-*")
	if err != nil {
		return nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }

	if err := extractTarGzTo(primaryPath, filepath.Join(tmpDir, "platform")); err != nil {
		cleanup()
		return nil, fmt.Errorf("extract primary tarball: %w", err)
	}
	if companionPath != "" {
		if err := extractTarGzTo(companionPath, filepath.Join(tmpDir, "wrapper")); err != nil {
			cleanup()
			return nil, fmt.Errorf("extract companion tarball: %w", err)
		}
	}
	return &PreparedArtifact{
		ScanPath: tmpDir,
		Cleanup:  cleanup,
	}, nil
}

func extractTarGzTo(tarPath, destDir string) error {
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

	if err := os.MkdirAll(destDir, 0755); err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	cleanRoot := filepath.Clean(destDir) + string(os.PathSeparator)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "package/")
		rel = strings.TrimPrefix(rel, "./")
		if rel == "" || rel == "." {
			continue
		}
		dest := filepath.Join(destDir, filepath.FromSlash(rel))
		if !strings.HasPrefix(filepath.Clean(dest), cleanRoot) {
			continue // tar-slip guard
		}
		if hdr.Typeflag == tar.TypeDir {
			_ = os.MkdirAll(dest, 0755)
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			return err
		}
		mode := os.FileMode(hdr.Mode) & 0777
		if mode == 0 {
			mode = 0644
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, tr); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
	}
	return nil
}

func unpackZip(zipPath string) (*PreparedArtifact, error) {
	tmpDir, err := os.MkdirTemp("", "tagmark-watch-zip-*")
	if err != nil {
		return nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }

	// On macOS, `ditto -xk` preserves symlinks, bundles, and resource forks accurately;
	// fallback to pure Go archive/zip elsewhere.
	if runtime.GOOS == "darwin" {
		if err := exec.Command("ditto", "-xk", zipPath, tmpDir).Run(); err == nil {
			return &PreparedArtifact{
				ScanPath: findAppOrRoot(tmpDir),
				Cleanup:  cleanup,
			}, nil
		}
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	for _, f := range zr.File {
		dest := filepath.Join(tmpDir, f.Name)
		if !strings.HasPrefix(filepath.Clean(dest), filepath.Clean(tmpDir)+string(os.PathSeparator)) {
			continue // zip-slip guard
		}
		if f.FileInfo().IsDir() {
			_ = os.MkdirAll(dest, 0755)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(dest), 0755)
		rc, err := f.Open()
		if err != nil {
			continue
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, f.Mode())
		if err != nil {
			rc.Close()
			continue
		}
		_, _ = io.Copy(out, rc)
		out.Close()
		rc.Close()
	}

	return &PreparedArtifact{
		ScanPath: findAppOrRoot(tmpDir),
		Cleanup:  cleanup,
	}, nil
}

func mountOrExtractDMG(dmgPath string) (*PreparedArtifact, error) {
	tmpDir, err := os.MkdirTemp("", "tagmark-watch-dmg-*")
	if err != nil {
		return nil, err
	}

	if runtime.GOOS == "darwin" {
		cmd := exec.Command("hdiutil", "attach", "-nobrowse", "-readonly", "-quiet", "-mountpoint", tmpDir, dmgPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, fmt.Errorf("hdiutil attach failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		cleanup := func() {
			_ = exec.Command("hdiutil", "detach", "-quiet", "-force", tmpDir).Run()
			_ = os.RemoveAll(tmpDir)
		}
		return &PreparedArtifact{
			ScanPath: findAppOrRoot(tmpDir),
			Cleanup:  cleanup,
		}, nil
	}

	// Linux CI fallback via 7z if available
	if _, err := exec.LookPath("7z"); err == nil {
		cmd := exec.Command("7z", "x", "-y", "-o"+tmpDir, dmgPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, fmt.Errorf("7z extract dmg failed: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return &PreparedArtifact{
			ScanPath: findAppOrRoot(tmpDir),
			Cleanup:  func() { _ = os.RemoveAll(tmpDir) },
		}, nil
	}

	_ = os.RemoveAll(tmpDir)
	return nil, fmt.Errorf("cannot unpack .dmg on %s without hdiutil or 7z", runtime.GOOS)
}

func findAppOrRoot(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return dir
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasSuffix(e.Name(), ".app") {
			return filepath.Join(dir, e.Name())
		}
	}
	// Check one level deeper (some DMGs/zips wrap in a folder)
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		sub, err := os.ReadDir(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		for _, se := range sub {
			if se.IsDir() && strings.HasSuffix(se.Name(), ".app") {
				return filepath.Join(dir, e.Name(), se.Name())
			}
		}
	}
	return dir
}
