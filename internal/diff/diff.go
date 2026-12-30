package diff

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

// Matches Vite/Webpack content hashes before extensions, e.g. "docx_edit_bg-D7N4HOOt.wasm" or "c20849376-Du5pRr7Y.wasm" or "foo.7f3a9b1c.wasm"
var contentHashRe = regexp.MustCompile(`([-._])[A-Za-z0-9_-]{6,16}(\.[a-z0-9]+)$`)

func normalizedAssetKey(p, kind string) string {
	// Treat app.asar:: and app.asar.unpacked/ as equivalent so moving an asset from
	// packed to unpacked (or vice versa) pairs as modified instead of a brand-new binary.
	canon := strings.ReplaceAll(p, ".asar.unpacked/", ".asar::")
	dir, base := path.Split(canon)
	norm := contentHashRe.ReplaceAllString(base, "$1<hash>$2")
	return kind + "|" + dir + norm
}

var sensitiveEntitlementSubstrings = []string{
	"personal-information",
	"automation.apple-events",
	"device.camera",
	"device.audio-input",
	"device.microphone",
	"device.usb",
	"device.bluetooth",
	"input-monitoring",
	"screen-capture",
	"accessibility",
	"cs.disable-library-validation",
	"cs.allow-dyld-environment-variables",
	"temporary-exception",
}

// Compare diffs two snapshots (from -> to) and produces a severity-scored DiffReport.
func Compare(from, to *model.Snapshot) *model.DiffReport {
	target := to.Target
	if target == "" {
		target = from.Target
	}

	rep := &model.DiffReport{
		Target:              target,
		FromVersion:         from.Version,
		ToVersion:           to.Version,
		GeneratedAt:         time.Now().UTC(),
		RiskLevel:           model.SeverityInfo,
		AddedEntitlements:   make(map[string]string),
		RemovedEntitlements: make(map[string]string),
		AddedPrivacyKeys:    make(map[string]string),
		RemovedPrivacyKeys:  make(map[string]string),
	}

	// 1. Entitlements diff
	for k, v := range to.Entitlements {
		if oldV, ok := from.Entitlements[k]; !ok || oldV != v {
			rep.AddedEntitlements[k] = v
			sev := model.SeverityMedium
			if isSensitiveEntitlement(k) {
				sev = model.SeverityCritical
			}
			rep.Findings = append(rep.Findings, model.Finding{
				Severity: sev,
				Category: "entitlements",
				Title:    fmt.Sprintf("Added/changed macOS entitlement: %s", k),
				Detail:   fmt.Sprintf("value=%s", v),
			})
		}
	}
	for k, v := range from.Entitlements {
		if _, ok := to.Entitlements[k]; !ok {
			rep.RemovedEntitlements[k] = v
		}
	}

	// 2. Info.plist privacy usage descriptions diff
	for k, v := range to.PrivacyKeys {
		if _, ok := from.PrivacyKeys[k]; !ok {
			rep.AddedPrivacyKeys[k] = v
			rep.Findings = append(rep.Findings, model.Finding{
				Severity: model.SeverityCritical,
				Category: "privacy_permissions",
				Title:    fmt.Sprintf("Added macOS privacy permission request: %s", k),
				Detail:   v,
			})
		}
	}
	for k, v := range from.PrivacyKeys {
		if _, ok := to.PrivacyKeys[k]; !ok {
			rep.RemovedPrivacyKeys[k] = v
		}
	}

	// 3. URL schemes diff
	addedSchemes, _ := diffStringSets(from.URLSchemes, to.URLSchemes)
	rep.AddedURLSchemes = addedSchemes
	for _, s := range addedSchemes {
		rep.Findings = append(rep.Findings, model.Finding{
			Severity: model.SeverityMedium,
			Category: "url_schemes",
			Title:    fmt.Sprintf("Added custom URL scheme: %s://", s),
		})
	}

	// 4. Files / binaries / opaque payloads diff (with Vite/Webpack content-hash pairing)
	oldFiles := make(map[string]model.FileEntry, len(from.Files))
	for _, f := range from.Files {
		oldFiles[f.Path] = f
	}
	newFiles := make(map[string]model.FileEntry, len(to.Files))
	for _, f := range to.Files {
		newFiles[f.Path] = f
	}

	// Pre-index removed files by normalized content-hash key so rebuilt Vite/Webpack
	// chunks (e.g. foo-OLDHASH.wasm -> foo-NEWHASH.wasm) pair as modified instead of new!
	removedByNorm := make(map[string][]model.FileEntry)
	for _, of := range from.Files {
		if _, exists := newFiles[of.Path]; !exists {
			if nk := normalizedAssetKey(of.Path, of.Kind); nk != "" {
				removedByNorm[nk] = append(removedByNorm[nk], of)
			}
		}
	}
	pairedOld := make(map[string]bool)
	// Track added .wasm files by directory so bulk grammar/asset bundles collapse into 1 clean finding
	addedWasmByDir := make(map[string][]model.FileEntry)

	for _, nf := range to.Files {
		of, exists := oldFiles[nf.Path]
		if !exists {
			// Check if this is just a content-hashed rebuild of a removed file
			if nk := normalizedAssetKey(nf.Path, nf.Kind); nk != "" && len(removedByNorm[nk]) > 0 {
				of = removedByNorm[nk][0]
				removedByNorm[nk] = removedByNorm[nk][1:]
				pairedOld[of.Path] = true
				rep.ModifiedFiles = append(rep.ModifiedFiles, model.FileDiff{
					Path:       of.Path + " -> " + path.Base(nf.Path),
					Kind:       nf.Kind,
					OldSize:    of.Size,
					NewSize:    nf.Size,
					OldEntropy: of.Entropy,
					NewEntropy: nf.Entropy,
					OldSHA256:  of.SHA256,
					NewSHA256:  nf.SHA256,
				})
				if nf.HighEntropy && !of.HighEntropy {
					rep.Findings = append(rep.Findings, model.Finding{
						Severity: model.SeverityCritical,
						Category: "opaque_payload",
						Title:    fmt.Sprintf("Rebuilt asset became high-entropy/encrypted: %s", nf.Path),
						Detail:   fmt.Sprintf("entropy %.3f -> %.3f", of.Entropy, nf.Entropy),
						Path:     nf.Path,
					})
				}
				continue
			}

			rep.AddedFiles = append(rep.AddedFiles, nf)
			switch {
			case nf.HighEntropy:
				rep.Findings = append(rep.Findings, model.Finding{
					Severity: model.SeverityCritical,
					Category: "opaque_payload",
					Title:    fmt.Sprintf("New high-entropy/encrypted binary added: %s", nf.Path),
					Detail:   fmt.Sprintf("kind=%s size=%s entropy=%.3f", nf.Kind, humanBytes(nf.Size), nf.Entropy),
					Path:     nf.Path,
				})
			case nf.Kind == "opaque_bin":
				rep.Findings = append(rep.Findings, model.Finding{
					Severity: model.SeverityMedium,
					Category: "binary_asset",
					Title:    fmt.Sprintf("New binary data file added: %s", nf.Path),
					Detail:   fmt.Sprintf("kind=%s size=%s entropy=%.3f", nf.Kind, humanBytes(nf.Size), nf.Entropy),
					Path:     nf.Path,
				})
			case nf.Kind == "wasm":
				dir := path.Dir(nf.Path)
				addedWasmByDir[dir] = append(addedWasmByDir[dir], nf)
			case nf.Kind == "macho" || nf.Kind == "elf" || nf.Kind == "pe" || nf.Kind == "node_addon" || nf.Kind == "dylib":
				rep.Findings = append(rep.Findings, model.Finding{
					Severity: model.SeverityHigh,
					Category: "native_binary",
					Title:    fmt.Sprintf("New native binary/module added: %s", nf.Path),
					Detail:   fmt.Sprintf("kind=%s size=%s entropy=%.3f", nf.Kind, humanBytes(nf.Size), nf.Entropy),
					Path:     nf.Path,
				})
			}
		} else if of.SHA256 != nf.SHA256 {
			rep.ModifiedFiles = append(rep.ModifiedFiles, model.FileDiff{
				Path:       nf.Path,
				Kind:       nf.Kind,
				OldSize:    of.Size,
				NewSize:    nf.Size,
				OldEntropy: of.Entropy,
				NewEntropy: nf.Entropy,
				OldSHA256:  of.SHA256,
				NewSHA256:  nf.SHA256,
			})
			if nf.HighEntropy && !of.HighEntropy {
				rep.Findings = append(rep.Findings, model.Finding{
					Severity: model.SeverityCritical,
					Category: "opaque_payload",
					Title:    fmt.Sprintf("Existing file became high-entropy/encrypted: %s", nf.Path),
					Detail:   fmt.Sprintf("entropy %.3f -> %.3f", of.Entropy, nf.Entropy),
					Path:     nf.Path,
				})
			}
		}
	}

	// Emit individual CRITICAL findings for 1-3 standalone new Wasm modules,
	// or a single grouped HIGH finding when >3 Wasm chunks land in the same asset directory.
	for dir, entries := range addedWasmByDir {
		if len(entries) <= 3 {
			for _, nf := range entries {
				rep.Findings = append(rep.Findings, model.Finding{
					Severity: model.SeverityCritical,
					Category: "wasm_module",
					Title:    fmt.Sprintf("New WebAssembly module added: %s", nf.Path),
					Detail:   fmt.Sprintf("size=%s entropy=%.3f", humanBytes(nf.Size), nf.Entropy),
					Path:     nf.Path,
				})
			}
		} else {
			var totalSz int64
			samples := make([]string, 0, 3)
			for i, nf := range entries {
				totalSz += nf.Size
				if i < 3 {
					samples = append(samples, path.Base(nf.Path))
				}
			}
			rep.Findings = append(rep.Findings, model.Finding{
				Severity: model.SeverityHigh,
				Category: "wasm_module",
				Title:    fmt.Sprintf("%d new WebAssembly modules added in %s/", len(entries), dir),
				Detail:   fmt.Sprintf("total=%s; e.g. %s", humanBytes(totalSz), strings.Join(samples, ", ")),
				Path:     dir,
			})
		}
	}
	for _, of := range from.Files {
		if _, exists := newFiles[of.Path]; !exists && !pairedOld[of.Path] {
			rep.RemovedFiles = append(rep.RemovedFiles, of)
		}
	}

	// 5. Network surface diff (domains + API endpoints)
	rep.AddedDomains, rep.RemovedDomains = diffStringSets(from.Domains, to.Domains)
	for _, d := range rep.AddedDomains {
		sev := model.SeverityMedium
		if isTelemetryDomain(d) {
			sev = model.SeverityHigh
		}
		rep.Findings = append(rep.Findings, model.Finding{
			Severity: sev,
			Category: "network_domain",
			Title:    fmt.Sprintf("New external domain referenced: %s", d),
		})
	}

	rep.AddedEndpoints, rep.RemovedEndpoints = diffStringSets(from.Endpoints, to.Endpoints)
	for _, ep := range rep.AddedEndpoints {
		sev := model.SeverityMedium
		if isSensitiveEndpoint(ep) {
			sev = model.SeverityHigh
		}
		rep.Findings = append(rep.Findings, model.Finding{
			Severity: sev,
			Category: "api_endpoint",
			Title:    fmt.Sprintf("New API/telemetry endpoint path: %s", ep),
		})
	}

	// 6. Recon / fingerprinting signals diff
	oldRecon := make(map[string]model.ReconSignal, len(from.ReconSignals))
	for _, r := range from.ReconSignals {
		oldRecon[r.Category+"|"+r.Signal] = r
	}
	newRecon := make(map[string]model.ReconSignal, len(to.ReconSignals))
	for _, r := range to.ReconSignals {
		newRecon[r.Category+"|"+r.Signal] = r
	}
	for k, r := range newRecon {
		if _, ok := oldRecon[k]; !ok {
			rep.AddedRecon = append(rep.AddedRecon, r)
			sev := model.SeverityHigh
			if r.Category == "input_monitoring" || r.Category == "dynamic_loader" {
				sev = model.SeverityCritical
			}
			rep.Findings = append(rep.Findings, model.Finding{
				Severity: sev,
				Category: "host_recon",
				Title:    fmt.Sprintf("New %s indicator: %s", r.Category, r.Signal),
				Detail:   "files: " + strings.Join(r.Files, ", "),
			})
		}
	}
	for k, r := range oldRecon {
		if _, ok := newRecon[k]; !ok {
			rep.RemovedRecon = append(rep.RemovedRecon, r)
		}
	}

	// Sort findings by severity desc, then category, then title
	sort.Slice(rep.Findings, func(i, j int) bool {
		ri, rj := severityRank(rep.Findings[i].Severity), severityRank(rep.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if rep.Findings[i].Category != rep.Findings[j].Category {
			return rep.Findings[i].Category < rep.Findings[j].Category
		}
		return rep.Findings[i].Title < rep.Findings[j].Title
	})

	for _, f := range rep.Findings {
		switch f.Severity {
		case model.SeverityCritical:
			rep.Summary.Critical++
		case model.SeverityHigh:
			rep.Summary.High++
		case model.SeverityMedium:
			rep.Summary.Medium++
		case model.SeverityLow:
			rep.Summary.Low++
		default:
			rep.Summary.Info++
		}
		if severityRank(f.Severity) > severityRank(rep.RiskLevel) {
			rep.RiskLevel = f.Severity
		}
	}

	if len(rep.AddedEntitlements) == 0 {
		rep.AddedEntitlements = nil
	}
	if len(rep.RemovedEntitlements) == 0 {
		rep.RemovedEntitlements = nil
	}
	if len(rep.AddedPrivacyKeys) == 0 {
		rep.AddedPrivacyKeys = nil
	}
	if len(rep.RemovedPrivacyKeys) == 0 {
		rep.RemovedPrivacyKeys = nil
	}
	return rep
}

func diffStringSets(oldSlice, newSlice []string) (added, removed []string) {
	oldSet := make(map[string]struct{}, len(oldSlice))
	for _, s := range oldSlice {
		oldSet[s] = struct{}{}
	}
	newSet := make(map[string]struct{}, len(newSlice))
	for _, s := range newSlice {
		newSet[s] = struct{}{}
	}
	for s := range newSet {
		if _, ok := oldSet[s]; !ok {
			added = append(added, s)
		}
	}
	for s := range oldSet {
		if _, ok := newSet[s]; !ok {
			removed = append(removed, s)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func isSensitiveEntitlement(key string) bool {
	lower := strings.ToLower(key)
	for _, sub := range sensitiveEntitlementSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func isTelemetryDomain(domain string) bool {
	for _, kw := range []string{"telemetry", "metrics", "statsig", "posthog", "sentry", "datadog", "segment", "amplitude", "mixpanel", "launchdarkly", "honeycomb", "bugsnag", "rollbar", "analytics"} {
		if strings.Contains(domain, kw) {
			return true
		}
	}
	return false
}

func isSensitiveEndpoint(ep string) bool {
	lower := strings.ToLower(ep)
	for _, kw := range []string{"device_check", "telemetry", "attest", "fingerprint", "event_logging", "metrics", "tengu_"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func severityRank(s model.Severity) int {
	switch s {
	case model.SeverityCritical:
		return 5
	case model.SeverityHigh:
		return 4
	case model.SeverityMedium:
		return 3
	case model.SeverityLow:
		return 2
	default:
		return 1
	}
}

func humanBytes(n int64) string {
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%d B", n)
	}
}
