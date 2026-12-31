package diff

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark-watch/internal/analyze"
	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

// Matches Vite/Webpack content hashes before extensions, e.g. "docx_edit_bg-D7N4HOOt.wasm"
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

// CompatibleForDiff verifies two snapshots share compatible packaging, distribution
// channel, and architecture so cross-channel artifacts (e.g. local .app vs npm .tgz)
// never produce misleading diffs.
func CompatibleForDiff(from, to *model.Snapshot) (bool, string) {
	if from == nil || to == nil {
		return false, "missing snapshot"
	}
	if from.Kind != "" && to.Kind != "" && from.Kind != to.Kind {
		return false, fmt.Sprintf("packaging format changed (%s -> %s)", from.Kind, to.Kind)
	}
	if from.SourceType != "" && to.SourceType != "" && from.SourceType != to.SourceType {
		return false, fmt.Sprintf("distribution channel changed (%s -> %s)", from.SourceType, to.SourceType)
	}
	if from.Arch != "" && to.Arch != "" && from.Arch != to.Arch {
		return false, fmt.Sprintf("architecture changed (%s -> %s)", from.Arch, to.Arch)
	}
	// Different detection rules see different things in identical files, so a diff across
	// analyzer versions would report our rule changes as vendor changes.
	if from.AnalyzerVersion != "" && to.AnalyzerVersion != "" && from.AnalyzerVersion != to.AnalyzerVersion {
		return false, fmt.Sprintf("analyzer changed (%s -> %s); rescan the older snapshot to compare", from.AnalyzerVersion, to.AnalyzerVersion)
	}
	return true, ""
}

// Compare diffs two snapshots (from -> to) and produces a severity- and confidence-scored DiffReport.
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
		Retrospective:       to.Retrospective,
		RiskLevel:           model.SeverityInfo,
		ScanStatus:          model.ScanStatusComplete,
		AddedEntitlements:   make(map[string]string),
		RemovedEntitlements: make(map[string]string),
		AddedPrivacyKeys:    make(map[string]string),
		RemovedPrivacyKeys:  make(map[string]string),
	}
	if to.Provenance != nil && !to.Provenance.PublishedAt.IsZero() {
		rep.PublishedAt = to.Provenance.PublishedAt
	}
	rep.FrameworkMigration = detectFrameworkMigration(from, to)

	// Propagate incomplete or failed scan statuses so failed scans never masquerade as clean updates
	propagateScanStatus(rep, "baseline ("+from.Version+")", from)
	propagateScanStatus(rep, "release ("+to.Version+")", to)

	// Guard against cross-channel / cross-packaging comparisons
	if ok, reason := CompatibleForDiff(from, to); !ok {
		rep.BaselineReset = true
		rep.BaselineResetReason = reason
		rep.ScanStatus = model.ScanStatusPartial
		rep.ScanWarnings = append(rep.ScanWarnings, "Skipped diff and established fresh baseline: "+reason)
		return rep
	}

	// 0. Artifact provenance & code-signing integrity checks
	// Compare clean upstream versions (independent of any #rN or +replaced suffix) so
	// repeated same-version replacements (1st, 2nd, Nth) are ALWAYS caught as CRITICAL.
	baseFromVer := canonicalUpstreamVersion(from)
	baseToVer := canonicalUpstreamVersion(to)
	if from.Provenance != nil && to.Provenance != nil &&
		from.Provenance.ArtifactSHA256 != "" && to.Provenance.ArtifactSHA256 != "" &&
		from.Provenance.ArtifactSHA256 != to.Provenance.ArtifactSHA256 &&
		baseFromVer != "" && baseFromVer == baseToVer {
		rep.ArtifactReplaced = true
		revDetail := fmt.Sprintf("artifact SHA-256 changed: %s -> %s", shortSHA(from.Provenance.ArtifactSHA256), shortSHA(to.Provenance.ArtifactSHA256))
		if to.ArtifactRevision > 1 {
			revDetail = fmt.Sprintf("revision #%d -> #%d; %s", maxInt(from.ArtifactRevision, 1), to.ArtifactRevision, revDetail)
		}
		rep.Findings = append(rep.Findings, model.Finding{
			Severity:   model.SeverityCritical,
			Confidence: model.ConfidenceHigh,
			Category:   "artifact_replaced",
			Title:      fmt.Sprintf("Same-version upstream artifact silently replaced for v%s", baseFromVer),
			Detail:     revDetail,
			Evidence: &model.FindingEvidence{
				Location:      to.Provenance.DownloadURL,
				EvidenceType:  "Upstream archive SHA-256 mismatch under identical version tag",
				RuntimeStatus: "Verified on downloaded artifact",
			},
		})
	}
	if from.Signing != nil && to.Signing != nil && from.Signing.TeamID != "" && to.Signing.TeamID != "" && from.Signing.TeamID != to.Signing.TeamID {
		rep.Findings = append(rep.Findings, model.Finding{
			Severity:   model.SeverityCritical,
			Confidence: model.ConfidenceHigh,
			Category:   "signing_changed",
			Title:      fmt.Sprintf("macOS signing Team ID changed: %s -> %s", from.Signing.TeamID, to.Signing.TeamID),
			Detail:     fmt.Sprintf("authority: %s -> %s", from.Signing.Authority, to.Signing.Authority),
			Evidence: &model.FindingEvidence{
				Location:      "Mach-O code signature",
				EvidenceType:  "codesign TeamIdentifier comparison",
				RuntimeStatus: "Enforced by macOS Gatekeeper",
			},
		})
	}
	if to.Signing != nil && to.Signing.SignatureValid != nil && !*to.Signing.SignatureValid {
		rep.Findings = append(rep.Findings, model.Finding{
			Severity:   model.SeverityCritical,
			Confidence: model.ConfidenceHigh,
			Category:   "signing_invalid",
			Title:      "macOS code signature verification failed",
			Detail:     to.Signing.VerifyDetail,
			Evidence: &model.FindingEvidence{
				Location:      "App bundle code signature",
				EvidenceType:  "codesign --verify --strict",
				RuntimeStatus: "Verified on unpacked bundle",
			},
		})
	}

	// 1. Entitlements diff (properly distinguishes permission additions vs reductions)
	for k, v := range to.Entitlements {
		oldV, existed := from.Entitlements[k]
		if existed && oldV == v {
			continue
		}
		// Permission explicitly disabled (true -> false) or added as false = permission reduced/inactive
		if strings.EqualFold(v, "false") {
			if existed && strings.EqualFold(oldV, "true") {
				rep.RemovedEntitlements[k] = oldV
				rep.Findings = append(rep.Findings, model.Finding{
					Severity:   model.SeverityInfo,
					Confidence: model.ConfidenceHigh,
					Category:   "entitlements_reduced",
					Title:      fmt.Sprintf("macOS entitlement disabled (permission reduced): %s", k),
					Detail:     fmt.Sprintf("%s -> %s", oldV, v),
					Evidence: &model.FindingEvidence{
						Location:      "Mach-O LC_CODE_SIGNATURE",
						EvidenceType:  "Embedded code-signing entitlement",
						RuntimeStatus: "Enforced by macOS",
					},
				})
			}
			continue
		}

		rep.AddedEntitlements[k] = v
		sev := model.SeverityMedium
		if isSensitiveEntitlement(k) {
			sev = model.SeverityCritical
		}
		detail := fmt.Sprintf("value=%s", v)
		if existed {
			detail = fmt.Sprintf("%s -> %s", oldV, v)
		}
		rep.Findings = append(rep.Findings, model.Finding{
			Severity:   sev,
			Confidence: model.ConfidenceHigh,
			Category:   "entitlements",
			Title:      fmt.Sprintf("Added/enabled macOS entitlement: %s", k),
			Detail:     detail,
			Evidence: &model.FindingEvidence{
				Location:      "Mach-O LC_CODE_SIGNATURE",
				EvidenceType:  "Embedded code-signing entitlement",
				RuntimeStatus: "Enforced by macOS",
			},
		})
	}
	for k, v := range from.Entitlements {
		if _, ok := to.Entitlements[k]; !ok {
			rep.RemovedEntitlements[k] = v
			rep.Findings = append(rep.Findings, model.Finding{
				Severity:   model.SeverityInfo,
				Confidence: model.ConfidenceHigh,
				Category:   "entitlements_reduced",
				Title:      fmt.Sprintf("macOS entitlement removed: %s", k),
				Detail:     fmt.Sprintf("previous=%s", v),
				Evidence: &model.FindingEvidence{
					Location:      "Mach-O LC_CODE_SIGNATURE",
					EvidenceType:  "Embedded code-signing entitlement",
					RuntimeStatus: "Enforced by macOS",
				},
			})
		}
	}

	// 2. Info.plist privacy usage descriptions diff
	for k, v := range to.PrivacyKeys {
		if _, ok := from.PrivacyKeys[k]; !ok {
			rep.AddedPrivacyKeys[k] = v
			sev := model.SeverityMedium
			if isSensitivePrivacyKey(k) {
				sev = model.SeverityCritical
			}
			rep.Findings = append(rep.Findings, model.Finding{
				Severity:   sev,
				Confidence: model.ConfidenceHigh,
				Category:   "privacy_permissions",
				Title:      fmt.Sprintf("Added macOS privacy permission request: %s", k),
				Detail:     v,
				Evidence: &model.FindingEvidence{
					Location:      "Contents/Info.plist",
					EvidenceType:  "Info.plist TCC usage description",
					RuntimeStatus: "Requires user prompt on macOS",
				},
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
			Severity:   model.SeverityMedium,
			Confidence: model.ConfidenceHigh,
			Category:   "url_schemes",
			Title:      fmt.Sprintf("Added custom URL scheme: %s://", s),
			Evidence: &model.FindingEvidence{
				Location:      "Contents/Info.plist",
				EvidenceType:  "CFBundleURLSchemes registration",
				RuntimeStatus: "Registered with OS on install",
			},
		})
	}

	// 4. Files / binaries / opaque payloads diff (with Vite/Webpack content-hash & ASAR move pairing)
	oldFiles := make(map[string]model.FileEntry, len(from.Files))
	for _, f := range from.Files {
		oldFiles[f.Path] = f
	}
	newFiles := make(map[string]model.FileEntry, len(to.Files))
	for _, f := range to.Files {
		newFiles[f.Path] = f
	}

	removedByNorm := make(map[string][]model.FileEntry)
	for _, of := range from.Files {
		if _, exists := newFiles[of.Path]; !exists {
			if nk := normalizedAssetKey(of.Path, of.Kind); nk != "" {
				removedByNorm[nk] = append(removedByNorm[nk], of)
			}
		}
	}
	pairedOld := make(map[string]bool)
	addedWasmByDir := make(map[string][]model.FileEntry)
	addedDataByDir := make(map[string][]model.FileEntry)

	for _, nf := range to.Files {
		of, exists := oldFiles[nf.Path]
		if !exists {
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
						Severity:   model.SeverityCritical,
						Confidence: model.ConfidenceHigh,
						Category:   "opaque_payload",
						Title:      fmt.Sprintf("Rebuilt asset became high-entropy/encrypted: %s", nf.Path),
						Detail:     fmt.Sprintf("entropy %.3f -> %.3f", of.Entropy, nf.Entropy),
						Path:       nf.Path,
						Evidence: &model.FindingEvidence{
							Location:      nf.Path,
							EvidenceType:  "Shannon entropy & magic-byte analysis",
							RuntimeStatus: "Unverified (static analysis)",
						},
					})
				}
				continue
			}

			rep.AddedFiles = append(rep.AddedFiles, nf)
			switch {
			case nf.HighEntropy:
				if isLikelyResourcePack(nf.Path) {
					rep.Findings = append(rep.Findings, model.Finding{
						Severity:   model.SeverityHigh,
						Confidence: model.ConfidenceMedium,
						Category:   "opaque_payload",
						Title:      fmt.Sprintf("Investigate unknown high-entropy asset: %s", nf.Path),
						Detail:     fmt.Sprintf("kind=%s size=%s entropy=%.3f", nf.Kind, humanBytes(nf.Size), nf.Entropy),
						Path:       nf.Path,
						Evidence: &model.FindingEvidence{
							Location:      nf.Path,
							EvidenceType:  "Shannon entropy & magic-byte analysis (unrecognized pack format)",
							RuntimeStatus: "Unverified (static analysis)",
						},
					})
				} else {
					rep.Findings = append(rep.Findings, model.Finding{
						Severity:   model.SeverityCritical,
						Confidence: model.ConfidenceHigh,
						Category:   "opaque_payload",
						Title:      fmt.Sprintf("New high-entropy/encrypted binary added: %s", nf.Path),
						Detail:     fmt.Sprintf("kind=%s size=%s entropy=%.3f", nf.Kind, humanBytes(nf.Size), nf.Entropy),
						Path:       nf.Path,
						Evidence: &model.FindingEvidence{
							Location:      nf.Path,
							EvidenceType:  "Shannon entropy & magic-byte analysis",
							RuntimeStatus: "Unverified (static analysis)",
						},
					})
				}
			case nf.Kind == "opaque_bin":
				dir := path.Dir(nf.Path)
				addedDataByDir[dir] = append(addedDataByDir[dir], nf)
			case nf.Kind == "wasm":
				dir := path.Dir(nf.Path)
				addedWasmByDir[dir] = append(addedWasmByDir[dir], nf)
			case nf.Kind == "macho" || nf.Kind == "elf" || nf.Kind == "pe" || nf.Kind == "node_addon" || nf.Kind == "dylib":
				rep.Findings = append(rep.Findings, model.Finding{
					Severity:   model.SeverityHigh,
					Confidence: model.ConfidenceHigh,
					Category:   "native_binary",
					Title:      fmt.Sprintf("New native binary/module added: %s", nf.Path),
					Detail:     fmt.Sprintf("kind=%s size=%s entropy=%.3f", nf.Kind, humanBytes(nf.Size), nf.Entropy),
					Path:       nf.Path,
					Evidence: &model.FindingEvidence{
						Location:      nf.Path,
						EvidenceType:  "Executable binary magic-byte detection",
						RuntimeStatus: "Unverified (static analysis)",
					},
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
					Severity:   model.SeverityCritical,
					Confidence: model.ConfidenceHigh,
					Category:   "opaque_payload",
					Title:      fmt.Sprintf("Existing file became high-entropy/encrypted: %s", nf.Path),
					Detail:     fmt.Sprintf("entropy %.3f -> %.3f", of.Entropy, nf.Entropy),
					Path:       nf.Path,
					Evidence: &model.FindingEvidence{
						Location:      nf.Path,
						EvidenceType:  "Shannon entropy delta",
						RuntimeStatus: "Unverified (static analysis)",
					},
				})
			} else if nf.HighEntropy && nf.Kind == "opaque_bin" && !isLikelyResourcePack(nf.Path) {
				rep.Findings = append(rep.Findings, model.Finding{
					Severity:   model.SeverityHigh,
					Confidence: model.ConfidenceHigh,
					Category:   "opaque_payload",
					Title:      fmt.Sprintf("Modified high-entropy/encrypted binary: %s", nf.Path),
					Detail:     fmt.Sprintf("size %s -> %s, entropy %.3f -> %.3f", humanBytes(of.Size), humanBytes(nf.Size), of.Entropy, nf.Entropy),
					Path:       nf.Path,
					Evidence: &model.FindingEvidence{
						Location:      nf.Path,
						EvidenceType:  "SHA-256 & Shannon entropy comparison",
						RuntimeStatus: "Unverified (static analysis)",
					},
				})
			}
		}
	}

	// Group bulk low-entropy binary data additions in the same directory so plugin/catalog
	// packs don't flood the findings list.
	for dir, entries := range addedDataByDir {
		if len(entries) <= 3 {
			for _, nf := range entries {
				rep.Findings = append(rep.Findings, model.Finding{
					Severity:   model.SeverityMedium,
					Confidence: model.ConfidenceHigh,
					Category:   "binary_asset",
					Title:      fmt.Sprintf("New binary data file added: %s", nf.Path),
					Detail:     fmt.Sprintf("kind=%s size=%s entropy=%.3f", nf.Kind, humanBytes(nf.Size), nf.Entropy),
					Path:       nf.Path,
					Evidence: &model.FindingEvidence{
						Location:      nf.Path,
						EvidenceType:  "File manifest inventory",
						RuntimeStatus: "Unverified (static analysis)",
					},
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
				Severity:   model.SeverityMedium,
				Confidence: model.ConfidenceHigh,
				Category:   "binary_asset",
				Title:      fmt.Sprintf("%d new binary data files added in %s/", len(entries), dir),
				Detail:     fmt.Sprintf("total=%s; e.g. %s", humanBytes(totalSz), strings.Join(samples, ", ")),
				Path:       dir,
				Evidence: &model.FindingEvidence{
					Location:      dir + "/",
					EvidenceType:  "File manifest inventory",
					RuntimeStatus: "Unverified (static analysis)",
				},
			})
		}
	}

	// Score new Wasm modules consistently as HIGH (high confidence), grouped cleanly when bulk-added
	// in the same directory so syntax/document bundles don't flood the report.
	for dir, entries := range addedWasmByDir {
		if len(entries) <= 3 {
			for _, nf := range entries {
				rep.Findings = append(rep.Findings, model.Finding{
					Severity:   model.SeverityHigh,
					Confidence: model.ConfidenceHigh,
					Category:   "wasm_module",
					Title:      fmt.Sprintf("New WebAssembly module added: %s", nf.Path),
					Detail:     fmt.Sprintf("size=%s entropy=%.3f", humanBytes(nf.Size), nf.Entropy),
					Path:       nf.Path,
					Evidence: &model.FindingEvidence{
						Location:      nf.Path,
						EvidenceType:  "WebAssembly binary header (\\0asm)",
						RuntimeStatus: "Unverified (static analysis)",
					},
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
				Severity:   model.SeverityHigh,
				Confidence: model.ConfidenceHigh,
				Category:   "wasm_module",
				Title:      fmt.Sprintf("%d new WebAssembly modules added in %s/", len(entries), dir),
				Detail:     fmt.Sprintf("total=%s; e.g. %s", humanBytes(totalSz), strings.Join(samples, ", ")),
				Path:       dir,
				Evidence: &model.FindingEvidence{
					Location:      dir + "/",
					EvidenceType:  "WebAssembly binary headers (\\0asm)",
					RuntimeStatus: "Unverified (static analysis)",
				},
			})
		}
	}
	for _, of := range from.Files {
		if _, exists := newFiles[of.Path]; !exists && !pairedOld[of.Path] {
			rep.RemovedFiles = append(rep.RemovedFiles, of)
		}
	}

	// 5. Network surface diff (domains + cleaned API endpoints)
	rep.AddedDomains, rep.RemovedDomains = diffStringSets(filterInterestingDomains(from.Domains), filterInterestingDomains(to.Domains))
	for _, d := range rep.AddedDomains {
		sev := model.SeverityMedium
		if isTelemetryDomain(d) {
			sev = model.SeverityHigh
		}
		rep.Findings = append(rep.Findings, model.Finding{
			Severity:   sev,
			Confidence: model.ConfidenceMedium,
			Category:   "network_domain",
			Title:      fmt.Sprintf("New external domain referenced: %s", d),
			Evidence: &model.FindingEvidence{
				EvidenceType:  "Static URL string extraction",
				RuntimeStatus: "Unverified (static analysis)",
			},
		})
	}

	oldCleanEPs := filterCleanEndpoints(from.Endpoints)
	newCleanEPs := filterCleanEndpoints(to.Endpoints)
	rep.AddedEndpoints, rep.RemovedEndpoints = diffStringSets(oldCleanEPs, newCleanEPs)
	for _, ep := range rep.AddedEndpoints {
		// A bare prefix is not a new surface when the older build already called paths under it.
		if hasPathBeneath(oldCleanEPs, ep) {
			continue
		}
		sev := model.SeverityMedium
		if isSensitiveEndpoint(ep) {
			sev = model.SeverityHigh
		}
		rep.Findings = append(rep.Findings, model.Finding{
			Severity:   sev,
			Confidence: model.ConfidenceMedium,
			Category:   "api_endpoint",
			Title:      fmt.Sprintf("New API/telemetry endpoint path: %s", ep),
			Evidence: &model.FindingEvidence{
				EvidenceType:  "Static path string extraction",
				RuntimeStatus: "Unverified (static analysis)",
			},
		})
	}

	// 6. Recon / fingerprinting signals diff (with non-code grammar/i18n noise calibration)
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
			isNoise, noiseReason := analyze.ClassifyReconNoise(r.Files)
			loc := strings.Join(r.Files, ", ")
			if isNoise {
				rep.Findings = append(rep.Findings, model.Finding{
					Severity:   model.SeverityInfo,
					Confidence: model.ConfidenceLow,
					Category:   "host_recon_noise",
					Title:      fmt.Sprintf("Non-code string reference (%s): %s", noiseReason, r.Signal),
					Detail:     "files: " + loc,
					Evidence: &model.FindingEvidence{
						Location:      loc,
						EvidenceType:  "Non-code string reference (" + noiseReason + ")",
						RuntimeStatus: "Likely inert string (not executable logic)",
					},
				})
				continue
			}

			sev := model.SeverityHigh
			conf := model.ConfidenceMedium
			switch {
			case r.Signal == "WebAssembly.compile" || r.Signal == "WebAssembly.instantiate":
				sev = model.SeverityMedium
			case r.Category == "dynamic_loader":
				sev = model.SeverityCritical
			case r.Category == "input_monitoring":
				// Static input-monitoring API references (e.g. hotkeys, popup dismissal) are notable
				// and worth monitoring, but unverified statically—keep HIGH rather than CRITICAL.
				sev = model.SeverityHigh
			}
			rep.Findings = append(rep.Findings, model.Finding{
				Severity:   sev,
				Confidence: conf,
				Category:   "host_recon",
				Title:      fmt.Sprintf("New %s indicator: %s", r.Category, r.Signal),
				Detail:     "files: " + loc,
				Evidence: &model.FindingEvidence{
					Location:      loc,
					EvidenceType:  "Static binary/script string reference",
					RuntimeStatus: "Unverified (static analysis)",
				},
			})
		}
	}
	for k, r := range oldRecon {
		if _, ok := newRecon[k]; !ok {
			rep.RemovedRecon = append(rep.RemovedRecon, r)
		}
	}

	// 7. Correlated multi-signal detection (escalates compound incidents above single-signal noise)
	applyCorrelatedAlert(rep)

	// 8. Prominent notable removals (surface when previously concerning components disappear)
	collectNotableRemovals(rep)

	// Sort findings by severity desc, confidence desc, correlated_alert first, category, title
	sort.Slice(rep.Findings, func(i, j int) bool {
		if (rep.Findings[i].Category == "correlated_alert") != (rep.Findings[j].Category == "correlated_alert") {
			return rep.Findings[i].Category == "correlated_alert"
		}
		ri, rj := severityRank(rep.Findings[i].Severity), severityRank(rep.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		ci, cj := confidenceRank(rep.Findings[i].Confidence), confidenceRank(rep.Findings[j].Confidence)
		if ci != cj {
			return ci > cj
		}
		if rep.Findings[i].Category != rep.Findings[j].Category {
			return rep.Findings[i].Category < rep.Findings[j].Category
		}
		return rep.Findings[i].Title < rep.Findings[j].Title
	})

	for _, f := range rep.Findings {
		if severityRank(f.Severity) > severityRank(rep.RiskLevel) {
			rep.RiskLevel = f.Severity
		}
		// Never double-count the synthesized correlated_alert summary banner in finding totals
		if f.Category == "correlated_alert" {
			continue
		}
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

func propagateScanStatus(rep *model.DiffReport, label string, snap *model.Snapshot) {
	if snap == nil {
		return
	}
	st := snap.ScanStatus
	if st == model.ScanStatusFailed {
		rep.ScanStatus = model.ScanStatusFailed
	} else if st == model.ScanStatusPartial && rep.ScanStatus == model.ScanStatusComplete {
		rep.ScanStatus = model.ScanStatusPartial
	}
	for _, e := range snap.ScanErrors {
		rep.ScanWarnings = append(rep.ScanWarnings, fmt.Sprintf("%s: %s", label, e))
	}
}

func isLikelyResourcePack(p string) bool {
	lower := strings.ToLower(p)
	base := path.Base(lower)
	return strings.HasSuffix(base, ".pack") || strings.Contains(lower, "/i18n/") || strings.Contains(base, "sounds.") || strings.Contains(base, "locales.")
}

func filterInterestingDomains(doms []string) []string {
	out := make([]string, 0, len(doms))
	for _, d := range doms {
		if !analyze.IsIgnoredDomain(d) {
			out = append(out, d)
		}
	}
	return out
}

func filterCleanEndpoints(eps []string) []string {
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		if analyze.IsCleanEndpointPath(ep) {
			out = append(out, ep)
		}
	}
	return out
}

// hasPathBeneath reports whether any endpoint in eps is a sub-path of parent.
func hasPathBeneath(eps []string, parent string) bool {
	prefix := strings.TrimSuffix(parent, "/") + "/"
	for _, ep := range eps {
		if len(ep) > len(prefix) && strings.HasPrefix(ep, prefix) {
			return true
		}
	}
	return false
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
	for _, kw := range []string{"device_check", "telemetry", "attest", "fingerprint", "event_logging", "metrics"} {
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

func confidenceRank(c string) int {
	switch c {
	case model.ConfidenceHigh:
		return 3
	case model.ConfidenceMedium:
		return 2
	case model.ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func canonicalUpstreamVersion(s *model.Snapshot) string {
	if s == nil {
		return ""
	}
	if s.UpstreamVersion != "" {
		return s.UpstreamVersion
	}
	v := s.Version
	if idx := strings.Index(v, "+replaced-"); idx > 0 {
		return v[:idx]
	}
	if idx := strings.Index(v, "#r"); idx > 0 {
		return v[:idx]
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func detectFrameworkMigration(from, to *model.Snapshot) string {
	if from == nil || to == nil {
		return ""
	}
	if from.Stats.AsarArchives > 0 && to.Stats.AsarArchives == 0 {
		return "Electron/ASAR runtime removed (migrated to native binary architecture)"
	}
	if from.Stats.AsarArchives == 0 && to.Stats.AsarArchives > 0 {
		return "Migrated to Electron/ASAR runtime architecture"
	}
	return ""
}

func isSensitivePrivacyKey(key string) bool {
	lower := strings.ToLower(key)
	for _, sub := range []string{
		"camera", "microphone", "audiocapture", "screencapture", "accessibility",
		"location", "photolibrary", "contacts", "calendars", "reminders",
		"appleevents", "systemadministration", "inputmonitoring",
	} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// applyCorrelatedAlert synthesizes a top-priority alert when multiple related
// high-signal changes co-occur in the same release (e.g., new unexplained encrypted
// binary + telemetry endpoint or device fingerprinting). It deliberately excludes
// compressed resource packs, separates input-monitoring APIs from device fingerprinting,
// and suppresses correlation across major framework migrations where unrelated subsystems
// change together.
func applyCorrelatedAlert(rep *model.DiffReport) {
	if rep.FrameworkMigration != "" {
		return
	}

	var hasCriticalOpaque, hasTelemetry, hasDeviceRecon, hasSensitivePerm bool
	var components []string
	var locations []string
	seenLoc := map[string]bool{}
	addLoc := func(p string) {
		if p != "" && !seenLoc[p] && len(locations) < 4 {
			seenLoc[p] = true
			locations = append(locations, p)
		}
	}

	for _, f := range rep.Findings {
		switch f.Category {
		case "opaque_payload":
			// Only count high-confidence CRITICAL opaque/encrypted binaries — never resource packs (.pack)
			if f.Severity == model.SeverityCritical && f.Confidence == model.ConfidenceHigh {
				if !hasCriticalOpaque {
					hasCriticalOpaque = true
					components = append(components, "new high-entropy/encrypted binary")
				}
				addLoc(f.Path)
			}
		case "api_endpoint", "network_domain":
			if f.Severity == model.SeverityHigh {
				if !hasTelemetry {
					hasTelemetry = true
					components = append(components, "new telemetry/device-check endpoint")
				}
			}
		case "host_recon":
			// Keep input-monitoring hooks (often global shortcuts/popups) distinct from
			// hardware fingerprinting, network recon, security posture, and dynamic loaders.
			if strings.Contains(f.Title, "input_monitoring") {
				continue
			}
			if !hasDeviceRecon {
				hasDeviceRecon = true
				components = append(components, "new host-recon/fingerprinting signal")
			}
			if f.Evidence != nil {
				addLoc(f.Evidence.Location)
			}
		case "entitlements", "privacy_permissions":
			if f.Severity == model.SeverityCritical {
				if !hasSensitivePerm {
					hasSensitivePerm = true
					components = append(components, "new sensitive OS permission")
				}
			}
		}
	}

	// Trigger correlation only on strong compound relationships:
	// 1. High-confidence encrypted/opaque binary + (telemetry endpoint OR device fingerprinting/loader)
	// 2. New sensitive OS permission + device fingerprinting/recon + new telemetry endpoint
	correlated := (hasCriticalOpaque && (hasTelemetry || hasDeviceRecon)) ||
		(hasSensitivePerm && hasDeviceRecon && hasTelemetry)
	if !correlated {
		return
	}

	rep.CorrelatedAlert = true
	rep.Findings = append([]model.Finding{{
		Severity:   model.SeverityCritical,
		Confidence: model.ConfidenceHigh,
		Category:   "correlated_alert",
		Title:      fmt.Sprintf("Correlated multi-signal alert: %s", strings.Join(components, " + ")),
		Detail:     "Multiple co-occurring capability and telemetry/payload signals changed together in this release — warrants priority investigation.",
		Evidence: &model.FindingEvidence{
			Location:      strings.Join(locations, ", "),
			EvidenceType:  "Cross-signal release correlation",
			RuntimeStatus: "Unverified (static analysis)",
		},
	}}, rep.Findings...)
}

// collectNotableRemovals surfaces when previously flagged high-entropy binaries,
// sensitive permissions, executable host-recon signals, or sensitive telemetry
// endpoints disappear in a subsequent release.
func collectNotableRemovals(rep *model.DiffReport) {
	for _, f := range rep.RemovedFiles {
		if f.HighEntropy {
			rep.NotableRemovals = append(rep.NotableRemovals, model.Finding{
				Severity:   model.SeverityInfo,
				Confidence: model.ConfidenceHigh,
				Category:   "notable_removal",
				Title:      fmt.Sprintf("Previously flagged high-entropy binary removed: %s", f.Path),
				Detail:     fmt.Sprintf("kind=%s previous_size=%s entropy=%.3f", f.Kind, humanBytes(f.Size), f.Entropy),
				Path:       f.Path,
			})
		}
	}
	for k := range rep.RemovedEntitlements {
		if isSensitiveEntitlement(k) {
			rep.NotableRemovals = append(rep.NotableRemovals, model.Finding{
				Severity:   model.SeverityInfo,
				Confidence: model.ConfidenceHigh,
				Category:   "notable_removal",
				Title:      fmt.Sprintf("Sensitive macOS entitlement removed/disabled: %s", k),
			})
		}
	}
	for k := range rep.RemovedPrivacyKeys {
		rep.NotableRemovals = append(rep.NotableRemovals, model.Finding{
			Severity:   model.SeverityInfo,
			Confidence: model.ConfidenceHigh,
			Category:   "notable_removal",
			Title:      fmt.Sprintf("macOS privacy permission prompt removed: %s", k),
		})
	}
	for _, r := range rep.RemovedRecon {
		if isNoise, _ := analyze.ClassifyReconNoise(r.Files); isNoise {
			continue
		}
		rep.NotableRemovals = append(rep.NotableRemovals, model.Finding{
			Severity:   model.SeverityInfo,
			Confidence: model.ConfidenceMedium,
			Category:   "notable_removal",
			Title:      fmt.Sprintf("Host-recon signal removed (%s): %s", r.Category, r.Signal),
		})
	}
	for _, ep := range rep.RemovedEndpoints {
		if isSensitiveEndpoint(ep) {
			rep.NotableRemovals = append(rep.NotableRemovals, model.Finding{
				Severity:   model.SeverityInfo,
				Confidence: model.ConfidenceMedium,
				Category:   "notable_removal",
				Title:      fmt.Sprintf("Sensitive telemetry/device-check endpoint removed: %s", ep),
			})
		}
	}
}

func shortSHA(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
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
