package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/tagmark-dev/tagmark-watch/internal/model"
)

// RenderSnapshotMarkdown prints a concise overview of a single scanned release.
func RenderSnapshotMarkdown(s *model.Snapshot) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Tagmark Watch Snapshot: %s (%s)\n\n", s.Target, s.Version)
	fmt.Fprintf(&b, "- **Kind:** `%s`\n", s.Kind)
	if s.BundleID != "" {
		fmt.Fprintf(&b, "- **Bundle ID:** `%s`\n", s.BundleID)
	}
	fmt.Fprintf(&b, "- **Source:** `%s`\n", s.SourcePath)
	fmt.Fprintf(&b, "- **Scanned in:** %d ms\n", s.DurationMS)
	fmt.Fprintf(&b, "- **Inventory:** %d files (%s), %d ASAR archives (%d entries), %d native binaries, %d Wasm modules, **%d high-entropy opaque files**\n\n",
		s.Stats.TotalFiles, humanBytes(s.Stats.TotalBytes),
		s.Stats.AsarArchives, s.Stats.AsarEntries,
		s.Stats.NativeBinaries, s.Stats.WasmModules, s.Stats.OpaqueHighEnt)

	// High-entropy / opaque / wasm files
	var flagged []model.FileEntry
	for _, f := range s.Files {
		if f.HighEntropy || f.Kind == "opaque_bin" || f.Kind == "wasm" {
			flagged = append(flagged, f)
		}
	}
	if len(flagged) > 0 {
		b.WriteString("## Opaque / Wasm / High-Entropy Payloads\n\n")
		b.WriteString("| File | Kind | Size | Entropy | High Entropy |\n")
		b.WriteString("| :--- | :--- | ---: | ---: | :---: |\n")
		for _, f := range flagged {
			flag := ""
			if f.HighEntropy {
				flag = "YES"
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | %.3f | %s |\n", f.Path, f.Kind, humanBytes(f.Size), f.Entropy, flag)
		}
		b.WriteString("\n")
	}

	// Entitlements
	if len(s.Entitlements) > 0 {
		b.WriteString("## macOS Entitlements\n\n")
		keys := sortedKeys(s.Entitlements)
		for _, k := range keys {
			fmt.Fprintf(&b, "- `%s`: `%s`\n", k, s.Entitlements[k])
		}
		b.WriteString("\n")
	}

	// Privacy usage descriptions
	if len(s.PrivacyKeys) > 0 {
		b.WriteString("## macOS Privacy Permissions (`Info.plist`)\n\n")
		keys := sortedKeys(s.PrivacyKeys)
		for _, k := range keys {
			fmt.Fprintf(&b, "- `%s`: %s\n", k, s.PrivacyKeys[k])
		}
		b.WriteString("\n")
	}

	// Recon signals
	if len(s.ReconSignals) > 0 {
		b.WriteString("## Host-Recon & Fingerprinting Indicators\n\n")
		for _, r := range s.ReconSignals {
			fmt.Fprintf(&b, "- **[%s]** `%s` — %s\n", r.Category, r.Signal, strings.Join(r.Files, ", "))
		}
		b.WriteString("\n")
	}

	// Endpoints
	if len(s.Endpoints) > 0 {
		fmt.Fprintf(&b, "## High-Signal API / Telemetry Paths (%d)\n\n", len(s.Endpoints))
		limit := len(s.Endpoints)
		if limit > 30 {
			limit = 30
		}
		for _, ep := range s.Endpoints[:limit] {
			fmt.Fprintf(&b, "- `%s`\n", ep)
		}
		if len(s.Endpoints) > limit {
			fmt.Fprintf(&b, "- *(and %d more)*\n", len(s.Endpoints)-limit)
		}
		b.WriteString("\n")
	}

	// Domains
	if len(s.Domains) > 0 {
		fmt.Fprintf(&b, "## External Domains Referenced (%d)\n\n", len(s.Domains))
		limit := len(s.Domains)
		if limit > 30 {
			limit = 30
		}
		for _, d := range s.Domains[:limit] {
			fmt.Fprintf(&b, "- `%s`\n", d)
		}
		if len(s.Domains) > limit {
			fmt.Fprintf(&b, "- *(and %d more)*\n", len(s.Domains)-limit)
		}
		b.WriteString("\n")
	}

	return b.String()
}

// RenderDiffMarkdown formats a DiffReport as a clean, publication-ready Markdown changelog.
func RenderDiffMarkdown(r *model.DiffReport) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Tagmark Watch Diff: %s `%s` → `%s`\n\n", r.Target, r.FromVersion, r.ToVersion)
	statusSuffix := ""
	if r.ScanStatus != "" && r.ScanStatus != model.ScanStatusComplete {
		statusSuffix = fmt.Sprintf(" | **Scan Status:** `%s`", r.ScanStatus)
	}
	fmt.Fprintf(&b, "**Overall Risk:** `%s`%s | Critical: **%d** · High: **%d** · Medium: **%d** · Low: **%d**\n",
		strings.ToUpper(string(r.RiskLevel)), statusSuffix, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low)
	if !r.PublishedAt.IsZero() {
		fmt.Fprintf(&b, "**Released:** %s | **Analyzed:** %s", r.PublishedAt.UTC().Format("2006-01-02 15:04 UTC"), r.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC"))
		if r.Retrospective {
			b.WriteString(" | **Mode:** `RETROSPECTIVE BACKFILL`")
		}
		b.WriteString("\n")
	} else if r.Retrospective {
		fmt.Fprintf(&b, "**Analyzed:** %s | **Mode:** `RETROSPECTIVE BACKFILL`\n", r.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	b.WriteString("\n")

	if r.FrameworkMigration != "" {
		fmt.Fprintf(&b, "> **Major Framework Migration Detected:** %s. Broad binary, permission, and resource changes are expected across an architecture rewrite; evaluate individual findings in that context.\n\n", r.FrameworkMigration)
	}

	if len(r.ScanWarnings) > 0 {
		b.WriteString("> **Incomplete Scan Warning:** One or more artifacts could not be fully inspected. Do not treat this diff as a complete clean verdict.\n")
		for _, w := range r.ScanWarnings {
			fmt.Fprintf(&b, "> - %s\n", w)
		}
		b.WriteString("\n")
	}

	if len(r.Findings) == 0 {
		if r.ScanStatus != "" && r.ScanStatus != model.ScanStatusComplete {
			b.WriteString("No findings extracted from the portions scanned, but scan was incomplete (see warnings above).\n\n")
		} else {
			b.WriteString("No new permissions, opaque binaries, domains, telemetry endpoints, or host-recon indicators detected in this release.\n\n")
		}
	} else {
		b.WriteString("## Findings\n\n")
		for _, f := range r.Findings {
			badge := strings.ToUpper(string(f.Severity))
			if f.Confidence != "" {
				badge += " · " + f.Confidence + " confidence"
			}
			if f.Detail != "" {
				fmt.Fprintf(&b, "- **[%s]** %s *( %s )*\n", badge, f.Title, f.Detail)
			} else {
				fmt.Fprintf(&b, "- **[%s]** %s\n", badge, f.Title)
			}
		}
		b.WriteString("\n")
	}

	if len(r.NotableRemovals) > 0 {
		b.WriteString("## Notable Removals\n\n")
		for _, rm := range r.NotableRemovals {
			if rm.Detail != "" {
				fmt.Fprintf(&b, "- **[REMOVED]** %s *( %s )*\n", rm.Title, rm.Detail)
			} else {
				fmt.Fprintf(&b, "- **[REMOVED]** %s\n", rm.Title)
			}
		}
		b.WriteString("\n")
	}

	if len(r.AddedFiles) > 0 || len(r.RemovedFiles) > 0 || len(r.ModifiedFiles) > 0 {
		b.WriteString("## Binary & Artifact Changes\n\n")
		for _, f := range r.AddedFiles {
			fmt.Fprintf(&b, "- `+` `%s` (`%s`, %s, entropy %.3f)\n", f.Path, f.Kind, humanBytes(f.Size), f.Entropy)
		}
		for _, f := range r.RemovedFiles {
			fmt.Fprintf(&b, "- `-` `%s` (`%s`, %s)\n", f.Path, f.Kind, humanBytes(f.Size))
		}
		sameSizeMod := 0
		for _, f := range r.ModifiedFiles {
			delta := f.NewSize - f.OldSize
			if delta == 0 {
				sameSizeMod++
				continue
			}
			sign := "+"
			if delta < 0 {
				sign = ""
			}
			fmt.Fprintf(&b, "- `~` `%s` (`%s`, %s%s, entropy %.3f → %.3f)\n",
				f.Path, f.Kind, sign, humanBytes(delta), f.OldEntropy, f.NewEntropy)
		}
		if sameSizeMod > 0 {
			fmt.Fprintf(&b, "- `~` *(%d same-size modified files — SHA-256 changed; see JSON/HTML report for full hash list)*\n", sameSizeMod)
		}
		b.WriteString("\n")
	}

	if len(r.AddedDomains) > 0 || len(r.RemovedDomains) > 0 {
		b.WriteString("## Domain Changes\n\n")
		for _, d := range r.AddedDomains {
			fmt.Fprintf(&b, "- `+` `%s`\n", d)
		}
		for _, d := range r.RemovedDomains {
			fmt.Fprintf(&b, "- `-` `%s`\n", d)
		}
		b.WriteString("\n")
	}

	if len(r.AddedEndpoints) > 0 || len(r.RemovedEndpoints) > 0 {
		b.WriteString("## API / Telemetry Endpoint Changes\n\n")
		for _, ep := range r.AddedEndpoints {
			fmt.Fprintf(&b, "- `+` `%s`\n", ep)
		}
		for _, ep := range r.RemovedEndpoints {
			fmt.Fprintf(&b, "- `-` `%s`\n", ep)
		}
		b.WriteString("\n")
	}

	if len(r.AddedRecon) > 0 || len(r.RemovedRecon) > 0 {
		b.WriteString("## Host-Recon Indicator Changes\n\n")
		for _, rc := range r.AddedRecon {
			fmt.Fprintf(&b, "- `+` **[%s]** `%s` (%s)\n", rc.Category, rc.Signal, strings.Join(rc.Files, ", "))
		}
		for _, rc := range r.RemovedRecon {
			fmt.Fprintf(&b, "- `-` **[%s]** `%s`\n", rc.Category, rc.Signal)
		}
		b.WriteString("\n")
	}

	return b.String()
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func humanBytes(n int64) string {
	neg := ""
	if n < 0 {
		neg = "-"
		n = -n
	}
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%s%.1f MB", neg, float64(n)/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%s%.1f KB", neg, float64(n)/1024)
	default:
		return fmt.Sprintf("%s%d B", neg, n)
	}
}
