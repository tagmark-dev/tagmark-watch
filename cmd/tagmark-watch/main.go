package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark-watch/internal/analyze"
	"github.com/tagmark-dev/tagmark-watch/internal/diff"
	"github.com/tagmark-dev/tagmark-watch/internal/fetch"
	"github.com/tagmark-dev/tagmark-watch/internal/model"
	"github.com/tagmark-dev/tagmark-watch/internal/report"
	"github.com/tagmark-dev/tagmark-watch/internal/site"
	"github.com/tagmark-dev/tagmark-watch/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "scan":
		runScan(os.Args[2:])
	case "diff":
		runDiff(os.Args[2:])
	case "discover":
		runDiscover()
	case "ingest":
		runIngest(os.Args[2:])
	case "sync":
		runSync(os.Args[2:])
	case "rescan":
		runRescan(os.Args[2:])
	case "rediff":
		runRediff(os.Args[2:])
	case "build-site":
		runBuildSite(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`tagmark-watch — Static security & telemetry surface auditor for AI desktop apps & CLIs

Usage:
  tagmark-watch discover
      List locally installed AI apps & cached multi-version CLI releases.

  tagmark-watch scan <path> [--name NAME] [--version VER] [--format md|json] [--out FILE]
      Scan a macOS .app bundle, directory, binary, or .tgz tarball.

  tagmark-watch diff <old> <new> [--name NAME] [--from-version A] [--to-version B] [--format md|json] [--out FILE]
      Compare two release paths OR two saved snapshot .json files.

  tagmark-watch ingest <target-id> <path> [--version VER] [--targets targets.json] [--data data]
      Scan a local release into the snapshot store and auto-diff against the previous version.

  tagmark-watch sync [--targets targets.json] [--target ID] [--data data] [--site site] [--dry-run] [--force]
      Poll upstream release feeds, download & scan new releases, generate diffs, and rebuild the static site.

      Exits 2 if some feeds failed but others succeeded, 1 if nothing succeeded.

  tagmark-watch rescan [--target ID] [--version VER] [--all] [--targets targets.json] [--data data]
      Re-download stored releases, verify their recorded SHA-256, and scan them again with the
      current analyzer. Only snapshots from an older analyzer are rescanned unless --all is set.
      To give a snapshot without provenance an official source, name it with --target and
      --version and add --url URL [--sha256 HASH] [--published RFC3339].

  tagmark-watch rediff [--targets targets.json] [--data data] [--site site]
      Regenerate every stored diff from the stored snapshots.

  tagmark-watch build-site [--targets targets.json] [--data data] [--out site]
      Build the static watch.tagmark.dev dashboard, per-release reports, RSS feed.xml, and JSON feed.json.`)
}

func runScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	name := fs.String("name", "", "Target display name override")
	ver := fs.String("version", "", "Version override")
	format := fs.String("format", "md", "Output format: md or json")
	outPath := fs.String("out", "", "Write output to file instead of stdout")
	snapPath := fs.String("save-snapshot", "", "Also write raw JSON snapshot to this file")
	fs.Parse(reorderFlags(args))

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "error: scan requires <path>")
		os.Exit(1)
	}

	snap, err := analyze.ScanPath(fs.Arg(0), analyze.Options{
		TargetName: *name,
		Version:    *ver,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		os.Exit(1)
	}

	if *snapPath != "" {
		b, _ := json.MarshalIndent(snap, "", "  ")
		if err := os.WriteFile(*snapPath, b, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "failed saving snapshot: %v\n", err)
			os.Exit(1)
		}
	}

	var output string
	if *format == "json" {
		b, _ := json.MarshalIndent(snap, "", "  ")
		output = string(b) + "\n"
	} else {
		output = report.RenderSnapshotMarkdown(snap)
	}

	writeOutput(output, *outPath)
}

func runDiff(args []string) {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	name := fs.String("name", "", "Target display name override")
	fromVer := fs.String("from-version", "", "Old version override")
	toVer := fs.String("to-version", "", "New version override")
	format := fs.String("format", "md", "Output format: md or json")
	outPath := fs.String("out", "", "Write output to file instead of stdout")
	fs.Parse(reorderFlags(args))

	if fs.NArg() < 2 {
		fmt.Fprintln(os.Stderr, "error: diff requires <old> <new>")
		os.Exit(1)
	}

	fromSnap, err := loadOrScan(fs.Arg(0), analyze.Options{TargetName: *name, Version: *fromVer})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading old target: %v\n", err)
		os.Exit(1)
	}
	toSnap, err := loadOrScan(fs.Arg(1), analyze.Options{TargetName: *name, Version: *toVer})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading new target: %v\n", err)
		os.Exit(1)
	}

	rep := diff.Compare(fromSnap, toSnap)

	var output string
	if *format == "json" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		output = string(b) + "\n"
	} else {
		output = report.RenderDiffMarkdown(rep)
	}

	writeOutput(output, *outPath)
}

func runIngest(args []string) {
	fs := flag.NewFlagSet("ingest", flag.ExitOnError)
	ver := fs.String("version", "", "Version override")
	targetsPath := fs.String("targets", "targets.json", "Path to targets.json")
	dataDir := fs.String("data", "data", "Snapshot/diff data directory")
	fs.Parse(reorderFlags(args))

	if fs.NArg() < 2 {
		fmt.Fprintln(os.Stderr, "error: ingest requires <target-id> <path>")
		os.Exit(1)
	}
	targetID := fs.Arg(0)
	inputPath := fs.Arg(1)

	displayName := targetID
	if cfg, err := fetch.LoadConfig(*targetsPath); err == nil {
		for _, t := range cfg.Targets {
			if t.ID == targetID {
				displayName = t.Name
				break
			}
		}
	}

	snap, err := analyze.ScanPath(inputPath, analyze.Options{
		TargetName: displayName,
		Version:    *ver,
		SourceType: "local",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ingest scan error: %v\n", err)
		os.Exit(1)
	}
	// Strip machine-local source path before committing to shared store
	snap.SourcePath = filepath.Base(snap.SourcePath)

	st := store.New(*dataDir)
	prev, err := st.SaveSnapshot(targetID, snap)
	if err != nil {
		fmt.Fprintf(os.Stderr, "save snapshot error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("saved snapshot: %s v%s (status=%s, %d ms)\n", targetID, snap.Version, snap.ScanStatus, snap.DurationMS)

	if prev != nil && prev.Version != snap.Version {
		if ok, reason := diff.CompatibleForDiff(prev, snap); !ok {
			fmt.Printf("fresh baseline for %s v%s (skipped diff vs %s: %s)\n", targetID, snap.Version, prev.Version, reason)
			return
		}
		rep := diff.Compare(prev, snap)
		md := report.RenderDiffMarkdown(rep)
		slug, err := st.SaveDiff(targetID, rep, md)
		if err != nil {
			fmt.Fprintf(os.Stderr, "save diff error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("saved diff: %s/%s (risk=%s, status=%s, critical=%d, high=%d, medium=%d)\n",
			targetID, slug, strings.ToUpper(string(rep.RiskLevel)), rep.ScanStatus,
			rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium)
	}
}

func runSync(args []string) {
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	targetsPath := fs.String("targets", "targets.json", "Path to targets.json")
	onlyTarget := fs.String("target", "", "Sync only a single target ID")
	dataDir := fs.String("data", "data", "Snapshot/diff data directory")
	siteDir := fs.String("site", "site", "Output directory for generated static site (empty to skip)")
	alertsOut := fs.String("alerts-json", "", "Write elevated (HIGH/CRITICAL) diff alerts to a JSON file for CI issue/webhook automation")
	dryRun := fs.Bool("dry-run", false, "Resolve upstream versions without downloading or writing snapshots")
	writeHealth := fs.Bool("write-health", false, "Persist data/health.json even during --dry-run")
	force := fs.Bool("force", false, "Re-download and re-scan even if version already exists in store")
	fs.Parse(reorderFlags(args))

	cfg, err := fetch.LoadConfig(*targetsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config error: %v\n", err)
		os.Exit(1)
	}

	client := fetch.NewClient()
	st := store.New(*dataDir)
	health, _ := st.LoadHealth()
	now := time.Now().UTC()
	health.UpdatedAt = now
	ctx := context.Background()

	type alertRecord struct {
		TargetID    string `json:"target_id"`
		TargetName  string `json:"target_name"`
		FromVersion string `json:"from_version"`
		ToVersion   string `json:"to_version"`
		RiskLevel   string `json:"risk_level"`
		Slug        string `json:"slug"`
		ReportURL   string `json:"report_url"`
		Markdown    string `json:"markdown"`
	}

	var summaryLines []string
	var elevated []*model.DiffReport
	var alertRecords []alertRecord
	attempted, failures := 0, 0

	for _, t := range cfg.Targets {
		if *onlyTarget != "" && t.ID != *onlyTarget {
			continue
		}
		attempted++
		fmt.Printf("[%s] checking %s...\n", t.ID, t.Source.Type)
		prevHealth := health.Targets[t.ID]
		th := model.TargetHealth{
			TargetID:      t.ID,
			SourceType:    t.Source.Type,
			LastCheckedAt: now,
			LastSuccessAt: prevHealth.LastSuccessAt,
			LatestVersion: prevHealth.LatestVersion,
		}

		failTarget := func(step string, err error) {
			fmt.Fprintf(os.Stderr, "[%s] %s failed: %v\n", t.ID, step, err)
			th.Status = "ERROR"
			th.Error = fmt.Sprintf("%s: %v", step, err)
			health.Targets[t.ID] = th
			failures++
		}

		rel, err := client.ResolveLatest(ctx, t)
		if err != nil {
			failTarget("resolve", err)
			continue
		}

		var latestExisting *model.Snapshot
		if ls, lerr := st.LatestSnapshot(t.ID); lerr == nil && ls != nil {
			latestExisting = ls
		}
		alreadyHave := st.HasVersion(t.ID, rel.Version) || (latestExisting != nil && latestExisting.UpstreamVersion == rel.Version)
		replacedCandidate := false
		if alreadyHave && latestExisting != nil && latestExisting.Provenance != nil && latestExisting.Provenance.ArtifactSHA256 != "" {
			if rel.DownloadURL != "" && latestExisting.Provenance.DownloadURL != "" && rel.DownloadURL != latestExisting.Provenance.DownloadURL {
				replacedCandidate = true
			} else if meta, herr := client.HeadMetadata(ctx, rel.DownloadURL); herr == nil {
				if meta.ETag != "" && latestExisting.Provenance.ETag != "" && meta.ETag != latestExisting.Provenance.ETag {
					replacedCandidate = true
				} else if meta.ContentLength > 0 && latestExisting.Provenance.ArtifactSize > 0 && meta.ContentLength != latestExisting.Provenance.ArtifactSize {
					replacedCandidate = true
				}
			}
		}

		incompleteExisting := alreadyHave && latestExisting != nil && latestExisting.ScanStatus != "" && latestExisting.ScanStatus != model.ScanStatusComplete

		status := "NEW"
		if alreadyHave {
			if replacedCandidate {
				status = "REPLACED"
			} else if incompleteExisting {
				status = "INCOMPLETE"
			} else {
				status = "UP-TO-DATE"
			}
		}
		fmt.Printf("[%s] latest=%s (%s) url=%s\n", t.ID, rel.Version, status, rel.DownloadURL)

		if *dryRun || (alreadyHave && !replacedCandidate && !incompleteExisting && !*force) {
			health.Targets[t.ID] = resolveSkippedHealth(th, prevHealth, latestExisting, rel.Version, alreadyHave, now)
			continue
		}

		dl, step, err := downloadRelease(ctx, client, rel)
		if err != nil {
			failTarget(step, err)
			continue
		}

		// Confirm silent same-version replacement by SHA-256 and increment ArtifactRevision cleanly
		effectiveVer := rel.Version
		artifactRev := 1
		if alreadyHave && replacedCandidate && latestExisting != nil && latestExisting.Provenance != nil {
			if dl.SHA256 == latestExisting.Provenance.ArtifactSHA256 && !incompleteExisting && !*force {
				dl.Cleanup()
				fmt.Printf("[%s] verified unchanged artifact SHA-256 (%s) despite header change\n", t.ID, dl.SHA256[:12])
				health.Targets[t.ID] = resolveSkippedHealth(th, prevHealth, latestExisting, rel.Version, alreadyHave, now)
				continue
			}
			prevRev := latestExisting.ArtifactRevision
			if prevRev < 1 {
				prevRev = 1
			}
			artifactRev = prevRev + 1
			effectiveVer = fmt.Sprintf("%s#r%d", rel.Version, artifactRev)
		}

		snap, step, err := scanRelease(t, rel, dl, effectiveVer, artifactRev)
		dl.Cleanup()
		if err != nil {
			failTarget(step, err)
			continue
		}

		prev, err := st.SaveSnapshot(t.ID, snap)
		if err != nil {
			failTarget("save snapshot", err)
			continue
		}

		// Bring the previous release up to the current detection rules before comparing. If that
		// fails, CompatibleForDiff reports the mismatch and this release becomes a fresh baseline.
		if prev != nil && prev.Version != snap.Version && prev.AnalyzerVersion != snap.AnalyzerVersion {
			if again, rerr := rescanSnapshot(ctx, client, t, prev, nil); rerr != nil {
				fmt.Fprintf(os.Stderr, "[%s] could not rescan %s with analyzer %s: %v\n", t.ID, prev.Version, model.AnalyzerVersion, rerr)
			} else if _, rerr := st.SaveSnapshot(t.ID, again); rerr != nil {
				fmt.Fprintf(os.Stderr, "[%s] could not save rescan of %s: %v\n", t.ID, prev.Version, rerr)
			} else {
				prev = again
			}
		}

		if prev != nil && prev.Version != snap.Version {
			if ok, reason := diff.CompatibleForDiff(prev, snap); !ok {
				line := fmt.Sprintf("- **%s** `%s`: fresh baseline established (%s)", t.Name, snap.Version, reason)
				fmt.Println(line)
				summaryLines = append(summaryLines, line)
			} else {
				rep := diff.Compare(prev, snap)
				md := report.RenderDiffMarkdown(rep)
				slug, err := st.SaveDiff(t.ID, rep, md)
				if err != nil {
					failTarget("save diff", err)
					continue
				}
				line := fmt.Sprintf("- **%s** `%s` → `%s`: **%s** (status=%s, critical=%d, high=%d, medium=%d) [`%s`]",
					t.Name, prev.Version, snap.Version, strings.ToUpper(string(rep.RiskLevel)), rep.ScanStatus,
					rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, slug)
				fmt.Println(line)
				summaryLines = append(summaryLines, line)
				if rep.RiskLevel == model.SeverityCritical || rep.RiskLevel == model.SeverityHigh {
					elevated = append(elevated, rep)
					alertRecords = append(alertRecords, alertRecord{
						TargetID:    t.ID,
						TargetName:  t.Name,
						FromVersion: prev.Version,
						ToVersion:   snap.Version,
						RiskLevel:   strings.ToUpper(string(rep.RiskLevel)),
						Slug:        slug,
						ReportURL:   fmt.Sprintf("%s/reports/%s/%s.html", strings.TrimRight(cfg.SiteURL, "/"), t.ID, slug),
						Markdown:    md,
					})
				}
			}
		} else {
			line := fmt.Sprintf("- **%s** `%s`: baseline snapshot saved (status=%s, %d ms)", t.Name, snap.Version, snap.ScanStatus, snap.DurationMS)
			fmt.Println(line)
			summaryLines = append(summaryLines, line)
		}

		// Only mark target healthy after the entire pipeline succeeded
		if snap.ScanStatus != model.ScanStatusComplete {
			th.Status = "ERROR"
			th.LatestVersion = rel.Version
			th.Error = fmt.Sprintf("incomplete scan (%s): %s", snap.ScanStatus, strings.Join(snap.ScanErrors, "; "))
			health.Targets[t.ID] = th
		} else {
			th.Status = "OK"
			th.LatestVersion = rel.Version
			th.LastSuccessAt = now
			th.Error = ""
			health.Targets[t.ID] = th
		}
	}

	if !*dryRun || *writeHealth {
		if err := st.SaveHealth(health); err != nil {
			fmt.Fprintf(os.Stderr, "save health error: %v\n", err)
		}
	}

	if !*dryRun && *siteDir != "" {
		if err := site.Build(cfg, st, *siteDir); err != nil {
			fmt.Fprintf(os.Stderr, "build-site error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("rebuilt static site in %s\n", *siteDir)
	}

	if *alertsOut != "" && len(alertRecords) > 0 {
		if b, err := json.MarshalIndent(alertRecords, "", "  "); err == nil {
			_ = os.WriteFile(*alertsOut, append(b, '\n'), 0644)
		}
	}

	// Write GitHub Actions Job Summary when running in CI
	if sumFile := os.Getenv("GITHUB_STEP_SUMMARY"); sumFile != "" && len(summaryLines) > 0 {
		var sb strings.Builder
		sb.WriteString("## Tagmark Watch Sync Summary\n\n")
		for _, l := range summaryLines {
			sb.WriteString(l + "\n")
		}
		if len(elevated) > 0 {
			sb.WriteString("\n### Elevated Risk Releases Detected\n\n")
			for _, r := range elevated {
				sb.WriteString(report.RenderDiffMarkdown(r))
				sb.WriteString("\n---\n")
			}
		}
		if f, err := os.OpenFile(sumFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
			_, _ = f.WriteString(sb.String())
			f.Close()
		}
	}

	// Never silently succeed if any upstream target failed resolution or scanning
	if code := syncExitCode(attempted, failures); code != 0 {
		fmt.Fprintf(os.Stderr, "sync finished with %d of %d target(s) failing\n", failures, attempted)
		os.Exit(code)
	}
}

// exitPartialFailure means some targets failed while others were processed normally: the
// results are safe to publish (failed targets show as ERROR), but the run needs attention.
const exitPartialFailure = 2

func syncExitCode(attempted, failures int) int {
	switch {
	case failures == 0:
		return 0
	case failures < attempted:
		return exitPartialFailure
	default:
		return 1
	}
}

// downloadedRelease is a release artifact (plus any companion tarball) in a temp directory.
type downloadedRelease struct {
	*fetch.DownloadResult
	companionPath string
	dir           string
}

func (d *downloadedRelease) Cleanup() { _ = os.RemoveAll(d.dir) }

// downloadRelease fetches a release and its companion. On failure it returns the name of the
// step that failed and leaves nothing behind.
func downloadRelease(ctx context.Context, client *fetch.Client, rel *fetch.Release) (*downloadedRelease, string, error) {
	dir, err := os.MkdirTemp("", "tagmark-watch-dl-*")
	if err != nil {
		return nil, "temp dir", err
	}
	d := &downloadedRelease{dir: dir}
	if d.DownloadResult, err = client.Download(ctx, rel, dir); err != nil {
		d.Cleanup()
		return nil, "download", err
	}
	if rel.CompanionURL != "" {
		comp, err := client.Download(ctx, &fetch.Release{
			TargetID:    rel.TargetID,
			Version:     rel.Version,
			DownloadURL: rel.CompanionURL,
			Filename:    rel.CompanionFilename,
		}, dir)
		if err != nil {
			d.Cleanup()
			return nil, "download companion", err
		}
		d.companionPath = comp.Path
	}
	return d, "", nil
}

// scanRelease unpacks and scans a downloaded release and records its provenance. On failure
// it returns the name of the step that failed.
func scanRelease(t fetch.TargetConfig, rel *fetch.Release, dl *downloadedRelease, version string, revision int) (*model.Snapshot, string, error) {
	var prep *fetch.PreparedArtifact
	var err error
	if dl.companionPath != "" {
		prep, err = fetch.PrepareCombinedTarballs(dl.Path, dl.companionPath)
	} else {
		prep, err = fetch.PrepareForScan(dl.Path)
	}
	if err != nil {
		return nil, "unpack", err
	}
	defer prep.Cleanup()

	opts := analyze.Options{
		TargetName:       t.Name,
		Version:          version,
		UpstreamVersion:  rel.Version,
		ArtifactRevision: revision,
		SourceType:       rel.SourceType,
		Arch:             analyze.InferArchFromName(rel.DownloadURL),
	}
	if t.Expectations != nil {
		opts.MinNativeBinaries = t.Expectations.MinNativeBinaries
		opts.MinFiles = t.Expectations.MinFiles
	}
	snap, err := analyze.ScanPath(prep.ScanPath, opts)
	if err != nil {
		return nil, "scan", err
	}
	snap.SourcePath = rel.DownloadURL
	snap.Provenance = &model.ArtifactProvenance{
		ArtifactSHA256: dl.SHA256,
		ArtifactSize:   dl.Size,
		DownloadURL:    rel.DownloadURL,
		PublishedAt:    rel.PublishedAt,
		ETag:           dl.ETag,
		LastModified:   dl.LastModified,
		Channel:        rel.SourceType,
		Arch:           snap.Arch,
	}
	return snap, "", nil
}

// officialSource names the vendor download for a snapshot that has no recorded provenance.
type officialSource struct {
	URL         string
	SHA256      string // optional: the vendor's published digest
	PublishedAt time.Time
}

// rescanSnapshot downloads the release behind old again and scans it with the current
// analyzer. The download must match the recorded SHA-256, so a rescan can never quietly swap
// in a different artifact. src supplies the source for snapshots without provenance.
func rescanSnapshot(ctx context.Context, client *fetch.Client, t fetch.TargetConfig, old *model.Snapshot, src *officialSource) (*model.Snapshot, error) {
	upstream := old.UpstreamVersion
	if upstream == "" {
		upstream = old.Version
	}
	rel := &fetch.Release{TargetID: t.ID, Version: upstream, SourceType: old.SourceType}
	retrospective := old.Retrospective
	var wantSHA string
	switch {
	case src != nil:
		if old.Provenance != nil {
			return nil, fmt.Errorf("already has a recorded source (%s)", old.Provenance.DownloadURL)
		}
		rel.DownloadURL, rel.PublishedAt, rel.SourceType = src.URL, src.PublishedAt, t.Source.Type
		wantSHA = strings.ToLower(src.SHA256)
		retrospective = true
	case old.Provenance == nil || old.Provenance.DownloadURL == "" || old.Provenance.ArtifactSHA256 == "":
		return nil, fmt.Errorf("no recorded download URL and SHA-256")
	default:
		rel.DownloadURL, rel.PublishedAt = old.Provenance.DownloadURL, old.Provenance.PublishedAt
		wantSHA = old.Provenance.ArtifactSHA256
	}
	if t.Source.Type == "npm" {
		// The wrapper tarball and publish time come from the registry, not the stored snapshot.
		npmRel, err := client.ResolveNPMVersion(ctx, t, upstream)
		if err != nil {
			return nil, err
		}
		rel.CompanionURL, rel.CompanionFilename = npmRel.CompanionURL, npmRel.CompanionFilename
		rel.PublishedAt = npmRel.PublishedAt
	}

	dl, step, err := downloadRelease(ctx, client, rel)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", step, err)
	}
	defer dl.Cleanup()
	if wantSHA != "" && dl.SHA256 != wantSHA {
		return nil, fmt.Errorf("SHA-256 mismatch: expected %s, downloaded %s", wantSHA, dl.SHA256)
	}
	snap, step, err := scanRelease(t, rel, dl, old.Version, old.ArtifactRevision)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", step, err)
	}
	if snap.ScanStatus != model.ScanStatusComplete {
		return nil, fmt.Errorf("rescan was %s: %s", snap.ScanStatus, strings.Join(snap.ScanErrors, "; "))
	}
	snap.Retrospective = retrospective
	return snap, nil
}

func runRescan(args []string) {
	fs := flag.NewFlagSet("rescan", flag.ExitOnError)
	targetsPath := fs.String("targets", "targets.json", "Path to targets.json")
	dataDir := fs.String("data", "data", "Snapshot/diff data directory")
	onlyTarget := fs.String("target", "", "Rescan only this target ID")
	onlyVersion := fs.String("version", "", "Rescan only this version")
	all := fs.Bool("all", false, "Rescan snapshots already produced by the current analyzer too")
	srcURL := fs.String("url", "", "Official download URL for a snapshot without provenance")
	srcSHA := fs.String("sha256", "", "Expected SHA-256 of --url")
	srcPublished := fs.String("published", "", "Vendor release time of --url (RFC 3339)")
	fs.Parse(reorderFlags(args))

	fail := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
		os.Exit(1)
	}
	cfg, err := fetch.LoadConfig(*targetsPath)
	if err != nil {
		fail("load config: %v", err)
	}
	var src *officialSource
	if *srcURL != "" {
		if *onlyTarget == "" || *onlyVersion == "" {
			fail("--url requires --target and --version")
		}
		src = &officialSource{URL: *srcURL, SHA256: *srcSHA}
		if *srcPublished != "" {
			if src.PublishedAt, err = time.Parse(time.RFC3339, *srcPublished); err != nil {
				fail("--published: %v", err)
			}
		}
	} else if *srcSHA != "" || *srcPublished != "" {
		fail("--sha256 and --published only apply with --url")
	}

	client := fetch.NewClient()
	st := store.New(*dataDir)
	matched, failures := 0, 0
	for _, t := range cfg.Targets {
		if *onlyTarget != "" && t.ID != *onlyTarget {
			continue
		}
		snaps, err := st.LoadTargetSnapshots(t.ID)
		if err != nil {
			fail("load %s: %v", t.ID, err)
		}
		for _, old := range snaps {
			if *onlyVersion != "" && old.Version != *onlyVersion {
				continue
			}
			matched++
			if src == nil && !*all && old.AnalyzerVersion == model.AnalyzerVersion {
				continue
			}
			snap, err := rescanSnapshot(context.Background(), client, t, old, src)
			if err == nil {
				_, err = st.SaveSnapshot(t.ID, snap)
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "[%s] rescan %s failed: %v\n", t.ID, old.Version, err)
				failures++
				continue
			}
			fmt.Printf("[%s] rescanned %s (analyzer %s -> %s, status=%s, sha256=%s)\n", t.ID, snap.Version,
				old.AnalyzerVersion, snap.AnalyzerVersion, snap.ScanStatus, snap.Provenance.ArtifactSHA256[:12])
		}
	}
	if matched == 0 {
		fail("no stored snapshot matches")
	}
	if failures > 0 {
		fail("%d snapshot(s) could not be rescanned", failures)
	}
	fmt.Println("run `tagmark-watch rediff` to regenerate diffs from the rescanned snapshots")
}

func runRediff(args []string) {
	fs := flag.NewFlagSet("rediff", flag.ExitOnError)
	targetsPath := fs.String("targets", "targets.json", "Path to targets.json")
	dataDir := fs.String("data", "data", "Snapshot/diff data directory")
	siteDir := fs.String("site", "site", "Output directory for static site")
	fs.Parse(reorderFlags(args))

	cfg, err := fetch.LoadConfig(*targetsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config error: %v\n", err)
		os.Exit(1)
	}
	st := store.New(*dataDir)

	for _, t := range cfg.Targets {
		hist, err := st.LoadHistory(t.ID)
		if err != nil || len(hist) < 2 {
			continue
		}
		for i := 1; i < len(hist); i++ {
			fromPath := filepath.Join(*dataDir, "snapshots", store.SafeFilename(t.ID), hist[i-1].File)
			toPath := filepath.Join(*dataDir, "snapshots", store.SafeFilename(t.ID), hist[i].File)
			s1, err1 := st.LoadSnapshotFile(fromPath)
			s2, err2 := st.LoadSnapshotFile(toPath)
			if err1 != nil || err2 != nil {
				continue
			}
			if ok, reason := diff.CompatibleForDiff(s1, s2); !ok {
				fmt.Fprintf(os.Stderr, "skipped %s/%s -> %s: %s\n", t.ID, s1.Version, s2.Version, reason)
				continue
			}
			rep := diff.Compare(s1, s2)
			md := report.RenderDiffMarkdown(rep)
			slug, err := st.SaveDiff(t.ID, rep, md)
			if err != nil {
				fmt.Fprintf(os.Stderr, "rediff save error %s: %v\n", t.ID, err)
				continue
			}
			fmt.Printf("rediffed %s/%s: %s (critical=%d, high=%d, medium=%d)\n",
				t.ID, slug, strings.ToUpper(string(rep.RiskLevel)),
				rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium)
		}
	}

	if *siteDir != "" {
		if err := site.Build(cfg, st, *siteDir); err != nil {
			fmt.Fprintf(os.Stderr, "build-site error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("rebuilt static site in %s\n", *siteDir)
	}
}

func runBuildSite(args []string) {
	fs := flag.NewFlagSet("build-site", flag.ExitOnError)
	targetsPath := fs.String("targets", "targets.json", "Path to targets.json")
	dataDir := fs.String("data", "data", "Snapshot/diff data directory")
	outDir := fs.String("out", "site", "Output directory for static site")
	fs.Parse(reorderFlags(args))

	cfg, err := fetch.LoadConfig(*targetsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config error: %v\n", err)
		os.Exit(1)
	}
	st := store.New(*dataDir)
	if err := site.Build(cfg, st, *outDir); err != nil {
		fmt.Fprintf(os.Stderr, "build-site error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("built static site in %s (index.html, feed.xml, feed.json, api/latest.json)\n", *outDir)
}

func loadOrScan(path string, opts analyze.Options) (*model.Snapshot, error) {
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var snap model.Snapshot
		if err := json.Unmarshal(b, &snap); err != nil {
			return nil, err
		}
		if opts.TargetName != "" {
			snap.Target = opts.TargetName
		}
		if opts.Version != "" {
			snap.Version = opts.Version
		}
		return &snap, nil
	}
	return analyze.ScanPath(path, opts)
}

func runDiscover() {
	home, _ := os.UserHomeDir()
	fmt.Println("Discovered AI desktop apps & local CLI versions:")

	apps := []string{
		"/Applications/Claude.app",
		"/Applications/ChatGPT.app",
		"/Applications/Cursor.app",
		"/Applications/Windsurf.app",
		"/Applications/OpenCode.app",
		"/Applications/T3 Code (Beta).app",
		"/Applications/Codex.app",
	}
	for _, a := range apps {
		if _, err := os.Stat(a); err == nil {
			fmt.Printf("  [app]   %s\n", a)
		}
	}

	// Claude Code cached bundles
	claudeBundles := filepath.Join(home, ".local", "share", "claude", "versions", "bundles")
	if entries, err := os.ReadDir(claudeBundles); err == nil {
		var names []string
		for _, e := range entries {
			if e.IsDir() {
				names = append(names, filepath.Join(claudeBundles, e.Name(), "claude.app"))
			}
		}
		sort.Strings(names)
		for _, p := range names {
			if _, err := os.Stat(p); err == nil {
				fmt.Printf("  [cli]   %s\n", p)
			}
		}
	}

	// Codex standalone cached releases
	codexReleases := filepath.Join(home, ".codex", "packages", "standalone", "releases")
	if entries, err := os.ReadDir(codexReleases); err == nil {
		var names []string
		for _, e := range entries {
			if e.IsDir() {
				names = append(names, filepath.Join(codexReleases, e.Name()))
			}
		}
		sort.Strings(names)
		for _, p := range names {
			if _, err := os.Stat(p); err == nil {
				fmt.Printf("  [cli]   %s\n", p)
			}
		}
	}
}

// reorderFlags moves --flag value pairs ahead of positional args so Go's stdlib
// flag.FlagSet accepts flags anywhere on the command line.
func reorderFlags(args []string) []string {
	var flags, pos []string
	boolFlags := map[string]bool{"--dry-run": true, "-dry-run": true, "--force": true, "-force": true, "--write-health": true, "-write-health": true, "--all": true, "-all": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func writeOutput(content, outPath string) {
	if outPath == "" {
		fmt.Print(content)
		return
	}
	if err := os.WriteFile(outPath, []byte(content), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "error writing %s: %v\n", outPath, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", outPath)
}

// resolveSkippedHealth computes a target's health record when a sync pass skips
// downloading/scanning (e.g. during --dry-run or when already up-to-date).
// It preserves ERROR status whenever the stored snapshot for the current upstream
// version is incomplete (PARTIAL/FAILED) or an earlier download/scan failure for
// an unrecorded version has not yet been resolved by a successful scan.
func resolveSkippedHealth(th, prevHealth model.TargetHealth, latestExisting *model.Snapshot, relVersion string, alreadyHave bool, now time.Time) model.TargetHealth {
	if alreadyHave && latestExisting != nil && latestExisting.ScanStatus != "" && latestExisting.ScanStatus != model.ScanStatusComplete {
		th.Status = "ERROR"
		th.LatestVersion = relVersion
		th.LastSuccessAt = prevHealth.LastSuccessAt
		if prevHealth.Status == "ERROR" && prevHealth.Error != "" {
			th.Error = prevHealth.Error
		} else {
			th.Error = fmt.Sprintf("incomplete scan (%s): %s", latestExisting.ScanStatus, strings.Join(latestExisting.ScanErrors, "; "))
		}
		return th
	}
	if !alreadyHave && prevHealth.Status == "ERROR" {
		th.Status = "ERROR"
		th.LatestVersion = prevHealth.LatestVersion
		th.LastSuccessAt = prevHealth.LastSuccessAt
		th.Error = prevHealth.Error
		return th
	}
	th.Status = "OK"
	th.LatestVersion = relVersion
	th.LastSuccessAt = now
	th.Error = ""
	return th
}
