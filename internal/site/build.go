package site

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html/template"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark-watch/internal/fetch"
	"github.com/tagmark-dev/tagmark-watch/internal/model"
	"github.com/tagmark-dev/tagmark-watch/internal/store"
)

//go:embed og-image.png
var ogImagePNG []byte

//go:embed favicon.svg
var faviconSVG []byte

type TargetSummary struct {
	Config        fetch.TargetConfig `json:"config"`
	Snapshot      *model.Snapshot    `json:"snapshot,omitempty"`
	HistoryCount  int                `json:"history_count"`
	LatestRisk    model.Severity     `json:"latest_risk,omitempty"`
	LatestDiffURL string             `json:"latest_diff_url,omitempty"`
	TargetPageURL string             `json:"target_page_url"`
	Diffs         []DiffView         `json:"-"`
}

type DiffView struct {
	TargetID    string
	TargetName  string
	Vendor      string
	Category    string
	Slug        string
	ReportURL   string
	RawJSONURL  string
	Report      *model.DiffReport
	GeneratedAt time.Time
}

// Build generates the full static site (index.html, per-target pages, per-diff reports,
// RSS feed.xml, JSON Feed feed.json, and api/latest.json) into outDir.
func Build(cfg *fetch.Config, st *store.Store, outDir string) error {
	for _, sub := range []string{"", "reports", "targets", "api"} {
		if err := os.MkdirAll(filepath.Join(outDir, sub), 0755); err != nil {
			return err
		}
	}

	latestSnaps, err := st.LoadLatestSnapshots()
	if err != nil {
		return err
	}
	storedDiffs, err := st.LoadAllDiffs()
	if err != nil {
		return err
	}
	health, _ := st.LoadHealth()
	healthyCount := 0
	errorCount := 0
	for _, tc := range cfg.Targets {
		if th, ok := health.Targets[tc.ID]; ok {
			if th.Status == "OK" {
				healthyCount++
			} else if th.Status == "ERROR" {
				errorCount++
			}
		}
	}

	targetCfgByID := make(map[string]fetch.TargetConfig, len(cfg.Targets))
	for _, tc := range cfg.Targets {
		targetCfgByID[tc.ID] = tc
	}

	var diffViews []DiffView
	diffsByTarget := make(map[string][]DiffView)
	for _, sd := range storedDiffs {
		tc, ok := targetCfgByID[sd.TargetID]
		name := sd.Report.Target
		vendor := ""
		cat := "desktop"
		if ok {
			name = tc.Name
			vendor = tc.Vendor
			cat = tc.Category
		}
		dv := DiffView{
			TargetID:    sd.TargetID,
			TargetName:  name,
			Vendor:      vendor,
			Category:    cat,
			Slug:        sd.Slug,
			ReportURL:   fmt.Sprintf("reports/%s/%s.html", sd.TargetID, sd.Slug),
			RawJSONURL:  fmt.Sprintf("reports/%s/%s.json", sd.TargetID, sd.Slug),
			Report:      sd.Report,
			GeneratedAt: sd.Report.GeneratedAt,
		}
		diffViews = append(diffViews, dv)
		diffsByTarget[sd.TargetID] = append(diffsByTarget[sd.TargetID], dv)
	}

	var summaries []TargetSummary
	for _, tc := range cfg.Targets {
		hist, _ := st.LoadHistory(tc.ID)
		ts := TargetSummary{
			Config:        tc,
			Snapshot:      latestSnaps[tc.ID],
			HistoryCount:  len(hist),
			TargetPageURL: fmt.Sprintf("targets/%s.html", tc.ID),
			Diffs:         diffsByTarget[tc.ID],
		}
		if len(ts.Diffs) > 0 {
			ts.LatestRisk = ts.Diffs[0].Report.RiskLevel
			ts.LatestDiffURL = ts.Diffs[0].ReportURL
		}
		summaries = append(summaries, ts)
	}

	// Pre-compute target histories once so both matrix.html (per-dot first-observed)
	// and per-target pages share the exact same timeline data.
	histories := make(map[string]TargetHistory, len(summaries))
	for _, ts := range summaries {
		histSnaps, _ := st.LoadTargetSnapshots(ts.Config.ID)
		histories[ts.Config.ID] = BuildTargetHistory(histSnaps)
	}

	// 1. Write index.html, matrix.html & about.html
	matrix := BuildClientMatrix(summaries, histories)
	if err := renderTemplate(filepath.Join(outDir, "index.html"), indexTmpl, map[string]any{
		"Site":         cfg,
		"Targets":      summaries,
		"Diffs":        diffViews,
		"Health":       health,
		"HealthyCount": healthyCount,
		"ErrorCount":   errorCount,
		"GeneratedAt":  time.Now().UTC(),
	}); err != nil {
		return fmt.Errorf("render index.html: %w", err)
	}
	if err := renderTemplate(filepath.Join(outDir, "matrix.html"), matrixTmpl, map[string]any{
		"Site":        cfg,
		"Matrix":      matrix,
		"GeneratedAt": time.Now().UTC(),
	}); err != nil {
		return fmt.Errorf("render matrix.html: %w", err)
	}
	if err := renderTemplate(filepath.Join(outDir, "about.html"), aboutTmpl, map[string]any{
		"Site":        cfg,
		"Targets":     summaries,
		"GeneratedAt": time.Now().UTC(),
	}); err != nil {
		return fmt.Errorf("render about.html: %w", err)
	}

	// Write GitHub Pages CNAME from site_url host (e.g. watch.tagmark.dev)
	if u, err := url.Parse(cfg.SiteURL); err == nil && u.Hostname() != "" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		if err := os.WriteFile(filepath.Join(outDir, "CNAME"), []byte(u.Hostname()+"\n"), 0644); err != nil {
			return fmt.Errorf("write CNAME: %w", err)
		}
	}

	// 2. Write per-target snapshot pages (with historical capability timelines)
	for _, ts := range summaries {
		caps := BuildCapabilities(ts.Snapshot)
		targetHist := histories[ts.Config.ID]
		var realRecons, filteredRecons []ReconView
		var cleanEPs []string
		var epGroups []EndpointGroup
		var opaqueFiles []model.FileEntry
		if ts.Snapshot != nil {
			realRecons, filteredRecons = ExplainRecon(ts.Snapshot.ReconSignals)
			cleanEPs = CleanEndpoints(ts.Snapshot.Endpoints)
			epGroups = GroupEndpoints(cleanEPs)
			opaqueFiles = FlaggedOpaqueFiles(ts.Snapshot)
		}
		if err := renderTemplate(filepath.Join(outDir, "targets", ts.Config.ID+".html"), targetTmpl, map[string]any{
			"Site":           cfg,
			"Target":         ts,
			"Verdict":        TargetVerdict(ts),
			"History":        targetHist,
			"Capabilities":   caps,
			"SensitiveCount": CountSensitiveCapabilities(caps),
			"ReconViews":     realRecons,
			"FilteredRecons": filteredRecons,
			"CleanEndpoints": cleanEPs,
			"EndpointGroups": epGroups,
			"OpaqueFiles":    opaqueFiles,
			"GeneratedAt":    time.Now().UTC(),
		}); err != nil {
			return fmt.Errorf("render target %s: %w", ts.Config.ID, err)
		}
	}

	// 3. Write per-diff HTML & JSON report pages
	for _, dv := range diffViews {
		repDir := filepath.Join(outDir, "reports", dv.TargetID)
		if err := os.MkdirAll(repDir, 0755); err != nil {
			return err
		}
		if err := renderTemplate(filepath.Join(repDir, dv.Slug+".html"), diffTmpl, map[string]any{
			"Site":        cfg,
			"Diff":        dv,
			"Verdict":     DiffVerdict(dv.Report),
			"GeneratedAt": time.Now().UTC(),
		}); err != nil {
			return fmt.Errorf("render diff %s/%s: %w", dv.TargetID, dv.Slug, err)
		}
		jb, _ := json.MarshalIndent(dv.Report, "", "  ")
		if err := os.WriteFile(filepath.Join(repDir, dv.Slug+".json"), append(jb, '\n'), 0644); err != nil {
			return err
		}
	}

	// 4. Write RSS 2.0 feeds (all releases + elevated HIGH/CRITICAL alerts only)
	if err := writeRSS(cfg, cfg.SiteTitle, cfg.SiteDescription, diffViews, filepath.Join(outDir, "feed.xml")); err != nil {
		return err
	}
	var alertDiffs []DiffView
	for _, dv := range diffViews {
		if dv.Report.Retrospective {
			continue
		}
		if dv.Report.RiskLevel == model.SeverityCritical || dv.Report.RiskLevel == model.SeverityHigh {
			alertDiffs = append(alertDiffs, dv)
		}
	}
	if err := writeRSS(cfg, cfg.SiteTitle+" — High & Critical Alerts", "Only HIGH and CRITICAL AI client release diffs from "+cfg.SiteTitle+".", alertDiffs, filepath.Join(outDir, "alerts.xml")); err != nil {
		return err
	}

	// 5. Write JSON Feed 1.1 (all releases + elevated alerts only)
	if err := writeJSONFeed(cfg, cfg.SiteTitle, "feed.json", cfg.SiteDescription, diffViews, filepath.Join(outDir, "feed.json")); err != nil {
		return err
	}
	if err := writeJSONFeed(cfg, cfg.SiteTitle+" — High & Critical Alerts", "alerts.json", "Only HIGH and CRITICAL AI client release diffs from "+cfg.SiteTitle+".", alertDiffs, filepath.Join(outDir, "alerts.json")); err != nil {
		return err
	}

	// 6. Write api/latest.json
	apiPayload := map[string]any{
		"generated_at": time.Now().UTC(),
		"site_url":     cfg.SiteURL,
		"targets":      summaries,
		"recent_diffs": diffViews,
	}
	ab, _ := json.MarshalIndent(apiPayload, "", "  ")
	if err := os.WriteFile(filepath.Join(outDir, "api", "latest.json"), append(ab, '\n'), 0644); err != nil {
		return err
	}

	// 7. Write social preview OG card image & favicon
	if err := os.WriteFile(filepath.Join(outDir, "og-image.png"), ogImagePNG, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "favicon.svg"), faviconSVG, 0644); err != nil {
		return err
	}

	return nil
}

// --- RSS 2.0 ---

type rssFeed struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title         string    `xml:"title"`
	Link          string    `xml:"link"`
	Description   string    `xml:"description"`
	LastBuildDate string    `xml:"lastBuildDate"`
	Items         []rssItem `xml:"item"`
}

type rssItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	GUID        string `xml:"guid"`
	PubDate     string `xml:"pubDate"`
	Description string `xml:"description"`
}

func writeRSS(cfg *fetch.Config, title, description string, diffs []DiffView, outPath string) error {
	base := strings.TrimRight(cfg.SiteURL, "/")
	items := make([]rssItem, 0, len(diffs))
	for _, d := range diffs {
		link := base + "/" + d.ReportURL
		badge := DiffBadgeLabel(d.Report)
		retroPrefix := ""
		if d.Report.Retrospective {
			retroPrefix = "[RETROSPECTIVE] "
		}
		itemTitle := fmt.Sprintf("%s[%s] %s %s → %s", retroPrefix, badge, d.TargetName, d.Report.FromVersion, d.Report.ToVersion)
		var desc strings.Builder
		if d.Report.Retrospective && !d.Report.PublishedAt.IsZero() {
			fmt.Fprintf(&desc, "Retrospective backfill (Released %s; Analyzed %s). ", d.Report.PublishedAt.UTC().Format("2006-01-02"), d.GeneratedAt.UTC().Format("2006-01-02"))
		}
		if IsIncompleteDiff(d.Report) {
			fmt.Fprintf(&desc, "INCOMPLETE SCAN (%s) — one or more artifacts failed to parse; do not treat as a clean verdict.", d.Report.ScanStatus)
			for i, w := range d.Report.ScanWarnings {
				if i >= 3 {
					break
				}
				fmt.Fprintf(&desc, " Warning: %s.", w)
			}
		} else {
			fmt.Fprintf(&desc, "Risk: %s (Critical: %d, High: %d, Medium: %d).", badge, d.Report.Summary.Critical, d.Report.Summary.High, d.Report.Summary.Medium)
			for i, f := range d.Report.Findings {
				if i >= 8 {
					fmt.Fprintf(&desc, " (+%d more findings)", len(d.Report.Findings)-i)
					break
				}
				fmt.Fprintf(&desc, " [%s] %s.", strings.ToUpper(string(f.Severity)), f.Title)
			}
			for i, rm := range d.Report.NotableRemovals {
				if i >= 3 {
					break
				}
				fmt.Fprintf(&desc, " [REMOVED] %s.", rm.Title)
			}
		}
		items = append(items, rssItem{
			Title:       itemTitle,
			Link:        link,
			GUID:        link,
			PubDate:     d.GeneratedAt.UTC().Format(time.RFC1123Z),
			Description: desc.String(),
		})
	}
	feed := rssFeed{
		Version: "2.0",
		Channel: rssChannel{
			Title:         title,
			Link:          cfg.SiteURL,
			Description:   description,
			LastBuildDate: time.Now().UTC().Format(time.RFC1123Z),
			Items:         items,
		},
	}
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	if err := enc.Encode(feed); err != nil {
		return err
	}
	return os.WriteFile(outPath, append(buf.Bytes(), '\n'), 0644)
}

// --- JSON Feed 1.1 ---

func writeJSONFeed(cfg *fetch.Config, title, feedFilename, description string, diffs []DiffView, outPath string) error {
	base := strings.TrimRight(cfg.SiteURL, "/")
	items := make([]map[string]any, 0, len(diffs))
	for _, d := range diffs {
		link := base + "/" + d.ReportURL
		badge := DiffBadgeLabel(d.Report)
		riskTag := string(d.Report.RiskLevel)
		summary := fmt.Sprintf("Critical: %d, High: %d, Medium: %d, Low: %d", d.Report.Summary.Critical, d.Report.Summary.High, d.Report.Summary.Medium, d.Report.Summary.Low)
		if IsIncompleteDiff(d.Report) {
			riskTag = "incomplete"
			summary = fmt.Sprintf("INCOMPLETE SCAN (%s) — one or more artifacts failed to parse", d.Report.ScanStatus)
		}
		tags := []string{d.TargetID, riskTag, d.Category}
		if d.Report.CorrelatedAlert {
			tags = append(tags, "correlated")
		}
		if len(d.Report.NotableRemovals) > 0 {
			tags = append(tags, "removals")
		}
		if d.Report.Retrospective {
			tags = append(tags, "retrospective")
		}
		retroPrefix := ""
		if d.Report.Retrospective {
			retroPrefix = "[RETROSPECTIVE] "
		}
		ext := map[string]any{
			"target_id":        d.TargetID,
			"from_version":     d.Report.FromVersion,
			"to_version":       d.Report.ToVersion,
			"risk_level":       riskTag,
			"scan_status":      d.Report.ScanStatus,
			"scan_warnings":    d.Report.ScanWarnings,
			"correlated_alert": d.Report.CorrelatedAlert,
			"retrospective":    d.Report.Retrospective,
			"analyzed_at":      d.GeneratedAt.UTC().Format(time.RFC3339),
			"summary":          d.Report.Summary,
			"findings":         d.Report.Findings,
			"notable_removals": d.Report.NotableRemovals,
		}
		if !d.Report.PublishedAt.IsZero() {
			ext["released_at"] = d.Report.PublishedAt.UTC().Format(time.RFC3339)
		}
		items = append(items, map[string]any{
			"id":             fmt.Sprintf("%s:%s", d.TargetID, d.Slug),
			"url":            link,
			"title":          fmt.Sprintf("%s[%s] %s %s → %s", retroPrefix, badge, d.TargetName, d.Report.FromVersion, d.Report.ToVersion),
			"date_published": d.GeneratedAt.UTC().Format(time.RFC3339),
			"tags":           tags,
			"summary":        summary,
			"_tagmark_watch": ext,
		})
	}
	payload := map[string]any{
		"version":       "https://jsonfeed.org/version/1.1",
		"title":         title,
		"home_page_url": cfg.SiteURL,
		"feed_url":      base + "/" + feedFilename,
		"description":   description,
		"items":         items,
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return os.WriteFile(outPath, append(b, '\n'), 0644)
}

// --- HTML Templates ---

var funcMap = template.FuncMap{
	"upper": strings.ToUpper,
	"join":  strings.Join,
	"humanBytes": func(n int64) string {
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
	},
	"sortedKeys": func(m map[string]string) []string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	},
	"deltaBytes": func(oldSz, newSz int64) string {
		d := newSz - oldSz
		sign := "+"
		if d < 0 {
			sign = ""
		}
		switch {
		case d >= 1024*1024 || d <= -1024*1024:
			return fmt.Sprintf("%s%.1f MB", sign, float64(d)/(1024*1024))
		case d >= 1024 || d <= -1024:
			return fmt.Sprintf("%s%.1f KB", sign, float64(d)/1024)
		default:
			return fmt.Sprintf("%s%d B", sign, d)
		}
	},
	"fmtTime": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	},
	"fmtDate": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format("2006-01-02")
	},
	"riskClass": func(s model.Severity) string {
		switch s {
		case model.SeverityCritical:
			return "badge-critical"
		case model.SeverityHigh:
			return "badge-high"
		case model.SeverityMedium:
			return "badge-medium"
		default:
			return "badge-info"
		}
	},
	"capSlice": func(s []string, max int) []string {
		if len(s) <= max {
			return s
		}
		return s[:max]
	},
	"isResignedDylib": func(f model.FileDiff) bool {
		if f.Kind != "dylib" || f.NewSize != f.OldSize {
			return false
		}
		d := f.NewEntropy - f.OldEntropy
		if d < 0 {
			d = -d
		}
		return d < 0.01
	},
	"countResignedDylibs": func(files []model.FileDiff) int {
		n := 0
		for _, f := range files {
			if f.Kind != "dylib" || f.NewSize != f.OldSize {
				continue
			}
			d := f.NewEntropy - f.OldEntropy
			if d < 0 {
				d = -d
			}
			if d < 0.01 {
				n++
			}
		}
		return n
	},
	"capAddedFiles": func(files []model.FileEntry, max int) []model.FileEntry {
		if len(files) <= max {
			return files
		}
		return files[:max]
	},
	"overflowAddedFiles": func(files []model.FileEntry, max int) int {
		if len(files) <= max {
			return 0
		}
		return len(files) - max
	},
	"capModifiedFiles": func(files []model.FileDiff, max int) []model.FileDiff {
		var out []model.FileDiff
		for _, f := range files {
			if IsSameSizeModified(f) {
				continue
			}
			out = append(out, f)
			if len(out) >= max {
				break
			}
		}
		return out
	},
	"overflowModifiedFiles": func(files []model.FileDiff, max int) int {
		n := 0
		for _, f := range files {
			if IsSameSizeModified(f) {
				continue
			}
			n++
		}
		if n <= max {
			return 0
		}
		return n - max
	},
	"humanizeLabel": func(s string) string {
		r := strings.NewReplacer(
			"input_monitoring", "input monitoring",
			"hardware_fingerprint", "hardware fingerprint",
			"network_recon", "network recon",
			"dynamic_loader", "dynamic loader",
			"disk_encryption", "disk encryption",
			"process_recon", "process recon",
			"credential_access", "credential access",
			"browser_data", "browser data",
		)
		return r.Replace(s)
	},
	"explainFinding":        ExplainFinding,
	"summarizeDiff":         SummarizeDiffOneLiner,
	"diffBadgeLabel":        DiffBadgeLabel,
	"diffBadgeClass":        DiffBadgeClass,
	"isIncompleteDiff":      IsIncompleteDiff,
	"isSameSizeModified":    IsSameSizeModified,
	"sameSizeModifiedFiles": SameSizeModifiedFiles,
	"shortHash":             ShortHash,
	"prettySource": func(s string) string {
		switch s {
		case "squirrel_json":
			return "Squirrel"
		case "sparkle_appcast":
			return "Sparkle"
		case "github_release":
			return "GitHub"
		case "json_api":
			return "Direct API"
		case "npm":
			return "npm"
		default:
			return s
		}
	},
	"prettyCategory": func(c string) string {
		switch strings.ToLower(c) {
		case "cli":
			return "CLI"
		case "desktop":
			return "Desktop"
		default:
			return c
		}
	},
	"cleanEndpointCount": func(eps []string) int {
		return len(CleanEndpoints(eps))
	},
	"plural": Plural,
	"opaqueClientCount": func(clients []MatrixClient) int {
		n := 0
		for _, c := range clients {
			if c.OpaqueHighEnt > 0 {
				n++
			}
		}
		return n
	},
	"verdictClass": func(tone string) string {
		switch tone {
		case "critical":
			return "tone-critical"
		case "high":
			return "tone-high"
		case "medium":
			return "tone-medium"
		default:
			return "tone-clean"
		}
	},
	"verdictBadgeClass": func(tone string) string {
		switch tone {
		case "critical":
			return "badge-critical"
		case "high":
			return "badge-high"
		case "medium":
			return "badge-medium"
		default:
			return "badge-clean"
		}
	},
	"noteToneClass": func(tone string) string {
		switch tone {
		case "critical":
			return "tone-critical"
		case "high":
			return "tone-high"
		case "medium":
			return "tone-medium"
		default:
			return "tone-clean"
		}
	},
	"riskTextClass": func(s model.Severity) string {
		switch s {
		case model.SeverityCritical:
			return "r-critical"
		case model.SeverityHigh:
			return "r-high"
		case model.SeverityMedium:
			return "r-medium"
		default:
			return "r-muted"
		}
	},
}

func renderTemplate(outPath, tmplSrc string, data any) error {
	t, err := template.New("page").Funcs(funcMap).Parse(sharedCSS + tmplSrc)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "page", data); err != nil {
		return err
	}
	return os.WriteFile(outPath, buf.Bytes(), 0644)
}

const sharedCSS = `{{define "styles"}}
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<meta name="color-scheme" content="light dark">
<script>try{var t=localStorage.getItem("color-scheme");if(t==="light"||t==="dark")document.querySelector('meta[name="color-scheme"]').content=t;}catch(e){}</script>
<style>
  :root {
    color-scheme: light dark;
    --bg: light-dark(#fafafb, #111214);
    --surface: light-dark(#ffffff, #17191c);
    --surface-2: light-dark(#f2f3f6, #1d2024);
    --surface-hover: light-dark(#f3f5f8, #1c1f24);
    --surface-group: light-dark(#eceef2, #141619);
    --border: light-dark(#d8dce3, #2a2d33);
    --border-subtle: light-dark(#e7eaef, #202329);
    --border-strong: light-dark(#bcc3ce, #343842);
    --text: light-dark(#15181e, #e6e8ec);
    --text-2: light-dark(#323743, #c5c9d2);
    --muted: light-dark(#555c6b, #9096a2);
    --quiet: light-dark(#646c7c, #828997);
    --accent: light-dark(#1f569c, #7aa2d4);
    --ok: light-dark(#1f6f47, #6ca982);
    --ok-bg: light-dark(rgba(31,111,71,.09), rgba(108,169,130,.12));
    --ok-border: light-dark(rgba(31,111,71,.28), rgba(108,169,130,.3));
    --critical: light-dark(#b92d38, #e06c75);
    --critical-bg: light-dark(rgba(185,45,56,.08), rgba(224,108,117,.13));
    --critical-border: light-dark(rgba(185,45,56,.28), rgba(224,108,117,.35));
    --high: light-dark(#a95314, #d98b54);
    --high-bg: light-dark(rgba(169,83,20,.08), rgba(217,139,84,.13));
    --high-border: light-dark(rgba(169,83,20,.28), rgba(217,139,84,.35));
    --medium: light-dark(#85650c, #cbb05a);
    --medium-bg: light-dark(rgba(133,101,12,.09), rgba(203,176,90,.12));
    --medium-border: light-dark(rgba(133,101,12,.28), rgba(203,176,90,.3));
    --info: light-dark(#555c6b, #9096a2);
    --info-bg: light-dark(rgba(85,92,107,.08), rgba(144,150,162,.1));
    --info-border: light-dark(rgba(85,92,107,.24), rgba(144,150,162,.25));
    --selection-bg: light-dark(rgba(31,86,156,.18), rgba(122,162,212,.28));
    --row-hover: light-dark(rgba(0,0,0,.025), rgba(255,255,255,.02));
    --terminal-bg: light-dark(#f4f5f7, #0c0d0f);
    --terminal-comment: light-dark(#646c7c, #7c8494);
    --backdrop: light-dark(rgba(15,18,24,.42), rgba(7,8,10,.72));
    --shadow: light-dark(rgba(15,18,24,.16), rgba(0,0,0,.38));
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
    accent-color: var(--accent);
  }
  :root:has(> head > meta[name="color-scheme"][content="dark"]) { color-scheme: dark; }
  :root:has(> head > meta[name="color-scheme"][content="light"]) { color-scheme: light; }
  .show-when-dark { display: none; }
  .show-when-light { display: inline; }
  @media (prefers-color-scheme: dark) {
    :root:not(:has(> head > meta[name="color-scheme"][content="light"])) .show-when-dark { display: inline; }
    :root:not(:has(> head > meta[name="color-scheme"][content="light"])) .show-when-light { display: none; }
  }
  :root:has(> head > meta[name="color-scheme"][content="dark"]) .show-when-dark { display: inline; }
  :root:has(> head > meta[name="color-scheme"][content="dark"]) .show-when-light { display: none; }
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  ::selection { background: var(--selection-bg); color: var(--text); }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 3px; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 15px;
    line-height: 1.55;
    overflow-wrap: break-word;
    -webkit-font-smoothing: antialiased;
  }
  :where(a, code) { overflow-wrap: anywhere; }
  h1, h2 { text-wrap: balance; }
  a { color: var(--accent); text-decoration: none; text-underline-offset: 3px; }
  a:hover { text-decoration: underline; }
  code { font-family: var(--mono); font-size: 0.85em; background: var(--surface-2); padding: 1px 5px; border-radius: 4px; }
  .nowrap { white-space: nowrap; }
  .skip-link {
    position: absolute; left: -9999px; top: 8px;
    background: var(--surface-2); color: var(--text); border: 1px solid var(--accent);
    padding: 6px 12px; border-radius: 6px; font-size: 0.85rem; z-index: 100;
  }
  .skip-link:focus { left: 16px; }
  .wrap { max-width: 1020px; margin: 0 auto; padding: 26px 20px 64px; }

  /* Header & Navigation */
  header.top {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 10px 20px; padding-bottom: 14px; border-bottom: 1px solid var(--border); margin-bottom: 22px;
  }
  .brand-name {
    display: inline-flex; align-items: center; gap: 9px;
    font-size: 1.06rem; font-weight: 650; letter-spacing: -0.02em; color: var(--text);
    text-decoration: none; white-space: nowrap;
  }
  .brand-mark { display: block; flex-shrink: 0; }
  .brand-name:hover { color: var(--text); text-decoration: none; }
  nav.links { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 18px; font-size: 0.87rem; }
  nav.links a { color: var(--muted); white-space: nowrap; padding-bottom: 3px; border-bottom: 1.5px solid transparent; }
  nav.links a:hover { color: var(--text); text-decoration: none; }
  nav.links a[aria-current="page"] { color: var(--text); font-weight: 550; border-bottom-color: var(--accent); }
  nav.links a.nav-ext { color: var(--quiet); }
  nav.links a.nav-ext:hover { color: var(--text); }

  /* Breadcrumb & Page Titles */
  .crumb {
    display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between;
    gap: 6px 16px; font-size: 0.82rem; color: var(--muted); margin: -8px 0 16px;
  }
  .crumb a { color: var(--muted); }
  .crumb a:hover { color: var(--text); }
  .crumb-sep { margin: 0 6px; color: var(--quiet); }
  .page-head {
    display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between;
    gap: 8px 16px; margin: 0 0 10px;
  }
  h1.page-title {
    margin: 0; font-size: 1.55rem; font-weight: 650; letter-spacing: -0.025em;
    line-height: 1.25; color: var(--text);
  }
  h1.page-title code {
    background: transparent; padding: 0; color: var(--muted); font-weight: 500;
    font-size: 0.72em; margin-left: 4px;
  }
  .lead { color: var(--muted); max-width: 72ch; margin: 0 0 16px; font-size: 0.95rem; }
  h2 { font-size: 1.04rem; font-weight: 650; letter-spacing: -0.01em; color: var(--text); margin: 34px 0 12px; }
  .section-head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 10px; margin: 34px 0 12px; }
  .section-head h2 { margin: 0; }
  .section-note { font-size: 0.83rem; color: var(--muted); margin: -6px 0 14px; max-width: 76ch; }

  /* Status & Callout Panels (hairline 1px borders, no thick side-tabs) */
  .status-line {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 16px;
    padding: 8px 0 18px; border-bottom: 1px solid var(--border); margin-bottom: 28px;
    font-size: 0.84rem; color: var(--muted);
  }
  .status-line strong { color: var(--text); font-weight: 500; }
  .health-dot { display: inline-block; width: 7px; height: 7px; border-radius: 999px; background: var(--ok); margin-right: 7px; vertical-align: middle; }
  .health-dot.err { background: var(--critical); }

  .context-note {
    background: var(--surface); border: 1px solid var(--border); border-radius: 6px;
    padding: 11px 14px; margin: 0 0 12px; font-size: 0.85rem; color: var(--text-2); line-height: 1.5;
    display: flex; flex-direction: column; gap: 8px;
  }
  .context-note p { margin: 0; }
  .context-note strong { color: var(--text); }
  .note-box {
    background: var(--surface); border: 1px solid var(--border); border-radius: 6px;
    padding: 12px 15px; margin: 0 0 18px; font-size: 0.87rem; color: var(--text-2); line-height: 1.5;
  }
  .note-head { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; color: var(--text); }
  .note-body { margin: 0; color: var(--muted); max-width: 78ch; }
  .tone-dot { width: 8px; height: 8px; border-radius: 999px; flex-shrink: 0; background: var(--ok); }
  .tone-dot.tone-critical { background: var(--critical); }
  .tone-dot.tone-high { background: var(--high); }
  .tone-dot.tone-medium { background: var(--medium); }
  .tone-dot.tone-clean { background: var(--ok); }

  /* Badges & Restrained Status Text */
  .badge {
    display: inline-block; font-family: var(--mono); font-size: 0.7rem; font-weight: 700;
    padding: 2px 8px; border-radius: 999px; letter-spacing: 0.04em; white-space: nowrap; flex-shrink: 0;
  }
  .badge-critical { color: var(--critical); background: var(--critical-bg); border: 1px solid var(--critical-border); }
  .badge-high { color: var(--high); background: var(--high-bg); border: 1px solid var(--high-border); }
  .badge-medium { color: var(--medium); background: var(--medium-bg); border: 1px solid var(--medium-border); }
  .badge-info { color: var(--info); background: var(--info-bg); border: 1px solid var(--info-border); }
  .badge-clean { color: var(--ok); background: var(--ok-bg); border: 1px solid var(--ok-border); }
  .diff-badges { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; flex-shrink: 0; }
  .risk-text { font-family: var(--mono); font-size: 0.76rem; font-weight: 600; white-space: nowrap; }
  .risk-text.r-critical { color: var(--critical); }
  .risk-text.r-high { color: var(--high); }
  .risk-text.r-medium { color: var(--medium); }
  .risk-text.r-muted { color: var(--muted); font-weight: 500; }
  .risk-text.r-ok { color: var(--ok); font-weight: 500; }
  .tag-quiet { font-family: var(--mono); font-size: 0.72rem; color: var(--muted); white-space: nowrap; }
  .sens-tag { font-family: var(--mono); font-size: 0.74rem; font-weight: 600; color: var(--high); letter-spacing: 0.02em; white-space: nowrap; }

  /* Tables: Key-Value & Data Tables */
  .kv-table {
    width: 100%; border-collapse: collapse; border-top: 1px solid var(--border); border-bottom: 1px solid var(--border);
    margin: 0 0 24px; font-size: 0.87rem; background: transparent;
  }
  .kv-table th, .kv-table td { padding: 8px 10px; border-bottom: 1px solid var(--border-subtle); text-align: left; vertical-align: top; }
  .kv-table th:first-child, .kv-table td:first-child { padding-left: 0; }
  .kv-table th:last-child, .kv-table td:last-child { padding-right: 0; }
  .kv-table tr:last-child th, .kv-table tr:last-child td { border-bottom: none; }
  .kv-table th { width: 210px; background: transparent; color: var(--muted); font-family: var(--sans); font-size: 0.82rem; font-weight: 500; }
  .kv-table td { color: var(--text); overflow-wrap: anywhere; }

  .clients-wrap { overflow-x: auto; border-top: 1px solid var(--border); border-bottom: 1px solid var(--border); }
  table.clients-table {
    width: 100%; border-collapse: collapse; background: transparent; border: none;
    font-size: 0.88rem; font-variant-numeric: tabular-nums;
  }
  table.clients-table th {
    background: transparent; color: var(--muted); font-family: var(--sans); font-size: 0.78rem;
    font-weight: 500; padding: 9px 10px; border-bottom: 1px solid var(--border);
    text-align: left; white-space: nowrap;
  }
  table.clients-table th:first-child, table.clients-table td:first-child { padding-left: 0; }
  table.clients-table th:last-child, table.clients-table td:last-child { padding-right: 0; }
  table.clients-table td { padding: 10px 10px; border-bottom: 1px solid var(--border-subtle); vertical-align: middle; }
  table.clients-table tbody tr:last-child td { border-bottom: none; }
  table.clients-table tbody tr:hover td { background: var(--row-hover); }
  .cell-nowrap { white-space: nowrap; }
  .cell-nowrap code { overflow-wrap: normal; white-space: nowrap; }
  .client-name { font-weight: 600; color: var(--text); }
  .client-sub { font-size: 0.78rem; color: var(--muted); }
  .num { text-align: right; font-family: var(--mono); font-size: 0.82rem; color: var(--muted); white-space: nowrap; }
  .num strong { color: var(--text); font-weight: 500; }
  .ver-mono { font-family: var(--mono); font-size: 0.82rem; color: var(--text); white-space: nowrap; }
  .row-actions { white-space: nowrap; text-align: right; font-size: 0.84rem; }
  .row-actions a.muted-link { color: var(--muted); margin-left: 10px; }
  .row-actions a.muted-link:hover { color: var(--text); }

  /* Filter Tabs & Flat Lists */
  .filter-tabs { display: flex; gap: 18px; border-bottom: 1px solid var(--border); margin-bottom: 4px; flex-wrap: wrap; }
  .filter-tab {
    background: none; border: none; border-bottom: 2px solid transparent; padding: 6px 0 8px;
    margin-bottom: -1px; color: var(--muted); font-family: var(--sans); font-size: 0.85rem; cursor: pointer;
  }
  .filter-tab:hover { color: var(--text); }
  .filter-tab.active { color: var(--text); border-bottom-color: var(--accent); font-weight: 550; }
  .flat-list { display: flex; flex-direction: column; }
  .flat-row {
    display: flex; align-items: baseline; justify-content: space-between; gap: 16px;
    padding: 13px 0; border-bottom: 1px solid var(--border-subtle);
  }
  .flat-row:last-child { border-bottom: none; }
  .flat-main { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
  .flat-title { font-weight: 600; color: var(--text); font-size: 0.93rem; }
  .flat-title code { background: transparent; padding: 0; color: var(--muted); font-weight: 500; font-size: 0.86rem; }
  .flat-summary { font-size: 0.86rem; color: var(--text-2); overflow-wrap: anywhere; }
  .flat-meta { font-size: 0.78rem; color: var(--muted); overflow-wrap: anywhere; }
  .flat-right { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
  .empty-note { padding: 18px 0; font-size: 0.88rem; color: var(--muted); border-bottom: 1px solid var(--border-subtle); }

  /* Findings, Capabilities & Disclosures */
  .finding-list { border-top: 1px solid var(--border); }
  .finding-row { padding: 13px 0; border-bottom: 1px solid var(--border-subtle); display: flex; flex-direction: column; gap: 5px; min-width: 0; }
  .finding-row-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 12px; min-width: 0; }
  .finding-row-title { font-weight: 600; color: var(--text); font-size: 0.92rem; overflow-wrap: anywhere; }
  .finding-row-meta { font-family: var(--mono); font-size: 0.77rem; color: var(--muted); overflow-wrap: anywhere; }
  .finding-row-why { font-size: 0.85rem; color: var(--muted); max-width: 78ch; overflow-wrap: break-word; }
  details.ev-details { margin-top: 2px; font-size: 0.8rem; min-width: 0; }
  details.ev-details summary { cursor: pointer; color: var(--accent); font-family: var(--mono); font-size: 0.76rem; list-style: none; display: inline-block; }
  details.ev-details summary::-webkit-details-marker { display: none; }
  details.ev-details summary:hover { text-decoration: underline; }
  .ev-grid {
    margin-top: 6px; padding: 8px 12px; background: var(--surface); border: 1px solid var(--border-subtle);
    border-radius: 5px; font-family: var(--mono); font-size: 0.76rem; color: var(--muted);
    display: flex; flex-direction: column; gap: 3px; overflow-wrap: anywhere;
  }
  .ev-grid strong { color: var(--text); font-weight: 500; }

  .flat-section { border-top: 1px solid var(--border); }
  .cap-row { padding: 12px 0; border-bottom: 1px solid var(--border-subtle); display: flex; flex-direction: column; gap: 4px; min-width: 0; }
  .cap-row-head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 6px 12px; }
  .cap-row-name { font-weight: 600; color: var(--text); font-size: 0.92rem; }
  .cap-row-prompt { font-size: 0.82rem; color: var(--text-2); border-left: 1px solid var(--border-strong); padding-left: 10px; margin: 2px 0; }

  details.disclosure {
    background: var(--surface); border: 1px solid var(--border); border-radius: 6px;
    padding: 9px 14px; margin-top: 12px;
  }
  details.disclosure summary {
    cursor: pointer; font-family: var(--mono); font-size: 0.81rem; color: var(--muted);
    list-style: none; display: flex; align-items: center; justify-content: space-between; gap: 8px;
  }
  details.disclosure summary::-webkit-details-marker { display: none; }
  details.disclosure summary::after { content: "▸"; font-size: 0.9rem; color: var(--accent); }
  details.disclosure[open] summary::after { content: "▾"; }
  details.disclosure[open] summary { color: var(--text); margin-bottom: 10px; }

  /* Feeds & Docs */
  .feeds-section { margin-top: 34px; padding-top: 8px; }
  .feeds-list { border-top: 1px solid var(--border); }
  .feed-line {
    display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 8px 16px;
    padding: 10px 0; border-bottom: 1px solid var(--border-subtle); font-size: 0.86rem;
  }
  .feed-line-left { display: flex; flex-wrap: wrap; gap: 4px 10px; align-items: baseline; }
  .feed-line-left strong { color: var(--text); font-weight: 550; }
  .feed-line-left span { color: var(--muted); font-size: 0.83rem; }
  .feed-line-actions { display: flex; align-items: center; gap: 12px; font-family: var(--mono); font-size: 0.78rem; }
  .btn-link {
    background: none; border: none; padding: 0; color: var(--accent); font-family: var(--mono);
    font-size: 0.78rem; cursor: pointer;
  }
  .btn-link:hover { text-decoration: underline; }
  .doc-p { color: var(--text-2); max-width: 74ch; margin: 0 0 12px; font-size: 0.92rem; }
  .doc-list { margin: 0 0 16px; padding-left: 20px; color: var(--text-2); max-width: 74ch; font-size: 0.9rem; display: flex; flex-direction: column; gap: 6px; }
  .doc-list strong { color: var(--text); }
  .terminal {
    background: var(--terminal-bg); border: 1px solid var(--border); border-radius: 6px;
    padding: 14px 16px; font-family: var(--mono); font-size: 0.81rem; line-height: 1.65;
    overflow-x: auto; color: var(--text); margin: 0;
  }
  .terminal .c { color: var(--terminal-comment); }
  .terminal .p { color: var(--accent); user-select: none; }

  /* Comparison Matrix (Desktop sticky table + Mobile single-column scannable list) */
  .matrix-legend {
    background: var(--surface); border: 1px solid var(--border); border-radius: 6px;
    padding: 11px 14px; margin-bottom: 16px; display: flex; flex-direction: column; gap: 6px;
  }
  .matrix-legend-items {
    display: flex; flex-wrap: wrap; align-items: center; gap: 8px 18px;
    font-family: var(--mono); font-size: 0.77rem; color: var(--text);
  }
  .matrix-legend-note { font-size: 0.82rem; color: var(--muted); margin: 0; line-height: 1.45; }
  .matrix-shell { container: matrix / inline-size; }
  .matrix-wrap {
    overflow-x: auto; max-inline-size: 100%;
    border: 1px solid var(--border); border-radius: 6px; background: var(--surface);
  }
  .matrix-wrap table {
    width: 100%; border: none; border-collapse: separate; border-spacing: 0;
    background: var(--surface); font-size: 0.85rem;
  }
  .matrix-wrap thead th {
    background: var(--surface-2); font-family: var(--mono); font-size: 0.74rem;
    text-transform: uppercase; color: var(--muted); padding: 8px 8px;
    border-bottom: 1px solid var(--border);
  }
  .matrix-wrap th, .matrix-wrap td { border-bottom: 1px solid var(--border-subtle); padding: 7px 8px; }
  .matrix-wrap tbody tr:last-child th, .matrix-wrap tbody tr:last-child td { border-bottom: none; }
  .matrix-wrap thead th.corner {
    position: sticky; inset-inline-start: 0; z-index: 4; background: var(--surface-2);
    border-right: 1px solid var(--border); min-width: 210px; text-align: left; padding-left: 12px;
  }
  .matrix-wrap tbody th[scope="row"] {
    position: sticky; inset-inline-start: 0; z-index: 2; background: var(--surface);
    border-right: 1px solid var(--border); font-family: var(--sans); text-transform: none;
    color: var(--text); font-weight: 500; min-width: 210px; text-align: left; padding-left: 12px;
  }
  .matrix-row-head { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; }
  .matrix-wrap tbody tr:hover th[scope="row"],
  .matrix-wrap tbody tr:hover td { background: var(--surface-hover); }
  .matrix-wrap .group-head {
    text-align: center; font-size: 0.7rem; letter-spacing: 0.07em; color: var(--muted);
    background: var(--surface-group); padding: 6px 8px; border-bottom: 1px solid var(--border);
  }
  .matrix-wrap .group-head.cli-group { color: var(--accent); }
  .matrix-wrap .group-sep { border-left: 2px solid var(--border-strong); }
  .cell-yes, .cell-yes-std, .cell-no { text-align: center; }
  .cell-no { color: var(--quiet); }
  .dot-btn {
    background: transparent; border: 1px solid transparent; border-radius: 999px;
    width: 30px; height: 30px; display: inline-flex; align-items: center; justify-content: center;
    cursor: pointer; padding: 0; color: inherit;
    transition: background 0.12s ease, border-color 0.12s ease;
  }
  .dot-mark {
    width: 9px; height: 9px; border-radius: 999px; display: inline-block; flex-shrink: 0;
  }
  .dot-btn.sens .dot-mark { background: var(--high); }
  .dot-btn.std .dot-mark { background: var(--accent); }
  .dot-client { display: none; }
  .row-meta { display: inline-flex; align-items: baseline; gap: 8px; flex-shrink: 0; }
  .row-count { display: none; font-family: var(--mono); font-size: 0.74rem; color: var(--muted); }
  .chip-name { display: none; }
  .count-chip { display: inline-flex; align-items: center; gap: 7px; text-decoration: none; }
  .count-chip:hover { text-decoration: none; }
  .dot-btn:hover { background: var(--surface-2); border-color: var(--border-strong); }

  /* Matrix Dialog */
  .cap-dialog {
    background: var(--surface); color: var(--text); border: 1px solid var(--border-strong);
    border-radius: 8px; padding: 0; max-width: 520px; width: calc(100vw - 32px);
    box-shadow: 0 4px 14px var(--shadow);
  }
  .cap-dialog:modal { overscroll-behavior: contain; }
  .cap-dialog::backdrop { background: var(--backdrop); backdrop-filter: blur(2px); }
  .cap-dialog-inner { padding: 18px 20px; display: flex; flex-direction: column; gap: 13px; }
  .cap-dialog-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
  .cap-dialog-title { margin: 0; font-size: 1.05rem; font-weight: 650; color: var(--text); line-height: 1.3; }
  .cap-dialog-sub { font-family: var(--mono); font-size: 0.76rem; color: var(--muted); margin-top: 3px; }
  .cap-dialog-close {
    background: var(--surface-2); border: 1px solid var(--border); color: var(--muted);
    font-family: var(--mono); font-size: 0.78rem; padding: 5px 10px; border-radius: 5px; cursor: pointer; flex-shrink: 0;
  }
  .cap-dialog-close:hover { color: var(--text); border-color: var(--accent); }
  .cap-dialog-desc { font-size: 0.85rem; color: var(--text-2); margin: 0; line-height: 1.5; }
  .cap-dialog-section { display: flex; flex-direction: column; gap: 5px; }
  .cap-dialog-label { font-family: var(--mono); font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
  .cap-dialog-keys { display: flex; flex-wrap: wrap; gap: 6px; }
  .cap-vendor { font-size: 0.82rem; color: var(--text-2); background: var(--surface-2); padding: 7px 10px; border-radius: 5px; border: 1px solid var(--border); }
  .cap-dialog-foot { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding-top: 10px; border-top: 1px solid var(--border); font-family: var(--mono); font-size: 0.78rem; }

  /* Responsive Container Queries */
  .table-shell { container: table / inline-size; }
  @container matrix (width < 640px) {
    .matrix-wrap { overflow: visible; border: none; border-radius: 0; background: transparent; }
    .matrix-wrap table, .matrix-wrap tbody { display: block; width: 100%; background: transparent; }
    .matrix-wrap thead { display: none; }
    .matrix-wrap tbody tr {
      display: flex; flex-wrap: wrap; align-items: center; gap: 7px 8px;
      padding: 13px 0 15px; border-bottom: 1px solid var(--border);
    }
    .matrix-wrap tbody tr:first-child { border-top: 1px solid var(--border); }
    .matrix-wrap tbody tr:hover th[scope="row"],
    .matrix-wrap tbody tr:hover td { background: transparent; }
    .matrix-wrap tbody th[scope="row"] {
      flex: 1 0 100%; display: block; position: static; min-width: 0; background: transparent;
      border: none; padding: 0 0 3px; font-size: 0.94rem; font-weight: 600;
    }
    .row-count { display: inline; }
    .matrix-wrap tbody td.cell-no { display: none; }
    .matrix-wrap tbody td.cell-yes,
    .matrix-wrap tbody td.cell-yes-std,
    .matrix-wrap tbody td.cell-has-count {
      display: inline-flex; align-items: center; padding: 0; border: none; text-align: left;
    }
    .matrix-wrap tbody td.group-sep { border-left: none; }
    .dot-btn {
      width: auto; height: auto; min-height: 36px; padding: 6px 11px; gap: 7px;
      background: var(--surface); border: 1px solid var(--border); border-radius: 6px;
      font-family: var(--sans); font-size: 0.82rem; font-weight: 500; color: var(--text);
    }
    .dot-btn:hover { background: var(--surface-2); border-color: var(--accent); }
    .dot-client { display: inline; }
    .count-chip {
      min-height: 36px; padding: 5px 10px;
      background: var(--surface); border: 1px solid var(--border); border-radius: 6px;
      font-family: var(--sans); font-size: 0.82rem; font-weight: 500; color: var(--text);
    }
    .count-chip:hover { background: var(--surface-2); border-color: var(--accent); }
    .chip-name { display: inline; }
  }
  @container table (width < 580px) {
    .clients-wrap { overflow: visible; }
    table.data-table, table.data-table tbody { display: block; width: 100%; }
    table.data-table thead { display: none; }
    table.data-table tbody tr {
      display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 14px;
      padding: 11px 0; border-bottom: 1px solid var(--border-subtle);
    }
    table.data-table tbody tr:last-child { border-bottom: none; }
    table.data-table tbody td {
      display: inline-flex; flex-wrap: wrap; align-items: baseline; gap: 4px 6px;
      padding: 0 !important; border: none; text-align: left !important; font-size: 0.82rem;
      max-width: 100%; overflow-wrap: anywhere;
    }
    table.data-table tbody td.cell-nowrap,
    table.data-table tbody td.cell-nowrap code { white-space: normal; overflow-wrap: anywhere; }
    table.data-table tbody td.cell-path { flex: 1 0 100%; order: -1; margin-bottom: 2px; font-size: 0.84rem; }
    table.data-table tbody td.cell-span { flex: 1 0 100%; }
    table.data-table tbody td[data-label]::before {
      content: attr(data-label); color: var(--muted); font-family: var(--sans); font-size: 0.74rem;
    }
  }

  @media (pointer: coarse) {
    .filter-tab { min-block-size: 44px; display: inline-flex; align-items: center; }
    .cap-dialog-close { min-block-size: 40px; min-inline-size: 44px; }
    details.disclosure summary { min-block-size: 40px; }
    .matrix-wrap tbody td.cell-yes .dot-btn,
    .matrix-wrap tbody td.cell-yes-std .dot-btn,
    .count-chip { min-block-size: 40px; }
  }
  @media (max-width: 680px) {
    .col-hide-sm { display: none; }
    .flat-row { flex-direction: column; gap: 6px; }
    h1.page-title { font-size: 1.38rem; }
    h1.page-title code { display: block; margin-left: 0; margin-top: 2px; font-size: 0.92rem; }
    nav.links { gap: 6px 14px; font-size: 0.85rem; }
  }
  @media (max-width: 640px) {
    table.kv-table, .kv-table tbody, .kv-table tr, .kv-table th, .kv-table td {
      display: block; width: 100% !important;
    }
    .kv-table tr { padding: 9px 0; border-bottom: 1px solid var(--border-subtle); }
    .kv-table tr:last-child { border-bottom: none; }
    .kv-table th { padding: 0 0 3px !important; border: none; font-size: 0.78rem; color: var(--muted); }
    .kv-table td { padding: 0 !important; border: none; }
    .terminal { white-space: pre-wrap; overflow-wrap: anywhere; font-size: 0.79rem; }
  }
  @media (max-width: 420px) {
    .wrap { padding: 20px 14px 56px; }
    .tag-quiet { white-space: normal; overflow-wrap: anywhere; }
    .clients-table th, .clients-table td { padding-left: 6px; padding-right: 6px; }
    .clients-table th:first-child, .clients-table td:first-child { padding-left: 0; }
    .clients-table th:last-child, .clients-table td:last-child { padding-right: 0; }
  }
  footer {
    margin-top: 48px; padding-top: 18px; border-top: 1px solid var(--border);
    color: var(--muted); font-size: 0.8rem; font-family: var(--mono);
    display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px 16px;
  }
  .theme-toggle { font-size: 0.8rem; color: var(--muted); }
  .theme-toggle:hover { color: var(--text); }
</style>
{{end}}{{define "brandMark"}}<svg class="brand-mark" width="22" height="22" viewBox="11 11 42 42" fill="none" aria-hidden="true"><path d="M 47.91 33.67 A 16 16 0 1 1 30.33 16.09" stroke="currentColor" stroke-width="6" stroke-linecap="round"/><rect x="35.31" y="16.69" width="16" height="8" rx="3" transform="rotate(45 43.31 20.69)" fill="#ef5b3a"/></svg>{{end}}{{define "themeScript"}}
<script>
(() => {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const apply = (val) => {
    if (meta) meta.content = (val === 'light' || val === 'dark') ? val : 'light dark';
  };
  document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const sys = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
      let stored = null;
      try { stored = localStorage.getItem('color-scheme'); } catch (e) {}
      const rendered = (stored === 'light' || stored === 'dark') ? stored : sys;
      const target = rendered === 'dark' ? 'light' : 'dark';
      if (target === sys) {
        try { localStorage.removeItem('color-scheme'); } catch (e) {}
        apply('light dark');
      } else {
        try { localStorage.setItem('color-scheme', target); } catch (e) {}
        apply(target);
      }
    });
  });
  window.addEventListener('storage', (e) => {
    if (e.key === 'color-scheme') apply(e.newValue);
  });
})();
</script>
{{end}}`

const indexTmpl = `{{define "page"}}<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Site.SiteTitle}} — Independent Security &amp; Binary Changelog for AI Clients</title>
  <meta name="description" content="{{.Site.SiteDescription}}">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="{{.Site.SiteTitle}}">
  <meta property="og:title" content="{{.Site.SiteTitle}} — Independent Security &amp; Binary Changelog for AI Clients">
  <meta property="og:description" content="{{.Site.SiteDescription}}">
  <meta property="og:url" content="{{.Site.SiteURL}}/">
  <meta property="og:image" content="{{.Site.SiteURL}}/og-image.png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="{{.Site.SiteTitle}} — AI Client Binary &amp; Telemetry Diffs">
  <meta name="twitter:description" content="{{.Site.SiteDescription}}">
  <meta name="twitter:image" content="{{.Site.SiteURL}}/og-image.png">
  <link rel="alternate" type="application/rss+xml" title="{{.Site.SiteTitle}} — High &amp; Critical Alerts" href="alerts.xml">
  <link rel="alternate" type="application/rss+xml" title="{{.Site.SiteTitle}} — All Releases" href="feed.xml">
  <link rel="alternate" type="application/feed+json" title="{{.Site.SiteTitle}} JSON Feed" href="feed.json">
  {{template "styles"}}
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<div class="wrap">
  <header class="top">
    <a class="brand-name" href="index.html">{{template "brandMark"}}<span>{{.Site.SiteTitle}}</span></a>
    <nav class="links" aria-label="Primary">
      <a href="matrix.html">Compare</a>
      <a href="about.html">How it works</a>
      <a href="#subscribe">Alerts</a>
      <a class="nav-ext" href="https://github.com/tagmark-dev/tagmark-watch">GitHub <span aria-hidden="true">↗</span></a>
    </nav>
  </header>

  <main id="main">
  <div class="page-head">
    <h1 class="page-title">AI client release security changelog</h1>
  </div>
  <p class="lead">Independent static diffs of binary, permission, signing, and telemetry changes across AI desktop apps and CLIs.</p>

  {{if .Health}}{{if not .Health.UpdatedAt.IsZero}}
  <div class="status-line">
    <span>
      <span class="health-dot {{if gt .ErrorCount 0}}err{{end}}"></span>
      {{if eq .ErrorCount 0}}
        <strong>{{.HealthyCount}}/{{len .Targets}}</strong> upstream feeds healthy
      {{else}}
        <strong>{{.HealthyCount}}/{{len .Targets}}</strong> healthy · <span style="color:var(--critical)">{{.ErrorCount}} failing</span>
      {{end}}
    </span>
    <span>Last upstream check: {{fmtTime .Health.UpdatedAt}}</span>
  </div>
  {{end}}{{end}}

  <div class="section-head" style="margin-top:0">
    <h2>Tracked clients ({{len .Targets}})</h2>
    <a href="matrix.html" style="font-size:.85rem">Compare clients</a>
  </div>
  <div class="clients-wrap">
    <table class="clients-table">
      <thead>
        <tr>
          <th>Client</th>
          <th class="col-hide-sm">Type</th>
          <th>Version</th>
          <th class="col-hide-sm" style="text-align:right">Entitlements</th>
          <th class="col-hide-sm" style="text-align:right">High-entropy</th>
          <th>Latest diff</th>
          <th class="col-hide-sm" style="text-align:right">Report</th>
        </tr>
      </thead>
      <tbody>
        {{range .Targets}}
        <tr>
          <td>
            <a class="client-name" href="{{.TargetPageURL}}">{{.Config.Name}}</a>
            <div class="client-sub">{{.Config.Vendor}} · {{prettySource .Config.Source.Type}}</div>
          </td>
          <td class="client-sub col-hide-sm">{{prettyCategory .Config.Category}}</td>
          <td class="ver-mono">{{if .Snapshot}}v{{.Snapshot.Version}}{{else}}—{{end}}</td>
          <td class="num col-hide-sm">{{if .Snapshot}}<strong>{{len .Snapshot.Entitlements}}</strong>{{else}}—{{end}}</td>
          <td class="num col-hide-sm">{{if .Snapshot}}<strong>{{.Snapshot.Stats.OpaqueHighEnt}}</strong>{{else}}—{{end}}</td>
          <td>
            {{if .Diffs}}
              {{$latestRep := (index .Diffs 0).Report}}
              {{if isIncompleteDiff $latestRep}}
                <a class="risk-text r-high" href="{{.LatestDiffURL}}">INCOMPLETE</a>
              {{else if or $latestRep.CorrelatedAlert (eq $latestRep.RiskLevel "critical")}}
                <a class="risk-text r-critical" href="{{.LatestDiffURL}}">{{diffBadgeLabel $latestRep}}</a>
              {{else if eq $latestRep.RiskLevel "high"}}
                <a class="risk-text r-high" href="{{.LatestDiffURL}}">HIGH</a>
              {{else if eq $latestRep.RiskLevel "medium"}}
                <a class="risk-text r-medium" href="{{.LatestDiffURL}}">MEDIUM</a>
              {{else if gt (len $latestRep.NotableRemovals) 0}}
                <a class="risk-text r-ok" href="{{.LatestDiffURL}}">Removals</a>
              {{else}}
                <a class="risk-text r-muted" href="{{.LatestDiffURL}}">Routine</a>
              {{end}}
            {{else if .Snapshot}}
              {{if and .Snapshot.ScanStatus (ne .Snapshot.ScanStatus "COMPLETE")}}
                <span class="risk-text r-high">INCOMPLETE</span>
              {{else}}
                <span class="risk-text r-muted">Baseline</span>
              {{end}}
            {{else}}
              <span class="risk-text r-muted">Pending</span>
            {{end}}
          </td>
          <td class="row-actions col-hide-sm">
            <a href="{{.TargetPageURL}}">View report</a>
          </td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </div>

  <h2>Recent release diffs ({{len .Diffs}})</h2>
  {{if .Diffs}}
  <div class="filter-tabs" role="group" aria-label="Filter diffs">
    <button class="filter-tab active" data-filter="all">All</button>
    <button class="filter-tab" data-filter="elevated">Critical &amp; High</button>
    <button class="filter-tab" data-filter="desktop">Desktop</button>
    <button class="filter-tab" data-filter="cli">CLI</button>
  </div>
  <div class="flat-list" id="diff-list">
    {{range .Diffs}}
    <div class="flat-row" data-risk="{{.Report.RiskLevel}}" data-cat="{{.Category}}">
      <div class="flat-main">
        <a class="flat-title" href="{{.ReportURL}}">{{.TargetName}} <code>{{.Report.FromVersion}} → {{.Report.ToVersion}}</code></a>
        <div class="flat-summary">{{humanizeLabel (summarizeDiff .Report)}}</div>
        <div class="flat-meta">
          {{if not .Report.PublishedAt.IsZero}}Released {{fmtDate .Report.PublishedAt}} · Scanned {{fmtDate .GeneratedAt}}{{else}}Scanned {{fmtTime .GeneratedAt}}{{end}}{{if .Report.Retrospective}} · Retrospective{{end}}{{if .Report.FrameworkMigration}} · Framework migration{{end}}
        </div>
      </div>
      <div class="flat-right">
        {{if isIncompleteDiff .Report}}
          <span class="badge badge-high">INCOMPLETE</span>
        {{else if or .Report.CorrelatedAlert (eq .Report.RiskLevel "critical")}}
          <span class="badge badge-critical">{{diffBadgeLabel .Report}}</span>
        {{else if eq .Report.RiskLevel "high"}}
          <span class="badge badge-high">HIGH</span>
        {{else if eq .Report.RiskLevel "medium"}}
          <span class="risk-text r-medium">MEDIUM</span>
        {{else if gt (len .Report.NotableRemovals) 0}}
          <span class="risk-text r-ok">Removals</span>
        {{else}}
          <span class="risk-text r-muted">Routine</span>
        {{end}}
      </div>
    </div>
    {{end}}
    <div id="diff-empty" class="empty-note" hidden>No release diffs match this filter yet (CLI targets currently have initial baselines; diffs will appear when their next release ships).</div>
  </div>
  {{else}}
  <p class="lead">No multi-version diffs yet—once a second release lands for any tracked client, diffs appear here automatically.</p>
  {{end}}

  <section class="feeds-section" id="subscribe">
    <h2>Alerts &amp; feeds</h2>
    <div class="feeds-list">
      <div class="feed-line">
        <div class="feed-line-left">
          <strong>High &amp; Critical RSS</strong>
          <span>Live elevated diffs only (no retrospective backfills)</span>
        </div>
        <div class="feed-line-actions">
          <button class="btn-link" data-copy="{{.Site.SiteURL}}/alerts.xml">copy url</button>
          <button class="btn-link" data-copy="/feed subscribe {{.Site.SiteURL}}/alerts.xml">slack /feed</button>
          <a href="alerts.xml">alerts.xml</a>
        </div>
      </div>
      <div class="feed-line">
        <div class="feed-line-left">
          <strong>High &amp; Critical JSON Feed</strong>
          <span>Structured JSON Feed 1.1 for webhooks and bots</span>
        </div>
        <div class="feed-line-actions">
          <button class="btn-link" data-copy="{{.Site.SiteURL}}/alerts.json">copy url</button>
          <a href="alerts.json">alerts.json</a>
        </div>
      </div>
      <div class="feed-line">
        <div class="feed-line-left">
          <strong>Email alerts via GitHub</strong>
          <span>CI opens an issue labeled <code>alert</code> on live HIGH/CRITICAL diffs (Watch → Custom → Issues)</span>
        </div>
        <div class="feed-line-actions">
          <a href="https://github.com/tagmark-dev/tagmark-watch/issues?q=is%3Aissue+label%3Aalert">github issues</a>
        </div>
      </div>
      <div class="feed-line">
        <div class="feed-line-left">
          <strong>All releases &amp; status API</strong>
          <span>Full release history and latest client metadata</span>
        </div>
        <div class="feed-line-actions">
          <a href="feed.xml">feed.xml</a>
          <a href="feed.json">feed.json</a>
          <a href="api/latest.json">api/latest.json</a>
        </div>
      </div>
    </div>
  </section>
  </main>

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by <span class="nowrap">tagmark-watch</span></span>
    <span>Part of <a href="https://tagmark.dev">tagmark.dev</a> · <a href="about.html#legal">Legal &amp; contact</a> · <a href="https://github.com/tagmark-dev/tagmark-watch">MIT</a> · <button type="button" class="btn-link theme-toggle" data-theme-toggle><span class="show-when-dark">Light mode</span><span class="show-when-light">Dark mode</span></button></span>
  </footer>
  {{template "themeScript"}}
</div>
<script>
document.querySelectorAll('.filter-tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.filter-tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const mode = btn.dataset.filter;
    let visible = 0;
    document.querySelectorAll('#diff-list .flat-row').forEach(row => {
      const risk = row.dataset.risk, cat = row.dataset.cat;
      let show = true;
      if (mode === 'elevated') show = (risk === 'critical' || risk === 'high');
      else if (mode === 'desktop' || mode === 'cli') show = (cat === mode);
      row.style.display = show ? '' : 'none';
      if (show) visible++;
    });
    const emptyEl = document.getElementById('diff-empty');
    if (emptyEl) emptyEl.hidden = visible > 0;
  });
});
document.querySelectorAll('button.btn-link[data-copy]').forEach(btn => {
  btn.addEventListener('click', async () => {
    const text = btn.dataset.copy;
    const orig = btn.textContent;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = 'copied';
      setTimeout(() => { btn.textContent = orig; }, 1600);
    } catch {
      window.prompt('Copy to clipboard:', text);
    }
  });
});
</script>
</body>
</html>{{end}}`

const targetTmpl = `{{define "page"}}<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Target.Config.Name}} — {{.Site.SiteTitle}}</title>
  <meta name="description" content="{{.Verdict.Headline}} — Inspect declared macOS entitlements, code signing, endpoints, and release diffs for {{.Target.Config.Name}}.">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="{{.Site.SiteTitle}}">
  <meta property="og:title" content="{{.Target.Config.Name}} — Security &amp; Permission Surface | {{.Site.SiteTitle}}">
  <meta property="og:description" content="{{.Verdict.Headline}} — Declared macOS entitlements, code signing, and release diffs for {{.Target.Config.Name}}.">
  <meta property="og:url" content="{{.Site.SiteURL}}/targets/{{.Target.Config.ID}}.html">
  <meta property="og:image" content="{{.Site.SiteURL}}/og-image.png">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:image" content="{{.Site.SiteURL}}/og-image.png">
  {{template "styles"}}
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<div class="wrap">
  <header class="top">
    <a class="brand-name" href="../index.html">{{template "brandMark"}}<span>{{.Site.SiteTitle}}</span></a>
    <nav class="links" aria-label="Primary">
      <a href="../matrix.html">Compare</a>
      <a href="../about.html">How it works</a>
      <a href="../index.html#subscribe">Alerts</a>
      <a class="nav-ext" href="https://github.com/tagmark-dev/tagmark-watch">GitHub <span aria-hidden="true">↗</span></a>
    </nav>
  </header>

  <nav class="crumb" aria-label="Breadcrumb">
    <div>
      <a href="../index.html">{{.Site.SiteTitle}}</a><span class="crumb-sep">/</span><span>{{.Target.Config.Name}}</span>
    </div>
    {{if .Target.Config.Homepage}}<a href="{{.Target.Config.Homepage}}">Vendor site</a>{{end}}
  </nav>

  <main id="main">
  {{if .Target.Snapshot}}
  {{$s := .Target.Snapshot}}
  <div class="page-head">
    <h1 class="page-title">{{.Target.Config.Name}} <code>v{{$s.Version}}</code></h1>
    <div class="diff-badges">
      {{if and $s.ScanStatus (ne $s.ScanStatus "COMPLETE")}}<span class="badge badge-high">{{$s.ScanStatus}}</span>{{end}}
      {{if $s.Retrospective}}<span class="tag-quiet">RETROSPECTIVE</span>{{end}}
    </div>
  </div>

  <div class="note-box">
    <div class="note-head">
      <span class="tone-dot {{noteToneClass .Verdict.Tone}}" aria-hidden="true"></span>
      <strong>{{.Verdict.Headline}}</strong>
    </div>
    <p class="note-body">{{.Verdict.Body}}</p>
  </div>

  <table class="kv-table">
    <tbody>
      <tr>
        <th>Client &amp; channel</th>
        <td>{{.Target.Config.Vendor}} · {{prettyCategory .Target.Config.Category}}{{if $s.Provenance}}{{if $s.Provenance.Channel}} · {{$s.Provenance.Channel}}{{end}}{{end}}{{if $s.Kind}} · <code>{{$s.Kind}}</code>{{if $s.Arch}} <span class="nowrap">(<code>{{$s.Arch}}</code>)</span>{{end}}{{end}}{{if $s.BundleID}} · <code>{{$s.BundleID}}</code>{{end}}</td>
      </tr>
      <tr>
        <th>Opaque high-entropy files</th>
        <td>
          {{if eq (len .OpaqueFiles) 0}}
            <span class="risk-text r-ok">0 detected</span> <span class="client-sub">(no unexplained high-entropy files)</span>
          {{else}}
            <a href="#opaque-files" class="risk-text r-high">{{len .OpaqueFiles}} flagged</a> <span class="client-sub">(inspect below)</span>
          {{end}}
        </td>
      </tr>
      <tr>
        <th>Declared capabilities</th>
        <td><strong>{{len .Capabilities}}</strong> declared ({{.SensitiveCount}} sensitive)</td>
      </tr>
      <tr>
        <th>Executable footprint</th>
        <td>{{$s.Stats.NativeBinaries}} native · {{$s.Stats.WasmModules}} Wasm · {{humanBytes $s.Stats.TotalBytes}} ({{plural $s.Stats.TotalFiles "file" "files"}}{{if gt $s.Stats.AsarEntries 0}}, +{{$s.Stats.AsarEntries}} in {{plural $s.Stats.AsarArchives "ASAR archive" "ASAR archives"}}{{end}})</td>
      </tr>
      <tr>
        <th>Network indicators</th>
        <td><a href="#domains">{{len .CleanEndpoints}} API/telemetry paths · {{plural (len $s.Domains) "external domain" "external domains"}}</a></td>
      </tr>
      {{if $s.Provenance}}
        {{if $s.Provenance.ArtifactSHA256}}
        <tr>
          <th>Artifact SHA-256</th>
          <td><code>{{shortHash $s.Provenance.ArtifactSHA256}}</code> ({{humanBytes $s.Provenance.ArtifactSize}})</td>
        </tr>
        {{end}}
        {{if not $s.Provenance.PublishedAt.IsZero}}
        <tr>
          <th>Vendor released</th>
          <td>{{fmtTime $s.Provenance.PublishedAt}}</td>
        </tr>
        {{end}}
      {{end}}
      <tr>
        <th>Scanned by Watch</th>
        <td>{{fmtTime $s.ScannedAt}}{{if $s.Retrospective}} (retrospective backfill){{end}}{{if $s.AnalyzerVersion}} · analyzer <code>v{{$s.AnalyzerVersion}}</code>{{if $s.ScanStatus}} ({{$s.ScanStatus}}){{end}}{{end}}</td>
      </tr>
      {{if $s.Signing}}
        {{if or $s.Signing.TeamID $s.Signing.Authority $s.Signing.VerifyDetail}}
        <tr>
          <th>macOS code signing</th>
          <td>{{if $s.Signing.TeamID}}Team ID <code>{{$s.Signing.TeamID}}</code>{{end}}{{if $s.Signing.Authority}}{{if $s.Signing.TeamID}} · {{end}}{{$s.Signing.Authority}}{{end}}{{if $s.Signing.VerifyDetail}} · {{$s.Signing.VerifyDetail}}{{end}}</td>
        </tr>
        {{end}}
      {{end}}
    </tbody>
  </table>

  {{if .OpaqueFiles}}
  <h2 id="opaque-files">Flagged high-entropy files ({{len .OpaqueFiles}})</h2>
  <p class="section-note">Files with Shannon entropy &ge; 7.5 whose content does not start with a recognized archive, media, font, native-code, or Apple format header. High entropy can indicate encryption, custom compression (Brotli files have no header to recognize), or packed assets.</p>
  <div class="table-shell">
    <div class="clients-wrap" tabindex="0" role="region" aria-labelledby="opaque-files">
      <table class="clients-table data-table">
        <thead><tr><th>File path</th><th>Kind</th><th style="text-align:right">Size</th><th style="text-align:right">Entropy</th></tr></thead>
        <tbody>
          {{range .OpaqueFiles}}<tr><td class="cell-path"><code>{{.Path}}</code></td><td class="cell-nowrap" data-label="Kind"><code>{{.Kind}}</code></td><td class="num" data-label="Size">{{humanBytes .Size}}</td><td class="num" data-label="Entropy"><strong>{{printf "%.3f" .Entropy}}</strong> / 8.0</td></tr>{{end}}
        </tbody>
      </table>
    </div>
  </div>
  {{end}}

  {{if .Target.Diffs}}
  <h2>Release history &amp; diffs ({{len .Target.Diffs}})</h2>
  <div class="flat-list" style="border-top:1px solid var(--border)">
    {{range .Target.Diffs}}
    <div class="flat-row">
      <div class="flat-main">
        <a class="flat-title" href="../{{.ReportURL}}"><code>{{.Report.FromVersion}} → {{.Report.ToVersion}}</code></a>
        <div class="flat-summary">{{humanizeLabel (summarizeDiff .Report)}}</div>
        <div class="flat-meta">
          {{if not .Report.PublishedAt.IsZero}}Released {{fmtDate .Report.PublishedAt}} · Scanned {{fmtDate .GeneratedAt}}{{else}}Scanned {{fmtTime .GeneratedAt}}{{end}}{{if .Report.Retrospective}} · Retrospective{{end}}{{if .Report.FrameworkMigration}} · Framework migration{{end}} · Critical {{.Report.Summary.Critical}} · High {{.Report.Summary.High}} · Medium {{.Report.Summary.Medium}}
        </div>
      </div>
      <div class="flat-right">
        {{if isIncompleteDiff .Report}}
          <span class="badge badge-high">INCOMPLETE</span>
        {{else if or .Report.CorrelatedAlert (eq .Report.RiskLevel "critical")}}
          <span class="badge badge-critical">{{diffBadgeLabel .Report}}</span>
        {{else if eq .Report.RiskLevel "high"}}
          <span class="badge badge-high">HIGH</span>
        {{else if eq .Report.RiskLevel "medium"}}
          <span class="risk-text r-medium">MEDIUM</span>
        {{else if gt (len .Report.NotableRemovals) 0}}
          <span class="risk-text r-ok">Removals</span>
        {{else}}
          <span class="risk-text r-muted">Routine</span>
        {{end}}
      </div>
    </div>
    {{end}}
  </div>
  <details class="disclosure">
    <summary>Severity definitions (CRITICAL, HIGH, MEDIUM, INFO)</summary>
    <table class="kv-table" style="margin:6px 0 0">
      <tbody>
        <tr><th><span class="risk-text r-critical">CRITICAL</span></th><td>Highest priority to inspect: correlated multi-signal change, new high-entropy unknown binary, silent artifact replacement, code-signing change, or new sensitive OS entitlement/privacy prompt.</td></tr>
        <tr><th><span class="risk-text r-high">HIGH</span></th><td>Notable surface change: modified high-entropy binary, unknown resource pack, new native binary or Wasm module, telemetry endpoint, or static input/hardware recon reference.</td></tr>
        <tr><th><span class="risk-text r-medium">MEDIUM</span></th><td>Minor surface change: new external domain, general API path, low-entropy binary data file, non-sensitive entitlement, or custom URL scheme.</td></tr>
        <tr><th><span class="risk-text r-muted">INFO / Routine</span></th><td>Code or bugfix changes with zero new permissions, opaque payloads, domains, telemetry endpoints, or recon indicators.</td></tr>
      </tbody>
    </table>
  </details>
  {{end}}

  {{if .Capabilities}}
  <h2>Declared capabilities ({{len .Capabilities}})</h2>
  <p class="section-note">Declared macOS entitlements and privacy prompts bundled in v{{$s.Version}}. On macOS, sensitive permissions still require user approval unless already granted.</p>
  {{$capSeen := .History.CapFirstSeen}}
  <div class="flat-section">
    {{range .Capabilities}}
    <div class="cap-row">
      <div class="cap-row-head">
        <span class="cap-row-name">{{.Name}}</span>
        {{if eq .Level "sensitive"}}<span class="risk-text r-high">Sensitive</span>{{else}}<span class="risk-text r-muted">Standard</span>{{end}}
      </div>
      <div class="finding-row-why">{{.Explanation}}</div>
      {{if .VendorNote}}<div class="cap-row-prompt">App's prompt: “{{.VendorNote}}”</div>{{end}}
      <div class="finding-row-meta">{{join .Keys ", "}}{{with index $capSeen .Name}} · first observed v{{.}}{{end}}</div>
    </div>
    {{end}}
  </div>
  {{end}}

  {{if gt .History.SnapshotCount 1}}
  {{if .History.CapTimeline}}
  <details class="disclosure">
    <summary>Capability timeline across {{.History.SnapshotCount}} tracked releases (since v{{.History.FirstVersion}})</summary>
    <div class="clients-wrap" tabindex="0" role="region" aria-label="Capability timeline" style="margin-top:6px">
      <table class="clients-table">
        <thead><tr><th>Capability</th><th>First observed</th><th>Status</th></tr></thead>
        <tbody>
          {{range .History.CapTimeline}}
          <tr>
            <td><strong>{{.Name}}</strong></td>
            <td class="ver-mono">v{{.FirstObserved}}</td>
            <td>{{if .Active}}<span class="risk-text r-ok">Active</span>{{else}}<span class="risk-text r-muted">Removed in v{{.RemovedIn}}</span>{{end}}</td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
  </details>
  {{end}}
  {{end}}

  {{if or $s.Entitlements $s.PrivacyKeys}}
  <details class="disclosure">
    <summary>Raw macOS entitlements ({{len $s.Entitlements}}){{if $s.PrivacyKeys}} &amp; Info.plist keys ({{len $s.PrivacyKeys}}){{end}}</summary>
    <table class="kv-table" style="margin:6px 0 0">
      <tbody>
        {{range sortedKeys $s.Entitlements}}<tr><th style="width:45%"><code>{{.}}</code></th><td><code>{{index $s.Entitlements .}}</code></td></tr>{{end}}
        {{range sortedKeys $s.PrivacyKeys}}<tr><th style="width:45%"><code>{{.}}</code></th><td>{{index $s.PrivacyKeys .}}</td></tr>{{end}}
      </tbody>
    </table>
  </details>
  {{end}}

  {{if or .ReconViews .FilteredRecons}}
  <h2>System &amp; hardware signals ({{len .ReconViews}})</h2>
  <p class="section-note">Static API and command references found in executable code for v{{$s.Version}}. Presence alone can be normal (for Computer Use, shortcuts, or telemetry SDKs); pay attention when a release newly introduces one.</p>
  {{if .ReconViews}}
  {{$sigSeen := .History.SignalFirstSeen}}
  <div class="flat-section">
    {{range .ReconViews}}
    <div class="cap-row">
      <div class="cap-row-head">
        <div>
          <span class="cap-row-name">{{.Label}}</span>
          <code style="margin-left:6px">{{.Signal}}</code>
        </div>
        <span class="tag-quiet">{{humanizeLabel .Category}}{{with index $sigSeen .Signal}} · first observed v{{.}}{{end}}</span>
      </div>
      <div class="finding-row-why">{{.Explanation}}</div>
      <div class="finding-row-meta">Found in: {{join .Files ", "}}</div>
    </div>
    {{end}}
  </div>
  {{end}}
  {{if .FilteredRecons}}
  <details class="disclosure">
    <summary>Filtered non-code string matches ({{len .FilteredRecons}} — UI translations or syntax grammars)</summary>
    <div class="flat-section" style="margin-top:6px">
      {{range .FilteredRecons}}
      <div class="cap-row">
        <div class="cap-row-head">
          <div><span class="cap-row-name">{{.Label}}</span> <code style="margin-left:6px">{{.Signal}}</code></div>
          <span class="tag-quiet">{{.NoiseReason}}</span>
        </div>
        <div class="finding-row-why">{{.Explanation}}</div>
        <div class="finding-row-meta">Found in: {{join .Files ", "}}</div>
      </div>
      {{end}}
    </div>
  </details>
  {{end}}
  {{end}}

  {{if .EndpointGroups}}
  <h2>API &amp; telemetry paths ({{len .CleanEndpoints}})</h2>
  <p class="section-note">High-signal HTTP backend and telemetry paths referenced inside v{{$s.Version}}, grouped by purpose.</p>
  <div class="flat-section">
    {{range .EndpointGroups}}
    <div class="cap-row">
      <div class="cap-row-head">
        <span class="cap-row-name">{{.Name}}</span>
        <span class="tag-quiet">{{plural (len .Items) "path" "paths"}}</span>
      </div>
      <div class="finding-row-meta">{{range $i, $ep := capSlice .Items 14}}{{if $i}} · {{end}}<code>{{$ep}}</code>{{end}}</div>
      {{if gt (len .Items) 14}}
      <details class="ev-details">
        <summary>Show all {{len .Items}} paths in {{.Name}}</summary>
        <div class="ev-grid">
          <div>{{range $i, $ep := .Items}}{{if $i}} · {{end}}<code>{{$ep}}</code>{{end}}</div>
        </div>
      </details>
      {{end}}
    </div>
    {{end}}
  </div>
  {{end}}

  {{if $s.Domains}}
  <div id="domains">
    <details class="disclosure">
      <summary>External domains referenced in v{{$s.Version}} ({{len $s.Domains}})</summary>
      <div class="finding-row-meta" style="line-height:1.9">{{range $i, $dom := $s.Domains}}{{if $i}} · {{end}}<code>{{$dom}}</code>{{end}}</div>
    </details>
  </div>
  {{end}}

  {{else}}
  <h1 class="page-title">{{.Target.Config.Name}}</h1>
  <p class="lead">No snapshot recorded yet for {{.Target.Config.Name}}.</p>
  {{end}}
  </main>

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by <span class="nowrap">tagmark-watch</span></span>
    <span>Part of <a href="https://tagmark.dev">tagmark.dev</a> · <a href="../about.html#legal">Legal &amp; contact</a> · <a href="https://github.com/tagmark-dev/tagmark-watch">MIT</a> · <button type="button" class="btn-link theme-toggle" data-theme-toggle><span class="show-when-dark">Light mode</span><span class="show-when-light">Dark mode</span></button></span>
  </footer>
  {{template "themeScript"}}
</div>
</body>
</html>{{end}}`

const diffTmpl = `{{define "page"}}<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Diff.TargetName}} {{.Diff.Report.FromVersion}} → {{.Diff.Report.ToVersion}} — {{.Site.SiteTitle}}</title>
  <meta name="description" content="[{{diffBadgeLabel .Diff.Report}}] {{summarizeDiff .Diff.Report}}">
  <meta property="og:type" content="article">
  <meta property="og:site_name" content="{{.Site.SiteTitle}}">
  <meta property="og:title" content="[{{diffBadgeLabel .Diff.Report}}] {{.Diff.TargetName}} {{.Diff.Report.FromVersion}} → {{.Diff.Report.ToVersion}} | {{.Site.SiteTitle}}">
  <meta property="og:description" content="{{if .Diff.Report.Retrospective}}Retrospective analysis: {{end}}{{summarizeDiff .Diff.Report}}">
  <meta property="og:url" content="{{.Site.SiteURL}}/{{.Diff.ReportURL}}">
  <meta property="og:image" content="{{.Site.SiteURL}}/og-image.png">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:image" content="{{.Site.SiteURL}}/og-image.png">
  {{template "styles"}}
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<div class="wrap">
  {{$r := .Diff.Report}}
  <header class="top">
    <a class="brand-name" href="../../index.html">{{template "brandMark"}}<span>{{.Site.SiteTitle}}</span></a>
    <nav class="links" aria-label="Primary">
      <a href="../../matrix.html">Compare</a>
      <a href="../../about.html">How it works</a>
      <a href="../../index.html#subscribe">Alerts</a>
      <a class="nav-ext" href="https://github.com/tagmark-dev/tagmark-watch">GitHub <span aria-hidden="true">↗</span></a>
    </nav>
  </header>

  <nav class="crumb" aria-label="Breadcrumb">
    <div>
      <a href="../../index.html">{{.Site.SiteTitle}}</a><span class="crumb-sep">/</span><a href="../../targets/{{.Diff.TargetID}}.html">{{.Diff.TargetName}}</a><span class="crumb-sep">/</span><span>{{$r.FromVersion}} → {{$r.ToVersion}}</span>
    </div>
  </nav>

  <main id="main">
  <div class="page-head">
    <h1 class="page-title">{{.Diff.TargetName}} <code>{{$r.FromVersion}} → {{$r.ToVersion}}</code></h1>
    <div class="diff-badges">
      {{if isIncompleteDiff $r}}
        <span class="badge badge-high">INCOMPLETE</span>
      {{else if or $r.CorrelatedAlert (eq $r.RiskLevel "critical")}}
        <span class="badge badge-critical">{{diffBadgeLabel $r}}</span>
      {{else if eq $r.RiskLevel "high"}}
        <span class="badge badge-high">HIGH</span>
      {{else if eq $r.RiskLevel "medium"}}
        <span class="risk-text r-medium">MEDIUM</span>
      {{else if gt (len $r.NotableRemovals) 0}}
        <span class="risk-text r-ok">Removals</span>
      {{else}}
        <span class="risk-text r-muted">Routine</span>
      {{end}}
      {{if $r.FrameworkMigration}}<span class="tag-quiet">MIGRATION</span>{{end}}
      {{if $r.Retrospective}}<span class="tag-quiet">RETROSPECTIVE</span>{{end}}
    </div>
  </div>

  {{if or $r.Retrospective $r.FrameworkMigration}}
  <div class="context-note">
    {{if $r.Retrospective}}
    <p><strong>Retrospective analysis:</strong> Published by the vendor{{if not $r.PublishedAt.IsZero}} on <code>{{fmtTime $r.PublishedAt}}</code>{{end}} and backfilled from the official archive on <code>{{fmtTime $r.GeneratedAt}}</code> for historical verification. Static indicators establish structural changes only and do not establish runtime behavior.</p>
    {{end}}
    {{if $r.FrameworkMigration}}
    <p><strong>Major framework migration:</strong> {{$r.FrameworkMigration}}. Broad binary, permission, and resource-pack changes are expected across an architecture rewrite; evaluate individual findings in that context.</p>
    {{end}}
  </div>
  {{end}}

  <div class="note-box">
    <div class="note-head">
      <span class="tone-dot {{noteToneClass .Verdict.Tone}}" aria-hidden="true"></span>
      <strong>{{.Verdict.Headline}}</strong>
    </div>
    <p class="note-body">{{.Verdict.Body}}</p>
    {{if $r.ScanWarnings}}
    <ul class="doc-list" style="margin:8px 0 0">
      {{range $r.ScanWarnings}}<li style="color:var(--high);font-family:var(--mono);font-size:.78rem">{{.}}</li>{{end}}
    </ul>
    {{end}}
  </div>

  <table class="kv-table">
    <tbody>
      <tr>
        <th>Release comparison</th>
        <td><a href="../../targets/{{.Diff.TargetID}}.html">{{.Diff.TargetName}}</a> · <code>{{$r.FromVersion}}</code> → <code>{{$r.ToVersion}}</code> · <a href="{{.Diff.Slug}}.json">Raw JSON</a></td>
      </tr>
      {{if not $r.PublishedAt.IsZero}}
      <tr>
        <th>Vendor released</th>
        <td>{{fmtTime $r.PublishedAt}}</td>
      </tr>
      {{end}}
      <tr>
        <th>Scanned/Analyzed</th>
        <td>{{fmtTime $r.GeneratedAt}}{{if $r.Retrospective}} (retrospective backfill){{end}}</td>
      </tr>
      {{if $r.ScanStatus}}
      <tr>
        <th>Scan status</th>
        <td>{{if eq $r.ScanStatus "COMPLETE"}}<span class="risk-text r-ok">COMPLETE</span>{{else}}<span class="risk-text r-high">{{$r.ScanStatus}}</span>{{end}}</td>
      </tr>
      {{end}}
      <tr>
        <th>Findings summary</th>
        <td>Critical <strong>{{$r.Summary.Critical}}</strong> · High <strong>{{$r.Summary.High}}</strong> · Medium <strong>{{$r.Summary.Medium}}</strong> · Info <strong>{{$r.Summary.Info}}</strong>{{if gt (len $r.NotableRemovals) 0}} · Notable removals <strong>{{len $r.NotableRemovals}}</strong>{{end}}</td>
      </tr>
    </tbody>
  </table>

  <h2>Findings ({{len $r.Findings}})</h2>
  {{if $r.Findings}}
  <div class="finding-list">
    {{range $r.Findings}}
    <div class="finding-row">
      <div class="finding-row-head">
        {{if eq .Severity "critical"}}
          <span class="badge badge-critical">CRITICAL</span>
        {{else if eq .Severity "high"}}
          <span class="badge badge-high">HIGH</span>
        {{else}}
          <span class="risk-text {{riskTextClass .Severity}}">{{upper (printf "%s" .Severity)}}</span>
        {{end}}
        <span class="finding-row-title">{{humanizeLabel .Title}}</span>
        {{if .Confidence}}<span class="finding-row-meta">{{.Confidence}} confidence</span>{{end}}
      </div>
      {{if .Detail}}<div class="finding-row-meta">{{.Detail}}</div>{{end}}
      {{$why := explainFinding .}}{{if $why}}<div class="finding-row-why">{{$why}}</div>{{end}}
      {{if .Evidence}}
      <details class="ev-details"{{if or (eq .Severity "critical") (eq .Severity "high")}} open{{end}}>
        <summary>Evidence details</summary>
        <div class="ev-grid">
          {{if .Evidence.Location}}<div><strong>Location:</strong> {{.Evidence.Location}}</div>{{end}}
          {{if .Evidence.EvidenceType}}<div><strong>Evidence:</strong> {{.Evidence.EvidenceType}}</div>{{end}}
          {{if .Evidence.RuntimeStatus}}<div><strong>Runtime:</strong> {{.Evidence.RuntimeStatus}}</div>{{end}}
        </div>
      </details>
      {{end}}
    </div>
    {{end}}
  </div>
  {{else}}
  <p class="lead">{{if and $r.ScanStatus (ne $r.ScanStatus "COMPLETE")}}No findings extracted from the portions scanned, but this comparison was incomplete—see scan warnings above.{{else}}No new permissions, opaque binaries, domains, telemetry endpoints, or host-recon indicators detected in this release.{{end}}</p>
  {{end}}

  {{if $r.NotableRemovals}}
  <h2>Notable removals &amp; remediation ({{len $r.NotableRemovals}})</h2>
  <p class="section-note">Previously flagged high-entropy binaries, sensitive permissions, host-recon signals, or telemetry endpoints removed in this release.</p>
  <div class="finding-list">
    {{range $r.NotableRemovals}}
    <div class="finding-row">
      <div class="finding-row-head">
        <span class="risk-text r-ok">REMOVED</span>
        <span class="finding-row-title">{{humanizeLabel .Title}}</span>
      </div>
      {{if .Detail}}<div class="finding-row-meta">{{.Detail}}</div>{{end}}
    </div>
    {{end}}
  </div>
  {{end}}

  {{if or $r.AddedFiles $r.RemovedFiles $r.ModifiedFiles}}
  <h2 id="artifact-changes">Binary &amp; artifact changes</h2>
  <div class="table-shell">
    <div class="clients-wrap" tabindex="0" role="region" aria-labelledby="artifact-changes">
      <table class="clients-table data-table">
        <thead><tr><th>Change</th><th>Path</th><th>Kind</th><th style="text-align:right">Size / delta</th><th style="text-align:right">Entropy</th></tr></thead>
        <tbody>
          {{range capAddedFiles $r.AddedFiles 25}}<tr><td class="cell-nowrap"><span class="risk-text r-critical">+ add</span></td><td class="cell-path"><code>{{.Path}}</code></td><td class="cell-nowrap" data-label="Kind"><code>{{.Kind}}</code></td><td class="num" data-label="Size">{{humanBytes .Size}}</td><td class="num" data-label="Entropy">{{printf "%.3f" .Entropy}}</td></tr>{{end}}
          {{$moreAdd := overflowAddedFiles $r.AddedFiles 25}}{{if gt $moreAdd 0}}<tr><td class="cell-nowrap"><span class="risk-text r-muted">+ more</span></td><td colspan="4" class="client-sub cell-span">…and {{$moreAdd}} additional added files (see <a href="{{.Diff.Slug}}.json">Raw JSON</a> for the complete list)</td></tr>{{end}}
          {{range capAddedFiles $r.RemovedFiles 25}}<tr><td class="cell-nowrap"><span class="risk-text r-ok">- rem</span></td><td class="cell-path"><code>{{.Path}}</code></td><td class="cell-nowrap" data-label="Kind"><code>{{.Kind}}</code></td><td class="num" data-label="Size">{{humanBytes .Size}}</td><td class="num" data-label="Entropy">{{printf "%.3f" .Entropy}}</td></tr>{{end}}
          {{$moreRem := overflowAddedFiles $r.RemovedFiles 25}}{{if gt $moreRem 0}}<tr><td class="cell-nowrap"><span class="risk-text r-muted">- more</span></td><td colspan="4" class="client-sub cell-span">…and {{$moreRem}} additional removed files (see <a href="{{.Diff.Slug}}.json">Raw JSON</a> for the complete list)</td></tr>{{end}}
          {{range capModifiedFiles $r.ModifiedFiles 25}}<tr><td class="cell-nowrap"><span class="risk-text r-medium">~ mod</span></td><td class="cell-path"><code>{{.Path}}</code></td><td class="cell-nowrap" data-label="Kind"><code>{{.Kind}}</code></td><td class="num" data-label="Delta">{{deltaBytes .OldSize .NewSize}}</td><td class="num" data-label="Entropy">{{printf "%.3f → %.3f" .OldEntropy .NewEntropy}}</td></tr>{{end}}
          {{$moreMod := overflowModifiedFiles $r.ModifiedFiles 25}}{{if gt $moreMod 0}}<tr><td class="cell-nowrap"><span class="risk-text r-muted">~ more</span></td><td colspan="4" class="client-sub cell-span">…and {{$moreMod}} additional modified files (see <a href="{{.Diff.Slug}}.json">Raw JSON</a> for the complete list)</td></tr>{{end}}
        </tbody>
      </table>
    </div>
  </div>
  {{$sameSize := sameSizeModifiedFiles $r.ModifiedFiles}}
  {{if gt (len $sameSize) 0}}
  <details class="disclosure">
    <summary>Same-size modified files ({{len $sameSize}} — SHA-256 changed, byte size unchanged; signature-only status unverified)</summary>
    <div class="table-shell" style="margin-top:6px">
      <div class="clients-wrap" tabindex="0" role="region" aria-label="Same-size modified files">
        <table class="clients-table data-table">
          <thead><tr><th>Path</th><th>Kind</th><th style="text-align:right">Size</th><th>SHA-256 change</th><th style="text-align:right">Entropy</th></tr></thead>
          <tbody>
            {{range $sameSize}}<tr><td class="cell-path"><code>{{.Path}}</code></td><td class="cell-nowrap" data-label="Kind"><code>{{.Kind}}</code></td><td class="num" data-label="Size">{{humanBytes .NewSize}}</td><td class="cell-nowrap" data-label="SHA-256"><code>{{shortHash .OldSHA256}}</code> → <code>{{shortHash .NewSHA256}}</code></td><td class="num" data-label="Entropy">{{printf "%.3f → %.3f" .OldEntropy .NewEntropy}}</td></tr>{{end}}
          </tbody>
        </table>
      </div>
    </div>
  </details>
  {{end}}
  {{end}}

  {{if or $r.AddedDomains $r.RemovedDomains}}
  <h2>Domain changes</h2>
  {{if $r.AddedDomains}}
  <div class="flat-section">
    {{range $r.AddedDomains}}<div class="cap-row"><div class="finding-row-meta"><span class="risk-text r-medium">+</span> <code>{{.}}</code></div></div>{{end}}
  </div>
  {{end}}
  {{if gt (len $r.RemovedDomains) 20}}
  <details class="disclosure">
    <summary>Removed domains ({{len $r.RemovedDomains}})</summary>
    <div class="finding-row-meta" style="line-height:1.9">{{range $i, $dom := $r.RemovedDomains}}{{if $i}} · {{end}}<code>{{$dom}}</code>{{end}}</div>
  </details>
  {{else if $r.RemovedDomains}}
  <div class="flat-section"{{if $r.AddedDomains}} style="border-top:none"{{end}}>
    {{range $r.RemovedDomains}}<div class="cap-row"><div class="finding-row-meta"><span class="risk-text r-muted">-</span> <code>{{.}}</code></div></div>{{end}}
  </div>
  {{end}}
  {{end}}

  {{if or $r.AddedEndpoints $r.RemovedEndpoints}}
  <h2>API &amp; telemetry endpoint changes</h2>
  {{if $r.AddedEndpoints}}
  <div class="flat-section">
    {{range $r.AddedEndpoints}}<div class="cap-row"><div class="finding-row-meta"><span class="risk-text r-high">+</span> <code>{{.}}</code></div></div>{{end}}
  </div>
  {{end}}
  {{if gt (len $r.RemovedEndpoints) 20}}
  <details class="disclosure">
    <summary>Removed endpoints ({{len $r.RemovedEndpoints}})</summary>
    <div class="finding-row-meta" style="line-height:1.9">{{range $i, $ep := $r.RemovedEndpoints}}{{if $i}} · {{end}}<code>{{$ep}}</code>{{end}}</div>
  </details>
  {{else if $r.RemovedEndpoints}}
  <div class="flat-section"{{if $r.AddedEndpoints}} style="border-top:none"{{end}}>
    {{range $r.RemovedEndpoints}}<div class="cap-row"><div class="finding-row-meta"><span class="risk-text r-muted">-</span> <code>{{.}}</code></div></div>{{end}}
  </div>
  {{end}}
  {{end}}

  {{if or $r.AddedRecon $r.RemovedRecon}}
  <h2>Host-recon indicator changes</h2>
  <div class="flat-section">
    {{range $r.AddedRecon}}<div class="cap-row"><div class="finding-row-meta"><span class="risk-text r-high">+</span> <code>{{.Signal}}</code> ({{humanizeLabel .Category}}) · {{join .Files ", "}}</div></div>{{end}}
    {{range $r.RemovedRecon}}<div class="cap-row"><div class="finding-row-meta"><span class="risk-text r-muted">-</span> <code>{{.Signal}}</code> ({{humanizeLabel .Category}})</div></div>{{end}}
  </div>
  {{end}}
  </main>

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by <span class="nowrap">tagmark-watch</span></span>
    <span>Part of <a href="https://tagmark.dev">tagmark.dev</a> · <a href="../../about.html#legal">Legal &amp; contact</a> · <a href="https://github.com/tagmark-dev/tagmark-watch">MIT</a> · <button type="button" class="btn-link theme-toggle" data-theme-toggle><span class="show-when-dark">Light mode</span><span class="show-when-light">Dark mode</span></button></span>
  </footer>
  {{template "themeScript"}}
</div>
</body>
</html>{{end}}`

const aboutTmpl = `{{define "page"}}<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>How it works — {{.Site.SiteTitle}}</title>
  <meta name="description" content="How Tagmark Watch statically inspects AI desktop apps and CLIs for macOS entitlements, code signing, encrypted blobs, and telemetry paths.">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="{{.Site.SiteTitle}}">
  <meta property="og:title" content="How it works — {{.Site.SiteTitle}}">
  <meta property="og:description" content="Methodology, severity &amp; confidence rubric, artifact provenance, and what static analysis can and cannot prove.">
  <meta property="og:url" content="{{.Site.SiteURL}}/about.html">
  <meta property="og:image" content="{{.Site.SiteURL}}/og-image.png">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:image" content="{{.Site.SiteURL}}/og-image.png">
  {{template "styles"}}
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<div class="wrap">
  <header class="top">
    <a class="brand-name" href="index.html">{{template "brandMark"}}<span>{{.Site.SiteTitle}}</span></a>
    <nav class="links" aria-label="Primary">
      <a href="matrix.html">Compare</a>
      <a href="about.html" aria-current="page">How it works</a>
      <a href="index.html#subscribe">Alerts</a>
      <a class="nav-ext" href="https://github.com/tagmark-dev/tagmark-watch">GitHub <span aria-hidden="true">↗</span></a>
    </nav>
  </header>

  <nav class="crumb" aria-label="Breadcrumb">
    <div>
      <a href="index.html">{{.Site.SiteTitle}}</a><span class="crumb-sep">/</span><span>How it works</span>
    </div>
  </nav>

  <main id="main">
  <div class="page-head">
    <h1 class="page-title">How it works</h1>
  </div>
  <p class="lead">Every 6 hours, {{.Site.SiteTitle}} fetches official releases of tracked AI desktop apps and CLIs, inspects their binary and archive metadata, diffs each build against its predecessor, and publishes verifiable static reports.</p>

  <h2>Collection and analysis pipeline</h2>
  <table class="kv-table">
    <tbody>
      <tr>
        <th>1. Fetch</th>
        <td>Polls vendor update feeds (Squirrel JSON, Sparkle appcasts, GitHub Releases, npm registries including platform-specific binary packages, and direct vendor APIs). Records original artifact SHA-256, byte size, channel, architecture, and the vendor's release date where the feed provides one.</td>
      </tr>
      <tr>
        <th>2. Unpack</th>
        <td>Mounts <code>.dmg</code> images, extracts <code>.zip</code> and <code>.tgz</code> archives, and streams Electron <code>.asar</code> containers without storing proprietary source files in the repository.</td>
      </tr>
      <tr>
        <th>3. Scan</th>
        <td>Computes per-file SHA-256 and Shannon entropy, extracts Mach-O <code>LC_CODE_SIGNATURE</code> entitlements and <code>Info.plist</code> privacy keys, verifies macOS code signatures and Team IDs, and extracts external domains, API paths, and host-recon indicators.</td>
      </tr>
      <tr>
        <th>4. Diff &amp; publish</th>
        <td>Compares consecutive releases within matching channel/format/architecture baselines, pairs content-hashed chunk rebuilds and ASAR pack/unpack moves, assigns impact severity and confidence, and updates HTML reports, RSS/JSON feeds, and GitHub alert issues.</td>
      </tr>
    </tbody>
  </table>

  <h2>What each scan inspects</h2>
  <table class="kv-table">
    <tbody>
      <tr>
        <th>Opaque &amp; encrypted payloads</th>
        <td>Flags newly added or modified high-entropy unknown binaries (Shannon entropy &ge; 7.5) of 4 KB or more. Files are judged by content, never by name: only a recognized archive, media, font, native-code, or Apple format header exempts one.</td>
      </tr>
      <tr>
        <th>WebAssembly &amp; native modules</th>
        <td>Tracks added or removed <code>.wasm</code>, <code>.node</code>, <code>.dylib</code>, and Mach-O binaries. Automatically pairs Vite/Webpack content-hash rebuilds to avoid release noise.</td>
      </tr>
      <tr>
        <th>macOS entitlements &amp; privacy</th>
        <td>Extracts embedded code-signing entitlements and <code>Info.plist</code> <code>NS*UsageDescription</code> prompts (camera, microphone, location, local network, Apple Events, virtualization, screen capture).</td>
      </tr>
      <tr>
        <th>Code signing &amp; provenance</th>
        <td>Verifies macOS code signatures, records Team ID and signing authority, and detects silent same-version artifact replacements when upstream bytes change without a version bump.</td>
      </tr>
      <tr>
        <th>Network &amp; telemetry surface</th>
        <td>Diffs referenced external domains and high-signal API/telemetry paths (such as <code>/device_check*</code>, <code>/api/event_logging*</code>, <code>/v1/telemetry*</code>) as sets rather than noisy JS line diffs.</td>
      </tr>
      <tr>
        <th>Host-recon indicators</th>
        <td>Tracks newly added static references to hardware/disk identifiers (<code>IOPlatformUUID</code>, <code>fdesetup</code>), global input APIs (<code>CGEventTapCreate</code>), and local proxy port probes, filtering out syntax grammars and translation files.</td>
      </tr>
    </tbody>
  </table>

  <h2>Severity and confidence rubric</h2>
  <p class="doc-p">Each finding carries an <strong>impact severity</strong> (how consequential the change could be) and a <strong>confidence level</strong> (how strong the static evidence is). High-confidence correlated alerts require independent structural changes rather than coincidental resource updates.</p>
  <table class="kv-table">
    <tbody>
      <tr>
        <th><span class="badge badge-critical">CRITICAL</span></th>
        <td>Correlated multi-signal changes, newly added unexplained high-entropy/encrypted binary, silent same-version artifact replacement, macOS code-signing tampering or Team ID change, or new sensitive macOS entitlement / TCC privacy prompt.</td>
      </tr>
      <tr>
        <th><span class="badge badge-high">HIGH</span></th>
        <td>Modified high-entropy binary, unknown high-entropy resource pack, new native binary or Wasm module, new telemetry domain/endpoint, or static input-monitoring / hardware / network recon reference.</td>
      </tr>
      <tr>
        <th><span class="risk-text r-medium">MEDIUM</span></th>
        <td>New external domain reference, general API path, low-entropy binary data file, non-sensitive entitlement, or custom URL scheme.</td>
      </tr>
      <tr>
        <th><span class="risk-text r-muted">INFO / Routine</span></th>
        <td>Release with no new permissions, opaque payloads, domains, telemetry paths, or host-recon indicators. Notable removals of previously flagged artifacts are highlighted separately.</td>
      </tr>
      <tr>
        <th><span class="badge badge-high">INCOMPLETE</span></th>
        <td>Scan failed or partially extracted an archive (e.g., corrupted ASAR or missing expected native executable). Incomplete scans never receive a routine verdict and are retried automatically.</td>
      </tr>
    </tbody>
  </table>

  <h2>What static analysis can and cannot prove</h2>
  <ul class="doc-list">
    <li><strong>Structural changes only, not runtime proof:</strong> Static binary strings, entitlements, and high-entropy files establish what shipped inside the vendor package—not whether a code path executed or transmitted data at runtime.</li>
    <li><strong>Absence is not a guarantee:</strong> A dash (<code>—</code>) in the comparison matrix means no matching entitlement or <code>Info.plist</code> declaration was found. Actual access depends on macOS permissions, runtime behavior, and execution context (CLIs inherit permissions granted to their host terminal).</li>
    <li><strong>What the high-entropy check can miss:</strong> Data given a fake header of a recognized format; data inside a recognized file, such as an encrypted ZIP entry or a blob in a native binary; files under 4 KB; and encrypted data stored in a low-entropy form such as Base64.</li>
    <li><strong>Reduced checks in stock components:</strong> Electron/Chromium frameworks, <code>.lproj</code> folders, and <code>_CodeSignature</code> get the high-entropy check only. Their files are not listed or searched for strings, and new native binaries there are not reported. Media and font files are not searched for strings.</li>
    <li><strong>Gaps between releases:</strong> Feeds are polled every 6 hours, so a build that a vendor replaces between polls may not be recorded.</li>
    <li><strong>Retrospective vs. live scans:</strong> Every release distinguishes the vendor's release date (<code>Released</code>) from when Tagmark Watch inspected it (<code>Scanned</code>). Historical backfills are labeled <code>RETROSPECTIVE</code> and excluded from live alert feeds.</li>
    <li><strong>Metadata only:</strong> Stored snapshots contain hashes, sizes, entropy scores, permission keys, and indicator strings—never proprietary vendor source code or user data.</li>
  </ul>

  <h2>Credit</h2>
  <p class="doc-p">The December 2026 <code>umber-finch.bin</code> payload in Claude Desktop was discovered and publicly disclosed by <a href="https://github.com/LiteLoaderCC" rel="noopener">LiteLoaderCC</a> on December 26, 2026. Tagmark Watch was started on December 29, after that disclosure. Its Claude Desktop reports for earlier builds are a retrospective check of whether generic static rules would flag the file, not an independent discovery.</p>

  <h2>Alerts and feeds</h2>
  <div class="feeds-list">
    <div class="feed-line">
      <div class="feed-line-left"><strong>High &amp; Critical RSS</strong><span>Live elevated diffs only (excludes retrospective backfills)</span></div>
      <div class="feed-line-actions"><a href="alerts.xml">alerts.xml</a></div>
    </div>
    <div class="feed-line">
      <div class="feed-line-left"><strong>High &amp; Critical JSON Feed</strong><span>Structured JSON Feed 1.1 for webhooks and bots</span></div>
      <div class="feed-line-actions"><a href="alerts.json">alerts.json</a></div>
    </div>
    <div class="feed-line">
      <div class="feed-line-left"><strong>Email alerts via GitHub</strong><span>Watch repo → Custom → Issues for automated <code>alert</code> issues</span></div>
      <div class="feed-line-actions"><a href="https://github.com/tagmark-dev/tagmark-watch/issues?q=is%3Aissue+label%3Aalert">github issues</a></div>
    </div>
    <div class="feed-line">
      <div class="feed-line-left"><strong>All releases &amp; status API</strong><span>Complete feed history and current client snapshots</span></div>
      <div class="feed-line-actions"><a href="feed.xml">feed.xml</a><a href="feed.json">feed.json</a><a href="api/latest.json">api/latest.json</a></div>
    </div>
  </div>

  <h2>Run locally</h2>
  <p class="doc-p">Tagmark Watch is written in Go with zero third-party dependencies. You can audit locally installed apps offline or reproduce any published diff from official vendor archives.</p>
  <pre class="terminal"><span class="c"># Discover installed AI apps &amp; cached CLI versions</span>
<span class="p">$ </span>tagmark-watch discover

<span class="c"># Audit any installed app offline (~2–5s)</span>
<span class="p">$ </span>tagmark-watch scan /Applications/Claude.app

<span class="c"># Diff two releases or saved snapshots</span>
<span class="p">$ </span>tagmark-watch diff old-release.json new-release.json</pre>

  <h2 id="legal">Legal, independence &amp; vendor contact</h2>
  <table class="kv-table">
    <tbody>
      <tr>
        <th>Independent project</th>
        <td>{{.Site.SiteTitle}} is an independent public-interest transparency project. It is not affiliated with, endorsed by, or sponsored by Anthropic, OpenAI, Anomaly, T3 Tools, or any other software vendor. Product names and trademarks belong to their respective owners.</td>
      </tr>
      <tr>
        <th>Technical boundaries</th>
        <td>Automated scans fetch only publicly distributed, unauthenticated release artifacts from official update feeds. Tagmark Watch does not execute downloaded applications, decrypt protected payloads, bypass authentication or DRM, or redistribute proprietary binaries or source code. Published reports contain factual static metadata indicators only and make no claims regarding runtime execution or vendor intent.</td>
      </tr>
      <tr>
        <th>Corrections &amp; vendor inquiries</th>
        <td>Vendors, maintainers, and researchers can request factual corrections, add release context, or inquire about automated tracking by emailing <a href="mailto:security@tagmark.dev">security@tagmark.dev</a> or opening an issue on <a href="https://github.com/tagmark-dev/tagmark-watch/issues">GitHub</a>.</td>
      </tr>
    </tbody>
  </table>
  </main>

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by <span class="nowrap">tagmark-watch</span></span>
    <span>Part of <a href="https://tagmark.dev">tagmark.dev</a> · <a href="#legal">Legal &amp; contact</a> · <a href="https://github.com/tagmark-dev/tagmark-watch">MIT</a> · <button type="button" class="btn-link theme-toggle" data-theme-toggle><span class="show-when-dark">Light mode</span><span class="show-when-light">Dark mode</span></button></span>
  </footer>
  {{template "themeScript"}}
</div>
</body>
</html>{{end}}`

const matrixTmpl = `{{define "page"}}<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Compare clients — {{.Site.SiteTitle}}</title>
  <meta name="description" content="Side-by-side macOS entitlements, camera/mic/input permissions, and high-entropy file counts across tracked AI desktop apps and CLIs.">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="{{.Site.SiteTitle}}">
  <meta property="og:title" content="Compare AI Client Permissions | {{.Site.SiteTitle}}">
  <meta property="og:description" content="Side-by-side macOS entitlements, camera/mic/input permissions, and high-entropy file counts across tracked AI desktop apps and CLIs.">
  <meta property="og:url" content="{{.Site.SiteURL}}/matrix.html">
  <meta property="og:image" content="{{.Site.SiteURL}}/og-image.png">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:image" content="{{.Site.SiteURL}}/og-image.png">
  {{template "styles"}}
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<div class="wrap">
  <header class="top">
    <a class="brand-name" href="index.html">{{template "brandMark"}}<span>{{.Site.SiteTitle}}</span></a>
    <nav class="links" aria-label="Primary">
      <a href="matrix.html" aria-current="page">Compare</a>
      <a href="about.html">How it works</a>
      <a href="index.html#subscribe">Alerts</a>
      <a class="nav-ext" href="https://github.com/tagmark-dev/tagmark-watch">GitHub <span aria-hidden="true">↗</span></a>
    </nav>
  </header>

  <nav class="crumb" aria-label="Breadcrumb">
    <div>
      <a href="index.html">{{.Site.SiteTitle}}</a><span class="crumb-sep">/</span><span>Compare clients</span>
    </div>
  </nav>

  <main id="main">
  <div class="page-head">
    <h1 class="page-title" id="matrix-heading">Compare clients</h1>
  </div>
  <p class="lead">Declared macOS entitlements, privacy permissions, and unrecognized high-entropy files across every tracked AI client's latest recorded release.</p>

  <div class="matrix-legend">
    <div class="matrix-legend-items">
      <span><span class="dot-mark" style="background:var(--high);vertical-align:middle;margin-right:6px" aria-hidden="true"></span>Sensitive declaration</span>
      <span><span class="dot-mark" style="background:var(--accent);vertical-align:middle;margin-right:6px" aria-hidden="true"></span>Standard declaration</span>
      <span><span style="color:var(--quiet);margin-right:5px">—</span>No matching declaration detected</span>
      <span style="color:var(--muted)">Select any dot to inspect keys &amp; vendor justification</span>
    </div>
    <p class="matrix-legend-note"><strong>Scope caveat:</strong> A dash (<code>—</code>) means no matching entitlement or <code>Info.plist</code> usage key was found in the inspected artifact—not a guarantee that an app cannot access a resource. Actual access depends on macOS permissions, application behavior, and execution context (CLIs run inside a terminal and can inherit permissions granted to that terminal).</p>
  </div>
  <div class="matrix-shell">
  <div class="matrix-wrap" tabindex="0" role="region" aria-labelledby="matrix-heading">
    <table>
      <thead>
        <tr>
          <th class="corner" rowspan="2" scope="col">Capability</th>
          {{if gt .Matrix.DesktopCount 0}}
          <th colspan="{{.Matrix.DesktopCount}}" class="group-head" scope="colgroup">Desktop Applications ({{.Matrix.DesktopCount}})</th>
          {{end}}
          {{if gt .Matrix.CLICount 0}}
          <th colspan="{{.Matrix.CLICount}}" class="group-head cli-group{{if gt .Matrix.DesktopCount 0}} group-sep{{end}}" scope="colgroup" title="CLIs execute inside your terminal and may inherit terminal permissions">CLIs ({{.Matrix.CLICount}})</th>
          {{end}}
        </tr>
        <tr>
          {{range .Matrix.Clients}}
          <th scope="col" class="{{if .GroupStart}}group-sep{{end}}" style="text-align:center;min-width:96px">
            <a href="{{.PageURL}}" style="color:var(--text)">{{.Name}}</a>
            <div style="font-weight:400;color:var(--muted);font-size:.7rem;text-transform:none">{{if .Version}}v{{.Version}}{{else}}—{{end}}</div>
          </th>
          {{end}}
        </tr>
      </thead>
      <tbody>
        {{range .Matrix.Rows}}
        <tr>
          <th scope="row">
            <div class="matrix-row-head">
              <span>{{.Capability}}</span>
              <span class="row-meta">
                <span class="row-count">{{.Count}}/{{len $.Matrix.Clients}}</span>
                {{if .Sensitive}}<span class="sens-tag">Sensitive</span>{{end}}
              </span>
            </div>
          </th>
          {{$clients := $.Matrix.Clients}}
          {{range $idx, $cell := .Cells}}
            {{$mc := index $clients $idx}}
            {{if $cell.Declared}}
              <td data-label="{{$mc.Name}}" class="{{if $cell.Sensitive}}cell-yes{{else}}cell-yes-std{{end}}{{if $mc.GroupStart}} group-sep{{end}}">
                <button
                  type="button"
                  class="dot-btn {{if $cell.Sensitive}}sens{{else}}std{{end}}"
                  aria-label="Inspect {{$cell.Capability}} declaration in {{$cell.ClientName}}"
                  title="Declaration detected — inspect keys &amp; justification"
                  data-client="{{$cell.ClientName}}"
                  data-version="{{$cell.ClientVersion}}"
                  data-url="{{$cell.ClientPageURL}}"
                  data-cap="{{$cell.Capability}}"
                  data-sensitive="{{if $cell.Sensitive}}true{{else}}false{{end}}"
                  data-desc="{{$cell.Explanation}}"
                  data-keys="{{join $cell.Keys "||"}}"
                  data-vendor="{{$cell.VendorNote}}"
                  data-first="{{$cell.FirstObserved}}">
                  <span class="dot-mark" aria-hidden="true"></span>
                  <span class="dot-client">{{$mc.Name}}</span>
                </button>
              </td>
            {{else}}
              <td data-label="{{$mc.Name}}" class="cell-no{{if $mc.GroupStart}} group-sep{{end}}" title="No matching declaration detected">—</td>
            {{end}}
          {{end}}
        </tr>
        {{end}}
        <tr>
          <th scope="row">
            <div class="matrix-row-head">
              <span>Unrecognized high-entropy files</span>
              <span class="row-meta"><span class="row-count">{{opaqueClientCount .Matrix.Clients}}/{{len .Matrix.Clients}}</span></span>
            </div>
          </th>
          {{range .Matrix.Clients}}
          <td data-label="{{.Name}}" class="{{if gt .OpaqueHighEnt 0}}cell-has-count{{else}}cell-no{{end}}{{if .GroupStart}} group-sep{{end}}" style="text-align:center">
            {{if gt .OpaqueHighEnt 0}}
              <a href="{{.PageURL}}#opaque-files" class="count-chip" title="Unrecognized high-entropy files (may include compressed resource packs — inspect)"><span class="chip-name">{{.Name}}</span><span class="badge badge-info">{{.OpaqueHighEnt}}</span></a>
            {{else}}
              <span>0</span>
            {{end}}
          </td>
          {{end}}
        </tr>
      </tbody>
    </table>
  </div>
  </div>

  <dialog id="cap-dialog" class="cap-dialog" closedby="any" aria-labelledby="cap-dialog-title">
    <div class="cap-dialog-inner">
      <div class="cap-dialog-head">
        <div>
          <h2 id="cap-dialog-title" class="cap-dialog-title"></h2>
          <div id="cap-dialog-sub" class="cap-dialog-sub"></div>
        </div>
        <form method="dialog">
          <button type="submit" class="cap-dialog-close" autofocus aria-label="Close declaration details">Close</button>
        </form>
      </div>
      <p id="cap-dialog-desc" class="cap-dialog-desc"></p>
      <div class="cap-dialog-section">
        <span class="cap-dialog-label">Underlying declarations</span>
        <div id="cap-dialog-keys" class="cap-dialog-keys"></div>
      </div>
      <div id="cap-dialog-vendor-wrap" class="cap-dialog-section" hidden>
        <span class="cap-dialog-label">Vendor justification (Info.plist)</span>
        <div id="cap-dialog-vendor" class="cap-vendor"></div>
      </div>
      <div class="cap-dialog-foot">
        <span id="cap-dialog-first" style="color:var(--muted)"></span>
        <a id="cap-dialog-link" href="#">View report</a>
      </div>
    </div>
  </dialog>
  </main>

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by <span class="nowrap">tagmark-watch</span></span>
    <span>Part of <a href="https://tagmark.dev">tagmark.dev</a> · <a href="about.html#legal">Legal &amp; contact</a> · <a href="https://github.com/tagmark-dev/tagmark-watch">MIT</a> · <button type="button" class="btn-link theme-toggle" data-theme-toggle><span class="show-when-dark">Light mode</span><span class="show-when-light">Dark mode</span></button></span>
  </footer>
  {{template "themeScript"}}
</div>
<script>
(() => {
  const dlg = document.getElementById('cap-dialog');
  if (!dlg) return;
  const titleEl = document.getElementById('cap-dialog-title');
  const subEl = document.getElementById('cap-dialog-sub');
  const descEl = document.getElementById('cap-dialog-desc');
  const keysEl = document.getElementById('cap-dialog-keys');
  const vendorWrap = document.getElementById('cap-dialog-vendor-wrap');
  const vendorEl = document.getElementById('cap-dialog-vendor');
  const firstEl = document.getElementById('cap-dialog-first');
  const linkEl = document.getElementById('cap-dialog-link');

  document.querySelectorAll('button.dot-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const d = btn.dataset;
      titleEl.textContent = d.cap || '';
      subEl.textContent = d.client + (d.version ? ' · v' + d.version : '') + (d.sensitive === 'true' ? ' · Sensitive' : ' · Standard');
      descEl.textContent = d.desc || '';
      keysEl.textContent = '';
      (d.keys || '').split('||').filter(Boolean).forEach((k) => {
        const code = document.createElement('code');
        code.textContent = k;
        keysEl.appendChild(code);
      });
      if (d.vendor) {
        vendorEl.textContent = '\u201C' + d.vendor + '\u201D';
        vendorWrap.hidden = false;
      } else {
        vendorWrap.hidden = true;
      }
      firstEl.textContent = d.first ? 'First observed: v' + d.first : 'Observed in current baseline';
      linkEl.href = d.url || '#';
      linkEl.textContent = 'View ' + d.client + ' report';
      dlg.showModal();
    });
  });

  // Fallback for Safari where closedby="any" is not yet supported
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    const outside = (e) => {
      const r = dlg.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    dlg.addEventListener('pointerdown', (e) => { pressedOutside = outside(e); });
    dlg.addEventListener('pointerup', (e) => { if (pressedOutside && outside(e)) dlg.close(); });
  }
})();
</script>
</body>
</html>{{end}}`
