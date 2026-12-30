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

	// 7. Write social preview OG card image
	if err := os.WriteFile(filepath.Join(outDir, "og-image.png"), ogImagePNG, 0644); err != nil {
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
	"verdictClass": func(tone string) string {
		switch tone {
		case "critical":
			return "verdict-critical"
		case "high":
			return "verdict-high"
		case "medium":
			return "verdict-medium"
		default:
			return "verdict-clean"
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
<style>
  :root {
    --bg: #111214;
    --surface: #17191c;
    --surface-2: #1e2024;
    --border: #2a2d33;
    --text: #e4e6ea;
    --muted: #9096a2;
    --accent: #7aa2d4;
    --ok: #6ca982;
    --critical: #e06c75;
    --critical-bg: rgba(224,108,117,.13);
    --high: #d98b54;
    --high-bg: rgba(217,139,84,.13);
    --medium: #cbb05a;
    --medium-bg: rgba(203,176,90,.12);
    --info: #9096a2;
    --info-bg: rgba(144,150,162,.1);
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 15px;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .wrap { max-width: 1020px; margin: 0 auto; padding: 28px 20px 64px; }
  header.top {
    display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between;
    gap: 14px; padding-bottom: 14px; border-bottom: 1px solid var(--border); margin-bottom: 20px;
  }
  .brand { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
  .brand h1 { margin: 0; font-size: 1.25rem; letter-spacing: -0.02em; font-weight: 650; }
  .brand .tag { font-family: var(--mono); font-size: 0.76rem; color: var(--muted); }
  nav.links { display: flex; flex-wrap: wrap; gap: 8px 18px; font-size: 0.88rem; }
  nav.links a { color: var(--muted); white-space: nowrap; }
  nav.links a:hover { color: var(--text); }
  .lead { color: var(--muted); max-width: 74ch; margin: 0 0 14px; font-size: 0.96rem; }
  .status-line {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px 16px;
    padding: 9px 0 18px; border-bottom: 1px solid var(--border); margin-bottom: 28px;
    font-size: 0.84rem; color: var(--muted);
  }
  .status-line strong { color: var(--text); font-weight: 500; }
  h2 { font-size: 1.04rem; font-weight: 650; letter-spacing: -0.01em; color: var(--text); margin: 32px 0 12px; }
  .clients-wrap { overflow-x: auto; border-top: 1px solid var(--border); border-bottom: 1px solid var(--border); }
  table.clients-table {
    width: 100%; border-collapse: collapse; background: transparent; border: none; border-radius: 0;
    font-size: 0.88rem; font-variant-numeric: tabular-nums;
  }
  table.clients-table th {
    background: transparent; color: var(--muted); font-family: var(--sans); font-size: 0.78rem;
    font-weight: 500; text-transform: none; padding: 8px 10px; border-bottom: 1px solid var(--border);
  }
  table.clients-table th:first-child, table.clients-table td:first-child { padding-left: 0; }
  table.clients-table th:last-child, table.clients-table td:last-child { padding-right: 0; }
  table.clients-table td { padding: 10px 10px; border-bottom: 1px solid #22252b; vertical-align: middle; }
  table.clients-table tbody tr:last-child td { border-bottom: none; }
  table.clients-table tbody tr:hover td { background: rgba(255,255,255,.02); }
  .client-name { font-weight: 600; color: var(--text); }
  .client-sub { font-size: 0.78rem; color: var(--muted); }
  .num { text-align: right; font-family: var(--mono); font-size: 0.82rem; color: var(--muted); white-space: nowrap; }
  .num strong { color: var(--text); font-weight: 500; }
  .ver-mono { font-family: var(--mono); font-size: 0.82rem; color: var(--text); white-space: nowrap; }
  .risk-text { font-family: var(--mono); font-size: 0.76rem; font-weight: 600; white-space: nowrap; }
  .risk-text.r-critical { color: var(--critical); }
  .risk-text.r-high { color: var(--high); }
  .risk-text.r-medium { color: var(--medium); }
  .risk-text.r-muted { color: var(--muted); font-weight: 500; }
  .risk-text.r-ok { color: var(--ok); font-weight: 500; }
  .row-actions { white-space: nowrap; text-align: right; font-size: 0.84rem; }
  .row-actions a.muted-link { color: var(--muted); margin-left: 10px; }
  .row-actions a.muted-link:hover { color: var(--text); }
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
    padding: 13px 0; border-bottom: 1px solid #22252b;
  }
  .flat-row:last-child { border-bottom: none; }
  .flat-main { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
  .flat-title { font-weight: 600; color: var(--text); font-size: 0.93rem; }
  .flat-title code { background: transparent; padding: 0; color: var(--muted); font-weight: 500; font-size: 0.86rem; }
  .flat-summary { font-size: 0.86rem; color: #c7cbd4; }
  .flat-meta { font-size: 0.78rem; color: var(--muted); }
  .flat-right { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
  .tag-quiet { font-family: var(--mono); font-size: 0.72rem; color: var(--muted); }
  .feeds-section { margin-top: 34px; padding-top: 8px; }
  .feeds-list { border-top: 1px solid var(--border); }
  .feed-line {
    display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 8px 16px;
    padding: 10px 0; border-bottom: 1px solid #22252b; font-size: 0.86rem;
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
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap: 14px; }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 16px 18px 14px; display: flex; flex-direction: column; gap: 12px;
    transition: border-color 0.15s ease;
  }
  .card:hover { border-color: #364156; }
  .card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .card-title { font-weight: 650; font-size: 0.98rem; color: var(--text); line-height: 1.25; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .card-cat { font-family: var(--mono); font-size: 0.68rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; padding: 1px 6px; border-radius: 4px; border: 1px solid var(--border); flex-shrink: 0; }
  .vendor { font-size: 0.76rem; color: var(--muted); font-family: var(--mono); margin-top: 4px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .ver { font-family: var(--mono); font-size: 0.78rem; color: var(--accent); font-weight: 600; }
  .card-status {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px;
    padding: 7px 10px;
  }
  .card-status-label { font-family: var(--mono); font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; white-space: nowrap; }
  .card-metrics {
    display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 12px;
    font-family: var(--mono); font-size: 0.78rem; font-variant-numeric: tabular-nums;
  }
  .card-metric { display: flex; align-items: baseline; justify-content: space-between; gap: 6px; padding: 2px 0; color: var(--muted); }
  .card-metric strong { color: var(--text); font-size: 0.88rem; }
  .card-metric.warn strong { color: var(--high); }
  .card-foot {
    margin-top: auto; padding-top: 10px; border-top: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    font-family: var(--mono); font-size: 0.78rem;
  }
  .card-foot a.secondary { color: var(--muted); }
  .card-foot a.secondary:hover { color: var(--text); }
  .stats-row { display: flex; flex-wrap: wrap; gap: 12px; font-size: 0.8rem; color: var(--muted); font-family: var(--mono); }
  .stats-row strong { color: var(--text); }
  .badge {
    display: inline-block; font-family: var(--mono); font-size: 0.7rem; font-weight: 700;
    padding: 2px 8px; border-radius: 999px; letter-spacing: 0.04em; white-space: nowrap; flex-shrink: 0;
  }
  .badge-critical { color: var(--critical); background: var(--critical-bg); border: 1px solid rgba(248,113,113,.35); }
  .badge-high { color: var(--high); background: var(--high-bg); border: 1px solid rgba(251,146,60,.35); }
  .badge-medium { color: var(--medium); background: var(--medium-bg); border: 1px solid rgba(250,204,21,.3); }
  .badge-info { color: var(--info); background: var(--info-bg); border: 1px solid rgba(148,163,184,.25); }
  .badge-clean { color: var(--ok); background: rgba(108,169,130,.12); border: 1px solid rgba(108,169,130,.3); }
  .badge-retro { color: var(--accent); background: rgba(122,162,212,.12); border: 1px solid rgba(122,162,212,.3); }
  .retro-banner {
    background: rgba(122,162,212,.07); border: 1px solid rgba(122,162,212,.25); border-radius: 6px;
    padding: 12px 15px; margin-bottom: 16px; font-size: 0.84rem; color: #c7cbd4; line-height: 1.5;
  }
  .retro-banner strong { color: var(--accent); }
  .migration-banner {
    background: rgba(203,176,90,.07); border: 1px solid rgba(203,176,90,.28); border-radius: 6px;
    padding: 12px 15px; margin-bottom: 16px; font-size: 0.84rem; color: #c7cbd4; line-height: 1.5;
  }
  .migration-banner strong { color: var(--medium); }
  .diff-badges { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: 6px; flex-shrink: 0; }
  .verdict {
    background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--accent);
    border-radius: 10px; padding: 18px 20px; margin-bottom: 20px; display: flex; flex-direction: column; gap: 8px;
  }
  .verdict-critical { border-left-color: var(--critical); background: linear-gradient(90deg, rgba(248,113,113,.09), var(--surface) 45%); }
  .verdict-high { border-left-color: var(--high); background: linear-gradient(90deg, rgba(251,146,60,.09), var(--surface) 45%); }
  .verdict-medium { border-left-color: var(--medium); background: linear-gradient(90deg, rgba(250,204,21,.08), var(--surface) 45%); }
  .verdict-clean { border-left-color: var(--accent); background: linear-gradient(90deg, rgba(110,231,183,.08), var(--surface) 45%); }
  .verdict-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
  .verdict-title { font-weight: 650; font-size: 1.02rem; color: var(--text); }
  .verdict-body { margin: 0; font-size: 0.89rem; color: var(--muted); max-width: 78ch; line-height: 1.5; }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 14px; }
  .kpi {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
    display: flex; flex-direction: column; gap: 4px;
  }
  .kpi-label { font-family: var(--mono); font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
  .kpi-val { font-size: 1.25rem; font-weight: 700; color: var(--text); letter-spacing: -0.02em; }
  .kpi-val.ok { color: var(--accent); }
  .kpi-val.warn { color: var(--critical); }
  .kpi-sub { font-size: 0.78rem; color: var(--muted); }
  .meta-line { font-family: var(--mono); font-size: 0.78rem; color: var(--muted); margin: 0 0 24px; line-height: 1.7; }
  .nowrap { white-space: nowrap; }
  .kpi-link { color: inherit; text-decoration: none; transition: border-color 0.15s ease; }
  .kpi-link:hover { border-color: var(--accent); text-decoration: none; }
  .section-head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 10px; margin: 32px 0 14px; }
  .section-head h2 { margin: 0; }
  .section-note { font-size: 0.82rem; color: var(--muted); margin: -6px 0 14px; max-width: 76ch; }
  details.disclosure {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 10px 16px; margin-top: 12px;
  }
  details.disclosure summary {
    cursor: pointer; font-family: var(--mono); font-size: 0.82rem; color: var(--muted);
    list-style: none; display: flex; align-items: center; justify-content: space-between; gap: 8px;
  }
  details.disclosure summary::-webkit-details-marker { display: none; }
  details.disclosure summary::after { content: "▸"; font-size: 0.9rem; color: var(--accent); }
  details.disclosure[open] summary::after { content: "▾"; }
  details.disclosure[open] summary { color: var(--text); margin-bottom: 12px; }
  .legend-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; font-size: 0.82rem; color: var(--muted); }
  .legend-item { display: flex; flex-direction: column; gap: 4px; background: var(--surface-2); padding: 10px 12px; border-radius: 8px; }
  .cap-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .cap-grid.single { grid-template-columns: 1fr; }
  .cap-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px; display: flex; flex-direction: column; gap: 6px;
  }
  .cap-card.cap-sensitive { border-left: 3px solid var(--high); }
  .cap-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; }
  .cap-name { font-weight: 650; font-size: 0.93rem; color: var(--text); }
  .cap-desc { font-size: 0.83rem; color: var(--muted); margin: 0; line-height: 1.45; }
  .cap-vendor { font-size: 0.8rem; color: #cbd5e1; background: var(--surface-2); padding: 6px 9px; border-radius: 6px; border-left: 2px solid var(--border); }
  .cap-keys { font-family: var(--mono); font-size: 0.73rem; color: #64748b; overflow-wrap: anywhere; word-break: normal; }
  .recon-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 13px 16px; display: flex; flex-direction: column; gap: 6px;
  }
  .recon-card.recon-noise { opacity: 0.72; }
  .recon-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .recon-title { font-weight: 650; font-size: 0.93rem; color: var(--text); }
  .recon-desc { font-size: 0.84rem; color: var(--muted); margin: 0; line-height: 1.45; }
  .ep-group { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; margin-bottom: 10px; }
  .ep-group-title { font-weight: 650; font-size: 0.88rem; color: var(--text); margin-bottom: 8px; display: flex; justify-content: space-between; }
  .ep-chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .ep-chip { font-family: var(--mono); font-size: 0.78rem; color: #cbd5e1; background: var(--surface-2); border: 1px solid var(--border); padding: 3px 8px; border-radius: 6px; }
  .finding-card {
    background: var(--surface); border: 1px solid var(--border); border-left: 3px solid var(--info);
    border-radius: 10px; padding: 13px 16px; display: flex; flex-direction: column; gap: 6px;
  }
  .finding-card.f-critical { border-left-color: var(--critical); }
  .finding-card.f-high { border-left-color: var(--high); }
  .finding-card.f-medium { border-left-color: var(--medium); }
  .finding-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .finding-why { font-size: 0.83rem; color: var(--muted); line-height: 1.45; }
  .evidence-box {
    margin-top: 4px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 7px;
    padding: 8px 11px; font-family: var(--mono); font-size: 0.75rem; color: var(--muted);
    display: flex; flex-wrap: wrap; gap: 6px 18px;
  }
  .evidence-box strong { color: #cbd5e1; font-weight: 600; }
  .health-bar {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 12px 16px; margin-bottom: 24px; display: flex; flex-wrap: wrap;
    align-items: center; justify-content: space-between; gap: 10px; font-family: var(--mono); font-size: 0.8rem;
  }
  .health-dot { display: inline-block; width: 7px; height: 7px; border-radius: 999px; background: var(--ok); margin-right: 7px; vertical-align: middle; }
  .health-dot.err { background: var(--critical); }
  .prov-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; font-family: var(--mono); font-size: 0.78rem; }
  .prov-item { display: flex; flex-direction: column; gap: 3px; }
  .prov-label { font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
  .prov-val { color: var(--text); overflow-wrap: anywhere; }
  .first-seen { font-family: var(--mono); font-size: 0.72rem; color: var(--accent); background: rgba(110,231,183,.08); padding: 1px 6px; border-radius: 5px; }
  .matrix-legend {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 13px 16px; margin-bottom: 14px; display: flex; flex-direction: column; gap: 8px;
  }
  .matrix-legend-items {
    display: flex; flex-wrap: wrap; align-items: center; gap: 10px 20px;
    font-family: var(--mono); font-size: 0.78rem; color: var(--text);
  }
  .matrix-legend-note { font-size: 0.82rem; color: var(--muted); margin: 0; line-height: 1.45; }
  .matrix-wrap {
    overflow: auto; max-inline-size: 100%; max-block-size: min(920px, 85vh);
    border: 1px solid var(--border); border-radius: 10px; background: var(--surface);
  }
  .matrix-wrap:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .matrix-wrap table { border: none; border-radius: 0; border-collapse: separate; border-spacing: 0; overflow: visible; }
  .matrix-wrap thead { position: sticky; inset-block-start: 0; z-index: 5; }
  .matrix-wrap thead th { background: var(--surface-2); }
  .matrix-wrap th, .matrix-wrap td { border-bottom: 1px solid var(--border); padding: 7px 10px; }
  .matrix-wrap thead th.corner { position: sticky; inset-inline-start: 0; z-index: 6; background: var(--surface-2); border-right: 1px solid var(--border); min-width: 220px; }
  .matrix-wrap tbody th[scope="row"] {
    position: sticky; inset-inline-start: 0; z-index: 2; background: var(--surface);
    border-right: 1px solid var(--border); font-family: var(--sans); text-transform: none;
    color: var(--text); font-weight: 500; min-width: 220px;
  }
  .matrix-wrap tbody tr:hover th[scope="row"],
  .matrix-wrap tbody tr:hover td { background: #161b26; }
  .matrix-wrap .group-head {
    text-align: center; font-size: 0.7rem; letter-spacing: 0.08em; color: var(--accent);
    background: #141925; padding: 7px 10px; border-bottom: 1px solid var(--border);
  }
  .matrix-wrap .group-head.cli-group { color: #93c5fd; }
  .matrix-wrap .group-sep { border-left: 2px solid #364156; }
  .cell-yes, .cell-yes-std, .cell-no { text-align: center; }
  .cell-no { color: #334155; }
  .dot-btn {
    background: transparent; border: 1px solid transparent; border-radius: 999px;
    width: 30px; height: 30px; display: inline-flex; align-items: center; justify-content: center;
    cursor: pointer; font-size: 1rem; line-height: 1; padding: 0;
    transition: background 0.12s ease, border-color 0.12s ease, transform 0.12s ease;
  }
  .dot-btn.sens { color: var(--high); }
  .dot-btn.std { color: var(--accent); }
  .dot-btn:hover { background: var(--surface-2); border-color: #3b475e; transform: scale(1.12); }
  .dot-btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .cap-dialog {
    background: var(--surface); color: var(--text); border: 1px solid #364156;
    border-radius: 12px; padding: 0; max-width: 540px; width: calc(100vw - 32px);
    box-shadow: 0 20px 60px rgba(0,0,0,.6);
  }
  .cap-dialog:modal { overscroll-behavior: contain; }
  .cap-dialog::backdrop { background: rgba(5, 7, 11, 0.72); backdrop-filter: blur(3px); overflow: hidden; overscroll-behavior: contain; }
  .cap-dialog-inner { padding: 20px 22px; display: flex; flex-direction: column; gap: 14px; }
  .cap-dialog-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
  .cap-dialog-title { margin: 0; font-size: 1.05rem; font-weight: 650; color: var(--text); line-height: 1.3; }
  .cap-dialog-sub { font-family: var(--mono); font-size: 0.76rem; color: var(--muted); margin-top: 3px; }
  .cap-dialog-close {
    background: var(--surface-2); border: 1px solid var(--border); color: var(--muted);
    font-family: var(--mono); font-size: 0.78rem; padding: 4px 10px; border-radius: 6px; cursor: pointer; flex-shrink: 0;
  }
  .cap-dialog-close:hover { color: var(--text); border-color: var(--accent); }
  .cap-dialog-section { display: flex; flex-direction: column; gap: 5px; }
  .cap-dialog-label { font-family: var(--mono); font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .cap-dialog-keys { display: flex; flex-wrap: wrap; gap: 6px; }
  .cap-dialog-foot { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding-top: 10px; border-top: 1px solid var(--border); font-family: var(--mono); font-size: 0.78rem; }
  .diff-summary { font-size: 0.84rem; color: #cbd5e1; }
  .list { display: flex; flex-direction: column; gap: 10px; }
  .diff-row {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 18px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
  }
  .diff-main { display: flex; flex-direction: column; gap: 4px; }
  .diff-title { font-weight: 600; color: var(--text); }
  .diff-meta { font-family: var(--mono); font-size: 0.8rem; color: var(--muted); }
  code { font-family: var(--mono); font-size: 0.86em; background: var(--surface-2); padding: 1px 5px; border-radius: 4px; }
  table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: 0.86rem; }
  th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid var(--border); }
  th { font-family: var(--mono); font-size: 0.76rem; text-transform: uppercase; color: var(--muted); background: var(--surface-2); }
  tr:last-child td { border-bottom: none; }
  ul.clean { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 8px; }
  ul.clean li { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; font-size: 0.9rem; }
  .pill-bar { display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }
  .pill { background: var(--surface); border: 1px solid var(--border); color: var(--muted); font-family: var(--mono); font-size: 0.78rem; padding: 5px 11px; border-radius: 999px; cursor: pointer; }
  .pill.active { color: var(--text); border-color: var(--accent); background: rgba(110,231,183,.09); }
  .hero-box {
    background: linear-gradient(135deg, rgba(110,231,183,.07), rgba(18,22,31,.9) 55%);
    border: 1px solid var(--border); border-radius: 12px; padding: 24px 26px; margin-bottom: 28px;
  }
  .hero-box h2 { margin: 0 0 8px; font-size: 1.3rem; text-transform: none; letter-spacing: -0.02em; color: var(--text); font-family: var(--sans); }
  .hero-box p { margin: 0; color: var(--muted); max-width: 68ch; font-size: 0.96rem; }
  .steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 8px; }
  .step {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 16px; position: relative;
  }
  .step-num { font-family: var(--mono); font-size: 0.74rem; color: var(--accent); letter-spacing: 0.08em; margin-bottom: 6px; font-weight: 700; }
  .step-title { font-weight: 650; font-size: 0.98rem; margin-bottom: 6px; color: var(--text); }
  .step-desc { font-size: 0.85rem; color: var(--muted); margin: 0; line-height: 1.45; }
  .feat-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 12px; }
  .feat {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 16px 18px; display: flex; flex-direction: column; gap: 6px;
  }
  .feat-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
  .feat-title { font-weight: 650; font-size: 0.95rem; color: var(--text); }
  .feat-tag { font-family: var(--mono); font-size: 0.72rem; color: var(--muted); background: var(--surface-2); padding: 2px 7px; border-radius: 6px; white-space: nowrap; flex-shrink: 0; }
  .feat p { margin: 0; font-size: 0.86rem; color: var(--muted); line-height: 1.5; }
  .sev-stack { display: flex; flex-direction: column; gap: 10px; }
  .sev-card {
    background: var(--surface); border: 1px solid var(--border); border-left: 3px solid var(--info);
    border-radius: 10px; padding: 14px 18px; display: grid; grid-template-columns: 110px 1fr; gap: 14px; align-items: start;
  }
  .sev-card.sev-critical { border-left-color: var(--critical); }
  .sev-card.sev-high { border-left-color: var(--high); }
  .sev-card.sev-medium { border-left-color: var(--medium); }
  .sev-card.sev-info { border-left-color: var(--info); }
  .sev-body { display: flex; flex-direction: column; gap: 4px; }
  .sev-title { font-weight: 600; font-size: 0.92rem; color: var(--text); }
  .sev-desc { font-size: 0.85rem; color: var(--muted); }
  .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .feed-card {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 13px 16px; transition: border-color 0.15s ease;
  }
  .feed-card:hover { border-color: var(--accent); text-decoration: none; }
  .feed-card-title { font-weight: 600; font-size: 0.92rem; color: var(--text); }
  .feed-card-sub { font-size: 0.8rem; color: var(--muted); margin-top: 2px; }
  .terminal {
    background: #07090d; border: 1px solid var(--border); border-radius: 10px;
    padding: 16px 18px; font-family: var(--mono); font-size: 0.82rem; line-height: 1.65;
    overflow-x: auto; color: var(--text); margin: 0;
  }
  .terminal .c { color: #64748b; }
  .terminal .p { color: var(--accent); user-select: none; }
  .alert-box {
    background: linear-gradient(135deg, rgba(110,231,183,.06), rgba(18,22,31,.92) 60%);
    border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-top: 28px;
  }
  .alert-box-head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 8px; margin-bottom: 12px; }
  .alert-box-title { font-weight: 650; font-size: 1rem; color: var(--text); }
  .alert-box-sub { font-size: 0.84rem; color: var(--muted); }
  .alert-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 10px; }
  .sub-card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 9px;
    padding: 12px 14px; display: flex; flex-direction: column; gap: 8px;
  }
  .sub-card-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .sub-card-name { font-weight: 600; font-size: 0.88rem; color: var(--text); }
  .sub-card-desc { font-size: 0.79rem; color: var(--muted); line-height: 1.4; }
  .sub-actions { display: flex; gap: 8px; align-items: center; margin-top: auto; }
  .btn-copy {
    background: var(--surface-2); border: 1px solid var(--border); color: var(--text);
    font-family: var(--mono); font-size: 0.74rem; padding: 4px 9px; border-radius: 6px; cursor: pointer;
  }
  .btn-copy:hover { border-color: var(--accent); color: var(--accent); }
  @media (max-width: 680px) {
    .sev-card { grid-template-columns: 1fr; gap: 8px; }
    .cap-grid { grid-template-columns: 1fr; }
  }
  footer { margin-top: 48px; padding-top: 18px; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.82rem; font-family: var(--mono); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
</style>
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
<div class="wrap">
  <header class="top">
    <div class="brand">
      <h1>{{.Site.SiteTitle}}</h1>
    </div>
    <nav class="links">
      <a href="matrix.html">Compare matrix</a>
      <a href="about.html">How it works</a>
      <a href="#subscribe">Alerts</a>
      <a href="https://github.com/tagmark-dev/tagmark-watch">GitHub</a>
      <a href="https://tagmark.dev">tagmark.dev</a>
    </nav>
  </header>

  <p class="lead">Independent static changelog of binary, permission, signing, and telemetry changes across AI desktop apps and CLIs.</p>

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
    <a href="matrix.html" style="font-size:.85rem">Compare permissions matrix</a>
  </div>
  <div class="clients-wrap">
    <table class="clients-table">
      <thead>
        <tr>
          <th>Client</th>
          <th>Type</th>
          <th>Version</th>
          <th style="text-align:right">Entitlements</th>
          <th style="text-align:right">High-entropy</th>
          <th>Latest diff</th>
          <th style="text-align:right">Report</th>
        </tr>
      </thead>
      <tbody>
        {{range .Targets}}
        <tr>
          <td>
            <a class="client-name" href="{{.TargetPageURL}}">{{.Config.Name}}</a>
            <div class="client-sub">{{.Config.Vendor}} · {{prettySource .Config.Source.Type}}</div>
          </td>
          <td class="client-sub">{{prettyCategory .Config.Category}}</td>
          <td class="ver-mono">{{if .Snapshot}}v{{.Snapshot.Version}}{{else}}—{{end}}</td>
          <td class="num">{{if .Snapshot}}<strong>{{len .Snapshot.Entitlements}}</strong>{{else}}—{{end}}</td>
          <td class="num">{{if .Snapshot}}<strong>{{.Snapshot.Stats.OpaqueHighEnt}}</strong>{{else}}—{{end}}</td>
          <td>
            {{if .Diffs}}
              {{$latestRep := (index .Diffs 0).Report}}
              {{if isIncompleteDiff $latestRep}}
                <span class="risk-text r-high">INCOMPLETE</span>
              {{else if or $latestRep.CorrelatedAlert (eq $latestRep.RiskLevel "critical")}}
                <span class="risk-text r-critical">{{diffBadgeLabel $latestRep}}</span>
              {{else if eq $latestRep.RiskLevel "high"}}
                <span class="risk-text r-high">HIGH</span>
              {{else if eq $latestRep.RiskLevel "medium"}}
                <span class="risk-text r-medium">MEDIUM</span>
              {{else if gt (len $latestRep.NotableRemovals) 0}}
                <span class="risk-text r-ok">Removals</span>
              {{else}}
                <span class="risk-text r-muted">Routine</span>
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
          <td class="row-actions">
            <a href="{{.TargetPageURL}}">View report</a>
            {{if .LatestDiffURL}}<a class="muted-link" href="{{.LatestDiffURL}}">Diff</a>{{end}}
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
        <div class="flat-summary">{{summarizeDiff .Report}}</div>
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

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by tagmark-watch</span>
    <span><a href="https://github.com/tagmark-dev/tagmark-watch">Open source (MIT)</a> · Metadata indicators only</span>
  </footer>
</div>
<script>
document.querySelectorAll('.filter-tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.filter-tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const mode = btn.dataset.filter;
    document.querySelectorAll('#diff-list .flat-row').forEach(row => {
      const risk = row.dataset.risk, cat = row.dataset.cat;
      let show = true;
      if (mode === 'elevated') show = (risk === 'critical' || risk === 'high');
      else if (mode === 'desktop' || mode === 'cli') show = (cat === mode);
      row.style.display = show ? '' : 'none';
    });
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
<div class="wrap">
  <header class="top">
    <div class="brand">
      <h1><a href="../index.html" style="color:inherit">{{.Site.SiteTitle}}</a> <span style="color:var(--muted);font-weight:400">›</span> {{.Target.Config.Name}}</h1>
    </div>
    <nav class="links">
      <a href="../index.html">← All Clients</a>
      <a href="../matrix.html">Compare</a>
      <a href="../about.html">How It Works</a>
      <a href="https://github.com/tagmark-dev/tagmark-watch">GitHub</a>
      <a href="{{.Target.Config.Homepage}}">Vendor Site</a>
    </nav>
  </header>

  {{if .Target.Snapshot}}
  {{$s := .Target.Snapshot}}

  <section class="verdict {{verdictClass .Verdict.Tone}}">
    <div class="verdict-head">
      <span class="badge {{verdictBadgeClass .Verdict.Tone}}">{{.Verdict.Badge}}</span>
      <span class="verdict-title">{{.Verdict.Headline}}</span>
    </div>
    <p class="verdict-body">{{.Verdict.Body}}</p>
  </section>

  <div class="kpi-grid">
    {{if eq (len .OpaqueFiles) 0}}
    <div class="kpi">
      <span class="kpi-label">Encrypted / Opaque Blobs</span>
      <span class="kpi-val ok">0 detected</span>
      <span class="kpi-sub">No unexplained high-entropy files</span>
    </div>
    {{else}}
    <a class="kpi kpi-link" href="#opaque-files">
      <span class="kpi-label">Encrypted / Opaque Blobs</span>
      <span class="kpi-val warn">{{len .OpaqueFiles}} flagged</span>
      <span class="kpi-sub">Inspect flagged {{plural (len .OpaqueFiles) "file" "files"}} ↓</span>
    </a>
    {{end}}
    <div class="kpi">
      <span class="kpi-label">OS Capabilities</span>
      <span class="kpi-val">{{len .Capabilities}} declared</span>
      <span class="kpi-sub">{{.SensitiveCount}} sensitive (camera, mic, location, etc.)</span>
    </div>
    <div class="kpi">
      <span class="kpi-label">Executable Footprint</span>
      <span class="kpi-val">{{$s.Stats.NativeBinaries}} native · {{$s.Stats.WasmModules}} Wasm</span>
      <span class="kpi-sub">{{humanBytes $s.Stats.TotalBytes}} · {{plural $s.Stats.TotalFiles "file" "files"}}{{if gt $s.Stats.AsarEntries 0}} (+{{$s.Stats.AsarEntries}} in ASAR){{end}}</span>
    </div>
    <a class="kpi kpi-link" href="#domains">
      <span class="kpi-label">API / Telemetry Paths</span>
      <span class="kpi-val">{{len .CleanEndpoints}}</span>
      <span class="kpi-sub">{{plural (len $s.Domains) "external domain" "external domains"}} ↓</span>
    </a>
  </div>
  <p class="meta-line">Version <code>{{$s.Version}}</code> · {{.Target.Config.Vendor}} ({{.Target.Config.Category}}){{if $s.BundleID}} · Bundle <code>{{$s.BundleID}}</code>{{end}}{{if gt $s.Stats.AsarArchives 0}} · {{plural $s.Stats.AsarArchives "ASAR archive" "ASAR archives"}} ({{$s.Stats.AsarEntries}} entries){{end}}{{if $s.Provenance}}{{if not $s.Provenance.PublishedAt.IsZero}} · <span class="nowrap">Released {{fmtTime $s.Provenance.PublishedAt}}</span>{{end}}{{end}} · <span class="nowrap">Scanned {{fmtTime $s.ScannedAt}}</span>{{if $s.Retrospective}} · <span class="badge badge-retro">RETROSPECTIVE</span>{{end}}</p>

  {{if or $s.Provenance $s.Signing}}
  <h2>Artifact Provenance &amp; Signing</h2>
  <div class="prov-grid">
    {{if $s.Provenance}}
      {{if $s.Provenance.ArtifactSHA256}}<div class="prov-item"><span class="prov-label">Artifact SHA-256</span><span class="prov-val"><code>{{shortHash $s.Provenance.ArtifactSHA256}}</code> ({{humanBytes $s.Provenance.ArtifactSize}})</span></div>{{end}}
      {{if $s.Provenance.Channel}}<div class="prov-item"><span class="prov-label">Channel / Format</span><span class="prov-val">{{$s.Provenance.Channel}} · {{$s.Kind}}{{if $s.Arch}} ({{$s.Arch}}){{end}}</span></div>{{end}}
      {{if not $s.Provenance.PublishedAt.IsZero}}<div class="prov-item"><span class="prov-label">Vendor Released</span><span class="prov-val">{{fmtTime $s.Provenance.PublishedAt}}</span></div>{{end}}
    {{end}}
    <div class="prov-item"><span class="prov-label">Scanned By Watch</span><span class="prov-val">{{fmtTime $s.ScannedAt}}{{if $s.Retrospective}} (retrospective backfill){{end}}</span></div>
    {{if $s.Signing}}
      {{if $s.Signing.TeamID}}<div class="prov-item"><span class="prov-label">macOS Team ID</span><span class="prov-val"><code>{{$s.Signing.TeamID}}</code></span></div>{{end}}
      {{if $s.Signing.Authority}}<div class="prov-item"><span class="prov-label">Signing Authority</span><span class="prov-val">{{$s.Signing.Authority}}</span></div>{{end}}
      {{if $s.Signing.VerifyDetail}}<div class="prov-item"><span class="prov-label">Signature Check</span><span class="prov-val">{{$s.Signing.VerifyDetail}}</span></div>{{end}}
    {{end}}
    {{if $s.AnalyzerVersion}}<div class="prov-item"><span class="prov-label">Analyzer</span><span class="prov-val">v{{$s.AnalyzerVersion}}{{if $s.ScanStatus}} ({{$s.ScanStatus}}){{end}}</span></div>{{end}}
  </div>
  {{end}}

  {{if .OpaqueFiles}}
  <div class="section-head" id="opaque-files">
    <h2>Flagged High-Entropy / Opaque Files ({{len .OpaqueFiles}})</h2>
  </div>
  <p class="section-note">Files with Shannon entropy &ge; 7.5 that do not match standard ZIP, GZIP, media, font, or 3D archive headers. High entropy can mean encryption, custom compression, or packed data assets—worth verifying what each file does.</p>
  <table>
    <thead><tr><th>File Path</th><th>Kind</th><th>Size</th><th>Entropy</th></tr></thead>
    <tbody>
      {{range .OpaqueFiles}}<tr><td><code>{{.Path}}</code></td><td><code>{{.Kind}}</code></td><td>{{humanBytes .Size}}</td><td><strong>{{printf "%.3f" .Entropy}}</strong> / 8.0</td></tr>{{end}}
    </tbody>
  </table>
  {{end}}

  {{if .Target.Diffs}}
  <div class="section-head">
    <h2>Release History &amp; Diffs ({{len .Target.Diffs}})</h2>
  </div>
  <div class="list">
    {{range .Target.Diffs}}
    <div class="diff-row">
      <div class="diff-main">
        <a class="diff-title" href="../{{.ReportURL}}"><code>{{.Report.FromVersion}}</code> → <code>{{.Report.ToVersion}}</code></a>
        <div class="diff-summary">{{summarizeDiff .Report}}</div>
        <div class="diff-meta">{{if not .Report.PublishedAt.IsZero}}Released {{fmtDate .Report.PublishedAt}} · Scanned {{fmtDate .GeneratedAt}}{{else}}Scanned {{fmtTime .GeneratedAt}}{{end}} · Critical {{.Report.Summary.Critical}} · High {{.Report.Summary.High}} · Medium {{.Report.Summary.Medium}}</div>
      </div>
      <div class="diff-badges">
        {{if .Report.FrameworkMigration}}<span class="badge badge-medium" title="{{.Report.FrameworkMigration}}">MIGRATION</span>{{end}}
        {{if .Report.Retrospective}}<span class="badge badge-retro" title="Historical backfill analyzed after vendor release">RETROSPECTIVE</span>{{end}}
        <span class="badge {{diffBadgeClass .Report}}">{{diffBadgeLabel .Report}}</span>
      </div>
    </div>
    {{end}}
  </div>
  <details class="disclosure">
    <summary>What do CRITICAL / HIGH / MEDIUM / INFO badges mean?</summary>
    <div class="legend-grid">
      <div class="legend-item"><div><span class="badge badge-critical">CRITICAL</span></div><div><strong>Review before updating.</strong> New encrypted/high-entropy binary, standalone Wasm, new sensitive OS permission, or global input hook. Not a malware verdict—just highest priority to verify.</div></div>
      <div class="legend-item"><div><span class="badge badge-high">HIGH</span></div><div><strong>Notable surface change.</strong> New native binary, bulk Wasm bundle, telemetry host/endpoint, or hardware/network recon signal.</div></div>
      <div class="legend-item"><div><span class="badge badge-medium">MEDIUM</span></div><div><strong>Minor surface change.</strong> New external domain, general API path, low-entropy data file, or custom URL scheme.</div></div>
      <div class="legend-item"><div><span class="badge badge-info">INFO</span></div><div><strong>Routine update.</strong> Code/bugfix changes with zero new permissions, encrypted blobs, domains, endpoints, or recon hooks.</div></div>
    </div>
  </details>
  {{end}}

  {{if .Capabilities}}
  <h2>What This App Can Access ({{len .Capabilities}})</h2>
  <p class="section-note">Declared macOS entitlements and privacy prompts bundled in v{{$s.Version}}. On macOS, sensitive permissions still require you to click "Allow" unless already granted{{if .Target.Diffs}}—watch the diffs above for newly added capabilities{{else}}—future updates will diff against this baseline{{end}}.</p>
  {{$capSeen := .History.CapFirstSeen}}
  <div class="cap-grid {{if eq (len .Capabilities) 1}}single{{end}}">
    {{range .Capabilities}}
    <div class="cap-card {{if eq .Level "sensitive"}}cap-sensitive{{end}}">
      <div class="cap-head">
        <span class="cap-name">{{.Name}}</span>
        {{if eq .Level "sensitive"}}<span class="badge badge-high">SENSITIVE</span>{{else}}<span class="badge badge-info">STANDARD</span>{{end}}
      </div>
      <p class="cap-desc">{{.Explanation}}</p>
      {{if .VendorNote}}<div class="cap-vendor"><strong>App's prompt:</strong> “{{.VendorNote}}”</div>{{end}}
      <div class="cap-keys">{{join .Keys ", "}}{{with index $capSeen .Name}} · <span class="first-seen">first observed v{{.}}</span>{{end}}</div>
    </div>
    {{end}}
  </div>
  {{end}}

  {{if gt .History.SnapshotCount 1}}
  {{if .History.CapTimeline}}
  <details class="disclosure">
    <summary>Capability timeline across {{.History.SnapshotCount}} tracked releases (since v{{.History.FirstVersion}})</summary>
    <table>
      <thead><tr><th>Capability</th><th>First Observed</th><th>Current Status</th></tr></thead>
      <tbody>
        {{range .History.CapTimeline}}
        <tr>
          <td><strong>{{.Name}}</strong></td>
          <td><code>v{{.FirstObserved}}</code></td>
          <td>{{if .Active}}<span class="badge badge-clean">ACTIVE</span>{{else}}<span class="badge badge-info">REMOVED in v{{.RemovedIn}}</span>{{end}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </details>
  {{end}}
  {{end}}

  {{if or $s.Entitlements $s.PrivacyKeys}}
  <details class="disclosure">
    <summary>Inspect raw macOS entitlements ({{len $s.Entitlements}}){{if $s.PrivacyKeys}} &amp; Info.plist keys ({{len $s.PrivacyKeys}}){{end}}</summary>
    {{if $s.Entitlements}}
    <ul class="clean" style="margin-bottom:10px">
      {{range sortedKeys $s.Entitlements}}<li><code>{{.}}</code>: <code>{{index $s.Entitlements .}}</code></li>{{end}}
    </ul>
    {{end}}
    {{if $s.PrivacyKeys}}
    <ul class="clean">
      {{range sortedKeys $s.PrivacyKeys}}<li><code>{{.}}</code> — {{index $s.PrivacyKeys .}}</li>{{end}}
    </ul>
    {{end}}
  </details>
  {{end}}

  {{if or .ReconViews .FilteredRecons}}
  <h2>System &amp; Hardware Signals in This Build ({{len .ReconViews}})</h2>
  <p class="section-note">Static API and command references found in executable code for v{{$s.Version}}. Presence alone is often normal (for Computer Use, shortcuts, or telemetry SDKs){{if .Target.Diffs}}—pay attention when a release <em>newly adds</em> one in a diff above{{else}}—future diffs will alert if new ones are added{{end}}.</p>
  {{if .ReconViews}}
  {{$sigSeen := .History.SignalFirstSeen}}
  <div class="list">
    {{range .ReconViews}}
    <div class="recon-card">
      <div class="recon-top">
        <span class="recon-title">{{.Label}}</span>
        <code>{{.Signal}}</code>
        <span class="badge badge-medium">{{.Category}}</span>
        {{with index $sigSeen .Signal}}<span class="first-seen">first observed v{{.}}</span>{{end}}
      </div>
      <p class="recon-desc">{{.Explanation}}</p>
      <div class="cap-keys">Found in: {{join .Files ", "}}</div>
    </div>
    {{end}}
  </div>
  {{end}}
  {{if .FilteredRecons}}
  <details class="disclosure">
    <summary>Filtered non-code string matches ({{len .FilteredRecons}} — UI translations or syntax grammars)</summary>
    <div class="list">
      {{range .FilteredRecons}}
      <div class="recon-card recon-noise">
        <div class="recon-top">
          <span class="recon-title">{{.Label}}</span>
          <code>{{.Signal}}</code>
          <span class="badge badge-info">{{.NoiseReason}}</span>
        </div>
        <p class="recon-desc">{{.Explanation}}</p>
        <div class="cap-keys">Found in: {{join .Files ", "}}</div>
      </div>
      {{end}}
    </div>
  </details>
  {{end}}
  {{end}}

  {{if .EndpointGroups}}
  <h2>API &amp; Telemetry Paths ({{len .CleanEndpoints}})</h2>
  <p class="section-note">High-signal HTTP backend and telemetry paths referenced inside v{{$s.Version}}, grouped by purpose.</p>
  {{range .EndpointGroups}}
  <div class="ep-group">
    <div class="ep-group-title"><span>{{.Name}}</span><span class="vendor">{{plural (len .Items) "path" "paths"}}</span></div>
    <div class="ep-chips">
      {{range capSlice .Items 14}}<span class="ep-chip">{{.}}</span>{{end}}
    </div>
    {{if gt (len .Items) 14}}
    <details class="disclosure" style="margin-top:10px">
      <summary>Show all {{len .Items}} paths in {{.Name}}</summary>
      <div class="ep-chips">
        {{range .Items}}<span class="ep-chip">{{.}}</span>{{end}}
      </div>
    </details>
    {{end}}
  </div>
  {{end}}
  {{end}}

  {{if $s.Domains}}
  <div id="domains">
    <details class="disclosure">
      <summary>Inspect external domains referenced in v{{$s.Version}} ({{len $s.Domains}})</summary>
      <div class="ep-chips">
        {{range $s.Domains}}<span class="ep-chip">{{.}}</span>{{end}}
      </div>
    </details>
  </div>
  {{end}}

  {{else}}
  <p class="lead">No snapshot recorded yet for {{.Target.Config.Name}}.</p>
  {{end}}

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by tagmark-watch</span>
    <a href="../index.html">Back to dashboard</a>
  </footer>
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
<div class="wrap">
  {{$r := .Diff.Report}}
  <header class="top">
    <div class="brand">
      <h1>{{.Diff.TargetName}} <code>{{$r.FromVersion}}</code> → <code>{{$r.ToVersion}}</code></h1>
      <span class="badge {{diffBadgeClass $r}}">{{diffBadgeLabel $r}}</span>
      {{if $r.FrameworkMigration}}<span class="badge badge-medium" title="{{$r.FrameworkMigration}}">MIGRATION</span>{{end}}
      {{if $r.Retrospective}}<span class="badge badge-retro" title="Historical backfill analyzed after vendor release">RETROSPECTIVE</span>{{end}}
    </div>
    <nav class="links">
      <a href="../../index.html">← Dashboard</a>
      <a href="../../targets/{{.Diff.TargetID}}.html">Client Surface</a>
      <a href="../../about.html">How It Works</a>
      <a href="{{.Diff.Slug}}.json">Raw JSON</a>
    </nav>
  </header>

  {{if $r.Retrospective}}
  <div class="retro-banner">
    <strong>Retrospective analysis:</strong> This release was published by the vendor{{if not $r.PublishedAt.IsZero}} on <code>{{fmtTime $r.PublishedAt}}</code>{{end}} and backfilled from the official vendor archive by Tagmark Watch on <code>{{fmtTime $r.GeneratedAt}}</code> for historical verification. Static indicators establish structural artifact changes only and do not establish runtime behavior.
  </div>
  {{end}}
  {{if $r.FrameworkMigration}}
  <div class="migration-banner">
    <strong>Major framework migration detected:</strong> {{$r.FrameworkMigration}}. Broad binary, permission, and resource-pack changes are expected across an architecture rewrite—evaluate individual findings in that context rather than as an isolated patch.
  </div>
  {{end}}

  <section class="verdict {{verdictClass .Verdict.Tone}}">
    <div class="verdict-head">
      <span class="badge {{verdictBadgeClass .Verdict.Tone}}">{{.Verdict.Badge}}</span>
      <span class="verdict-title">{{.Verdict.Headline}}</span>
    </div>
    <p class="verdict-body">{{.Verdict.Body}}</p>
    {{if $r.ScanWarnings}}
    <ul class="clean" style="margin-top:6px">
      {{range $r.ScanWarnings}}<li style="color:var(--high);font-family:var(--mono);font-size:.78rem">{{.}}</li>{{end}}
    </ul>
    {{end}}
  </section>
  <p class="meta-line">{{if not $r.PublishedAt.IsZero}}Released <strong>{{fmtTime $r.PublishedAt}}</strong> · {{end}}Scanned/Analyzed <strong>{{fmtTime $r.GeneratedAt}}</strong>{{if $r.Retrospective}} · <strong>Retrospective backfill</strong>{{end}}{{if $r.ScanStatus}} · Scan status: <strong>{{$r.ScanStatus}}</strong>{{end}} · Critical: <strong>{{$r.Summary.Critical}}</strong> · High: <strong>{{$r.Summary.High}}</strong> · Medium: <strong>{{$r.Summary.Medium}}</strong> · Info: <strong>{{$r.Summary.Info}}</strong></p>

  <h2>Findings ({{len $r.Findings}})</h2>
  {{if $r.Findings}}
  <div class="list">
    {{range $r.Findings}}
    <div class="finding-card f-{{.Severity}}">
      <div class="finding-top">
        <span class="badge {{riskClass .Severity}}">{{upper (printf "%s" .Severity)}}</span>
        {{if .Confidence}}<span class="badge badge-info">{{upper .Confidence}} CONFIDENCE</span>{{end}}
        <strong>{{.Title}}</strong>
      </div>
      {{if .Detail}}<div class="diff-meta">{{.Detail}}</div>{{end}}
      {{$why := explainFinding .}}{{if $why}}<div class="finding-why">{{$why}}</div>{{end}}
      {{if .Evidence}}
      <div class="evidence-box">
        {{if .Evidence.Location}}<span><strong>Location:</strong> {{.Evidence.Location}}</span>{{end}}
        {{if .Evidence.EvidenceType}}<span><strong>Evidence:</strong> {{.Evidence.EvidenceType}}</span>{{end}}
        {{if .Evidence.RuntimeStatus}}<span><strong>Runtime:</strong> {{.Evidence.RuntimeStatus}}</span>{{end}}
      </div>
      {{end}}
    </div>
    {{end}}
  </div>
  {{else}}
  <p class="lead">{{if and $r.ScanStatus (ne $r.ScanStatus "COMPLETE")}}No findings extracted from the portions scanned, but this comparison was incomplete—see scan warnings above.{{else}}No new permissions, opaque binaries, domains, telemetry endpoints, or host-recon indicators detected in this release.{{end}}</p>
  {{end}}

  {{if $r.NotableRemovals}}
  <h2>Notable Removals &amp; Remediation ({{len $r.NotableRemovals}})</h2>
  <p class="section-note">Previously flagged high-entropy binaries, sensitive permissions, host-recon signals, or telemetry endpoints that were removed in this release.</p>
  <div class="list">
    {{range $r.NotableRemovals}}
    <div class="finding-card" style="border-left-color:var(--accent)">
      <div class="finding-top">
        <span class="badge badge-clean">REMOVED</span>
        <strong>{{.Title}}</strong>
      </div>
      {{if .Detail}}<div class="diff-meta">{{.Detail}}</div>{{end}}
    </div>
    {{end}}
  </div>
  {{end}}

  {{if or $r.AddedFiles $r.RemovedFiles $r.ModifiedFiles}}
  <h2>Binary &amp; Artifact Changes</h2>
  <table>
    <thead><tr><th>Change</th><th>Path</th><th>Kind</th><th>Size Delta</th><th>Entropy</th></tr></thead>
    <tbody>
      {{range capAddedFiles $r.AddedFiles 25}}<tr><td><span class="badge badge-critical">+ ADD</span></td><td><code>{{.Path}}</code></td><td><code>{{.Kind}}</code></td><td>{{humanBytes .Size}}</td><td>{{printf "%.3f" .Entropy}}</td></tr>{{end}}
      {{$moreAdd := overflowAddedFiles $r.AddedFiles 25}}{{if gt $moreAdd 0}}<tr><td><span class="badge badge-info">+ MORE</span></td><td colspan="4" style="color:var(--muted)"><em>…and {{$moreAdd}} additional files (see <a href="{{.Diff.Slug}}.json">Raw JSON</a> for the complete list)</em></td></tr>{{end}}
      {{range $r.RemovedFiles}}<tr><td><span class="badge badge-info">- REM</span></td><td><code>{{.Path}}</code></td><td><code>{{.Kind}}</code></td><td>{{humanBytes .Size}}</td><td>{{printf "%.3f" .Entropy}}</td></tr>{{end}}
      {{range $r.ModifiedFiles}}{{if not (isSameSizeModified .)}}<tr><td><span class="badge badge-medium">~ MOD</span></td><td><code>{{.Path}}</code></td><td><code>{{.Kind}}</code></td><td>{{deltaBytes .OldSize .NewSize}}</td><td>{{printf "%.3f → %.3f" .OldEntropy .NewEntropy}}</td></tr>{{end}}{{end}}
    </tbody>
  </table>
  {{$sameSize := sameSizeModifiedFiles $r.ModifiedFiles}}
  {{if gt (len $sameSize) 0}}
  <details class="disclosure">
    <summary>Same-size modified files ({{len $sameSize}} — SHA-256 changed, byte size unchanged; signature-only status unverified)</summary>
    <table>
      <thead><tr><th>Path</th><th>Kind</th><th>Size</th><th>SHA-256 Change</th><th>Entropy</th></tr></thead>
      <tbody>
        {{range $sameSize}}<tr><td><code>{{.Path}}</code></td><td><code>{{.Kind}}</code></td><td>{{humanBytes .NewSize}}</td><td><code>{{shortHash .OldSHA256}}</code> → <code>{{shortHash .NewSHA256}}</code></td><td>{{printf "%.3f → %.3f" .OldEntropy .NewEntropy}}</td></tr>{{end}}
      </tbody>
    </table>
  </details>
  {{end}}
  {{end}}

  {{if or $r.AddedDomains $r.RemovedDomains}}
  <h2>Domain Changes</h2>
  <ul class="clean">
    {{range $r.AddedDomains}}<li><code>+</code> <code>{{.}}</code></li>{{end}}
    {{range $r.RemovedDomains}}<li><code>-</code> <code>{{.}}</code></li>{{end}}
  </ul>
  {{end}}

  {{if or $r.AddedEndpoints $r.RemovedEndpoints}}
  <h2>API / Telemetry Endpoint Changes</h2>
  <ul class="clean">
    {{range $r.AddedEndpoints}}<li><code>+</code> <code>{{.}}</code></li>{{end}}
    {{range $r.RemovedEndpoints}}<li><code>-</code> <code>{{.}}</code></li>{{end}}
  </ul>
  {{end}}

  {{if or $r.AddedRecon $r.RemovedRecon}}
  <h2>Host-Recon Indicator Changes</h2>
  <ul class="clean">
    {{range $r.AddedRecon}}<li><code>+</code> <span class="badge badge-high">{{.Category}}</span> <code>{{.Signal}}</code> ({{join .Files ", "}})</li>{{end}}
    {{range $r.RemovedRecon}}<li><code>-</code> <span class="badge badge-info">{{.Category}}</span> <code>{{.Signal}}</code></li>{{end}}
  </ul>
  {{end}}

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by tagmark-watch</span>
    <a href="../../index.html">Back to dashboard</a>
  </footer>
</div>
</body>
</html>{{end}}`

const aboutTmpl = `{{define "page"}}<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>How It Works — {{.Site.SiteTitle}}</title>
  <meta name="description" content="How Tagmark Watch statically inspects AI desktop apps and CLIs for macOS entitlements, code signing, encrypted blobs, and telemetry paths.">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="{{.Site.SiteTitle}}">
  <meta property="og:title" content="How It Works — {{.Site.SiteTitle}}">
  <meta property="og:description" content="Methodology, severity &amp; confidence rubric, artifact provenance, and what static analysis can and cannot prove.">
  <meta property="og:url" content="{{.Site.SiteURL}}/about.html">
  <meta property="og:image" content="{{.Site.SiteURL}}/og-image.png">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:image" content="{{.Site.SiteURL}}/og-image.png">
  {{template "styles"}}
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <h1><a href="index.html" style="color:inherit">{{.Site.SiteTitle}}</a></h1>
      <span class="tag">how it works</span>
    </div>
    <nav class="links">
      <a href="index.html">← Dashboard</a>
      <a href="alerts.xml">Alerts RSS</a>
      <a href="https://github.com/tagmark-dev/tagmark-watch">GitHub</a>
      <a href="https://tagmark.dev">tagmark.dev</a>
    </nav>
  </header>

  <section class="hero-box">
    <h2>See what AI apps actually ship — not just what's in the release notes.</h2>
    <p>Every 6 hours, <strong>{{.Site.SiteTitle}}</strong> pulls official releases of major AI desktop apps and CLIs, inspects the binaries and archives inside, and publishes clean diffs of new permissions, encrypted payloads, endpoints, and host-recon hooks.</p>
  </section>

  <h2>Pipeline</h2>
  <div class="steps">
    <div class="step">
      <div class="step-num">01 · FETCH</div>
      <div class="step-title">Poll Official Feeds</div>
      <p class="step-desc">Checks npm, GitHub Releases, Squirrel JSON, Sparkle appcasts, and vendor update APIs for new versions.</p>
    </div>
    <div class="step">
      <div class="step-num">02 · UNPACK</div>
      <div class="step-title">Stream Inside Bundles</div>
      <p class="step-desc">Mounts <code>.dmg</code>, unpacks <code>.zip</code>/<code>.tgz</code>, and streams Electron <code>.asar</code> archives without extracting gigabytes to disk.</p>
    </div>
    <div class="step">
      <div class="step-num">03 · SCAN</div>
      <div class="step-title">Extract Indicators</div>
      <p class="step-desc">Computes SHA-256, Shannon entropy, Mach-O entitlements, privacy permissions, domains, endpoints, and recon patterns.</p>
    </div>
    <div class="step">
      <div class="step-num">04 · DIFF</div>
      <div class="step-title">Score &amp; Publish</div>
      <p class="step-desc">Compares against the previous release, pairs rebuilt content-hashed chunks, scores risk, and updates RSS &amp; JSON feeds.</p>
    </div>
  </div>

  <h2>What Each Scan Checks</h2>
  <div class="feat-grid">
    <div class="feat">
      <div class="feat-head">
        <span class="feat-title">Opaque &amp; Encrypted Payloads</span>
        <span class="feat-tag">entropy &ge; 7.5</span>
      </div>
      <p>Flags newly added high-entropy unknown binaries (like encrypted <code>.bin</code> payloads) while filtering ZIP, GZIP, media, fonts, and 3D assets by magic bytes.</p>
    </div>
    <div class="feat">
      <div class="feat-head">
        <span class="feat-title">WebAssembly &amp; Native Modules</span>
        <span class="feat-tag">.wasm / Mach-O</span>
      </div>
      <p>Tracks new Wasm modules and native addons. Automatically pairs Vite/Webpack content-hash rebuilds and ASAR pack/unpack moves to prevent noise.</p>
    </div>
    <div class="feat">
      <div class="feat-head">
        <span class="feat-title">macOS Entitlements &amp; Privacy</span>
        <span class="feat-tag">LC_CODE_SIGNATURE</span>
      </div>
      <p>Extracts embedded code-signing entitlements and <code>Info.plist</code> <code>NS*UsageDescription</code> keys (camera, mic, location, local network, Apple Events).</p>
    </div>
    <div class="feat">
      <div class="feat-head">
        <span class="feat-title">Network &amp; Telemetry Surface</span>
        <span class="feat-tag">set-based diff</span>
      </div>
      <p>Diffs referenced external domains and sensitive API paths (<code>/device_check*</code>, <code>/api/event_logging*</code>, <code>/v1/telemetry*</code>) as sets instead of raw JS lines.</p>
    </div>
    <div class="feat">
      <div class="feat-head">
        <span class="feat-title">Host-Recon Indicators</span>
        <span class="feat-tag">fingerprinting</span>
      </div>
      <p>Detects newly added hardware IDs (<code>IOPlatformUUID</code>, <code>fdesetup</code>), global input taps (<code>CGEventTapCreate</code>), and local proxy port probes.</p>
    </div>
    <div class="feat">
      <div class="feat-head">
        <span class="feat-title">Metadata Only</span>
        <span class="feat-tag">privacy-first</span>
      </div>
      <p>Snapshots store only hashes, sizes, entropy scores, permission keys, and indicator strings — never proprietary source code or user data.</p>
    </div>
  </div>

  <h2>Severity Rubric</h2>
  <div class="sev-stack">
    <div class="sev-card sev-critical">
      <div><span class="badge badge-critical">CRITICAL</span></div>
      <div class="sev-body">
        <div class="sev-title">Encrypted payloads, silent replacements, signing changes, or sensitive OS permissions</div>
        <div class="sev-desc">Correlated multi-signal changes, new unexplained high-entropy/encrypted binary, silent same-version artifact replacement, macOS code-signing tampering or Team ID change, or new sensitive macOS entitlement / TCC privacy prompt.</div>
      </div>
    </div>
    <div class="sev-card sev-high">
      <div><span class="badge badge-high">HIGH</span></div>
      <div class="sev-body">
        <div class="sev-title">New native code, Wasm, resource packs, telemetry endpoints, or host recon</div>
        <div class="sev-desc">Modified high-entropy binary, unknown high-entropy resource pack, new native binary (<code>.node</code>, <code>.dylib</code>, Mach-O) or Wasm module, telemetry domain/endpoint, or static input-monitoring / hardware / network recon reference.</div>
      </div>
    </div>
    <div class="sev-card sev-medium">
      <div><span class="badge badge-medium">MEDIUM</span></div>
      <div class="sev-body">
        <div class="sev-title">New external domains, binary assets, or URL schemes</div>
        <div class="sev-desc">New external domain reference, general API path, low-entropy binary data file, non-sensitive entitlement, or custom URL scheme.</div>
      </div>
    </div>
    <div class="sev-card sev-info">
      <div><span class="badge badge-info">INFO</span></div>
      <div class="sev-body">
        <div class="sev-title">Routine release with no new surface</div>
        <div class="sev-desc">Code or binary size updates with zero new permissions, opaque payloads, domains, telemetry paths, or host-recon indicators.</div>
      </div>
    </div>
  </div>

  <div class="two-col">
    <div>
      <h2>Subscribe &amp; Automate</h2>
      <div class="list">
        <a class="feed-card" href="alerts.xml">
          <div>
            <div class="feed-card-title">High &amp; Critical Alerts RSS</div>
            <div class="feed-card-sub">Only elevated diffs — ideal for Slack <code>/feed</code> or Discord</div>
          </div>
          <code>alerts.xml</code>
        </a>
        <a class="feed-card" href="alerts.json">
          <div>
            <div class="feed-card-title">High &amp; Critical JSON Feed</div>
            <div class="feed-card-sub">Structured alerts for webhooks &amp; automation</div>
          </div>
          <code>alerts.json</code>
        </a>
        <a class="feed-card" href="https://github.com/tagmark-dev/tagmark-watch/issues?q=is%3Aissue+label%3Aalert">
          <div>
            <div class="feed-card-title">Email Alerts via GitHub</div>
            <div class="feed-card-sub">Watch repo → Custom → Issues for zero-signup email alerts</div>
          </div>
          <code>github</code>
        </a>
        <a class="feed-card" href="feed.xml">
          <div>
            <div class="feed-card-title">All Releases RSS &amp; API</div>
            <div class="feed-card-sub">Every tracked update (including routine <code>INFO</code> releases)</div>
          </div>
          <code>feed.xml</code>
        </a>
      </div>
    </div>

    <div>
      <h2>Run Locally</h2>
      <pre class="terminal"><span class="c"># Discover installed AI apps &amp; cached CLI versions</span>
<span class="p">$ </span>tagmark-watch discover

<span class="c"># Audit any installed app offline (~2–5s)</span>
<span class="p">$ </span>tagmark-watch scan /Applications/Claude.app

<span class="c"># Diff two releases or saved snapshots</span>
<span class="p">$ </span>tagmark-watch diff old-release/ new-release/</pre>
    </div>
  </div>

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by tagmark-watch</span>
    <span>Metadata indicators only — no proprietary source redistributed</span>
  </footer>
</div>
</body>
</html>{{end}}`

const matrixTmpl = `{{define "page"}}<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Compare AI Clients — {{.Site.SiteTitle}}</title>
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
<div class="wrap">
  <header class="top">
    <div class="brand">
      <h1><a href="index.html" style="color:inherit">{{.Site.SiteTitle}}</a> <span style="color:var(--muted);font-weight:400">›</span> Compare Clients</h1>
    </div>
    <nav class="links">
      <a href="index.html">← Dashboard</a>
      <a href="about.html">How It Works</a>
      <a href="alerts.xml">Alerts RSS</a>
      <a href="https://github.com/tagmark-dev/tagmark-watch">GitHub</a>
    </nav>
  </header>

  <section class="hero-box">
    <h2>Cross-client capability comparison</h2>
    <p>Side-by-side view of declared macOS entitlements, privacy permissions, and unrecognized high-entropy files across every tracked AI client's latest verified release.</p>
  </section>

  <h2 id="matrix-heading">Declared Capabilities Matrix</h2>
  <div class="matrix-legend">
    <div class="matrix-legend-items">
      <span><span style="color:var(--high)">●</span> Sensitive declaration detected</span>
      <span><span style="color:var(--accent)">●</span> Standard declaration detected</span>
      <span><span style="color:#64748b">—</span> No matching declaration detected</span>
      <span style="color:var(--muted)">Click any <strong>●</strong> to inspect underlying keys &amp; vendor justification</span>
    </div>
    <p class="matrix-legend-note"><strong>Scope caveat:</strong> A dash (<code>—</code>) means no matching entitlement or <code>Info.plist</code> usage key was found in the inspected artifact—not a guarantee that an app cannot access a resource. Actual access depends on macOS permissions, application behavior, and execution context (CLIs run inside a terminal and can inherit permissions granted to that terminal).</p>
  </div>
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
          <th scope="col" class="{{if .GroupStart}}group-sep{{end}}" style="text-align:center;min-width:116px">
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
            <strong>{{.Capability}}</strong>
            {{if .Sensitive}} <span class="badge badge-high" style="margin-left:4px">SENSITIVE</span>{{end}}
          </th>
          {{$clients := $.Matrix.Clients}}
          {{range $idx, $cell := .Cells}}
            {{$mc := index $clients $idx}}
            {{if $cell.Declared}}
              <td class="{{if $cell.Sensitive}}cell-yes{{else}}cell-yes-std{{end}}{{if $mc.GroupStart}} group-sep{{end}}">
                <button
                  type="button"
                  class="dot-btn {{if $cell.Sensitive}}sens{{else}}std{{end}}"
                  aria-label="Inspect {{$cell.Capability}} declaration in {{$cell.ClientName}}"
                  title="Declaration detected — click to inspect keys &amp; justification"
                  data-client="{{$cell.ClientName}}"
                  data-version="{{$cell.ClientVersion}}"
                  data-url="{{$cell.ClientPageURL}}"
                  data-cap="{{$cell.Capability}}"
                  data-sensitive="{{if $cell.Sensitive}}true{{else}}false{{end}}"
                  data-desc="{{$cell.Explanation}}"
                  data-keys="{{join $cell.Keys "||"}}"
                  data-vendor="{{$cell.VendorNote}}"
                  data-first="{{$cell.FirstObserved}}">●</button>
              </td>
            {{else}}
              <td class="cell-no{{if $mc.GroupStart}} group-sep{{end}}" title="No matching declaration detected">—</td>
            {{end}}
          {{end}}
        </tr>
        {{end}}
        <tr>
          <th scope="row"><strong>Unrecognized High-Entropy Files</strong></th>
          {{range .Matrix.Clients}}
          <td class="{{if .GroupStart}}group-sep{{end}}" style="text-align:center">
            {{if gt .OpaqueHighEnt 0}}
              <a href="{{.PageURL}}#opaque-files" class="badge badge-info" title="Unrecognized high-entropy files (may include compressed resource packs — click to inspect)">{{.OpaqueHighEnt}}</a>
            {{else}}
              <span style="color:var(--muted)">0</span>
            {{end}}
          </td>
          {{end}}
        </tr>
      </tbody>
    </table>
  </div>

  <dialog id="cap-dialog" class="cap-dialog" closedby="any" aria-labelledby="cap-dialog-title">
    <div class="cap-dialog-inner">
      <div class="cap-dialog-head">
        <div>
          <h1 id="cap-dialog-title" class="cap-dialog-title"></h1>
          <div id="cap-dialog-sub" class="cap-dialog-sub"></div>
        </div>
        <form method="dialog">
          <button type="submit" class="cap-dialog-close" autofocus aria-label="Close declaration details">Close</button>
        </form>
      </div>
      <p id="cap-dialog-desc" class="cap-desc"></p>
      <div class="cap-dialog-section">
        <span class="cap-dialog-label">Underlying Declaration(s)</span>
        <div id="cap-dialog-keys" class="cap-dialog-keys"></div>
      </div>
      <div id="cap-dialog-vendor-wrap" class="cap-dialog-section" hidden>
        <span class="cap-dialog-label">Vendor Justification (Info.plist)</span>
        <div id="cap-dialog-vendor" class="cap-vendor"></div>
      </div>
      <div class="cap-dialog-foot">
        <span id="cap-dialog-first" style="color:var(--muted)"></span>
        <a id="cap-dialog-link" href="#">Inspect full surface →</a>
      </div>
    </div>
  </dialog>

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by tagmark-watch</span>
    <a href="index.html">Back to dashboard</a>
  </footer>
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
      subEl.textContent = d.client + (d.version ? ' · v' + d.version : '') + (d.sensitive === 'true' ? ' · SENSITIVE' : ' · STANDARD');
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
      linkEl.textContent = 'Inspect ' + d.client + ' surface \u2192';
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
