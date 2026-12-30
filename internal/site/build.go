package site

import (
	"bytes"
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

	// 1. Write index.html & about.html
	if err := renderTemplate(filepath.Join(outDir, "index.html"), indexTmpl, map[string]any{
		"Site":        cfg,
		"Targets":     summaries,
		"Diffs":       diffViews,
		"GeneratedAt": time.Now().UTC(),
	}); err != nil {
		return fmt.Errorf("render index.html: %w", err)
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

	// 2. Write per-target snapshot pages
	for _, ts := range summaries {
		if err := renderTemplate(filepath.Join(outDir, "targets", ts.Config.ID+".html"), targetTmpl, map[string]any{
			"Site":        cfg,
			"Target":      ts,
			"GeneratedAt": time.Now().UTC(),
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
		itemTitle := fmt.Sprintf("[%s] %s %s → %s", strings.ToUpper(string(d.Report.RiskLevel)), d.TargetName, d.Report.FromVersion, d.Report.ToVersion)
		var desc strings.Builder
		fmt.Fprintf(&desc, "Risk: %s (Critical: %d, High: %d, Medium: %d).", strings.ToUpper(string(d.Report.RiskLevel)), d.Report.Summary.Critical, d.Report.Summary.High, d.Report.Summary.Medium)
		for i, f := range d.Report.Findings {
			if i >= 8 {
				fmt.Fprintf(&desc, " (+%d more findings)", len(d.Report.Findings)-i)
				break
			}
			fmt.Fprintf(&desc, " [%s] %s.", strings.ToUpper(string(f.Severity)), f.Title)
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
		items = append(items, map[string]any{
			"id":             fmt.Sprintf("%s:%s", d.TargetID, d.Slug),
			"url":            link,
			"title":          fmt.Sprintf("[%s] %s %s → %s", strings.ToUpper(string(d.Report.RiskLevel)), d.TargetName, d.Report.FromVersion, d.Report.ToVersion),
			"date_published": d.GeneratedAt.UTC().Format(time.RFC3339),
			"tags":           []string{d.TargetID, string(d.Report.RiskLevel), d.Category},
			"summary":        fmt.Sprintf("Critical: %d, High: %d, Medium: %d, Low: %d", d.Report.Summary.Critical, d.Report.Summary.High, d.Report.Summary.Medium, d.Report.Summary.Low),
			"_tagmark_watch": map[string]any{
				"target_id":    d.TargetID,
				"from_version": d.Report.FromVersion,
				"to_version":   d.Report.ToVersion,
				"risk_level":   d.Report.RiskLevel,
				"summary":      d.Report.Summary,
				"findings":     d.Report.Findings,
			},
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
    --bg: #0b0d12;
    --surface: #12161f;
    --surface-2: #181e2a;
    --border: #242c3d;
    --text: #e6eaf2;
    --muted: #8b95a7;
    --accent: #6ee7b7;
    --critical: #f87171;
    --critical-bg: rgba(248,113,113,.14);
    --high: #fb923c;
    --high-bg: rgba(251,146,60,.14);
    --medium: #facc15;
    --medium-bg: rgba(250,204,21,.12);
    --info: #94a3b8;
    --info-bg: rgba(148,163,184,.12);
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 28px 20px 64px; }
  header.top {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 16px; padding-bottom: 20px; border-bottom: 1px solid var(--border); margin-bottom: 28px;
  }
  .brand { display: flex; align-items: baseline; gap: 10px; }
  .brand h1 { margin: 0; font-size: 1.35rem; letter-spacing: -0.02em; font-weight: 700; }
  .brand .tag { font-family: var(--mono); font-size: 0.78rem; color: var(--accent); background: rgba(110,231,183,.1); padding: 2px 8px; border-radius: 999px; border: 1px solid rgba(110,231,183,.25); }
  nav.links { display: flex; gap: 16px; font-size: 0.88rem; font-family: var(--mono); }
  nav.links a { color: var(--muted); }
  nav.links a:hover { color: var(--text); }
  .lead { color: var(--muted); max-width: 72ch; margin: 0 0 28px; font-size: 0.98rem; }
  h2 { font-size: 1.05rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin: 32px 0 14px; font-family: var(--mono); }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 14px; }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 16px 18px; display: flex; flex-direction: column; gap: 10px;
  }
  .card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .card-title { font-weight: 650; font-size: 1.02rem; color: var(--text); }
  .vendor { font-size: 0.8rem; color: var(--muted); font-family: var(--mono); }
  .ver { font-family: var(--mono); font-size: 0.85rem; color: var(--accent); }
  .stats-row { display: flex; flex-wrap: wrap; gap: 12px; font-size: 0.8rem; color: var(--muted); font-family: var(--mono); }
  .stats-row strong { color: var(--text); }
  .badge {
    display: inline-block; font-family: var(--mono); font-size: 0.72rem; font-weight: 700;
    padding: 2px 8px; border-radius: 999px; letter-spacing: 0.04em;
  }
  .badge-critical { color: var(--critical); background: var(--critical-bg); border: 1px solid rgba(248,113,113,.35); }
  .badge-high { color: var(--high); background: var(--high-bg); border: 1px solid rgba(251,146,60,.35); }
  .badge-medium { color: var(--medium); background: var(--medium-bg); border: 1px solid rgba(250,204,21,.3); }
  .badge-info { color: var(--info); background: var(--info-bg); border: 1px solid rgba(148,163,184,.25); }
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
  @media (max-width: 640px) {
    .sev-card { grid-template-columns: 1fr; gap: 8px; }
  }
  footer { margin-top: 48px; padding-top: 18px; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.82rem; font-family: var(--mono); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
</style>
{{end}}`

const indexTmpl = `{{define "page"}}<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Site.SiteTitle}} — AI Client Binary & Telemetry Diffs</title>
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
      <span class="tag">watch.tagmark.dev</span>
    </div>
    <nav class="links">
      <a href="about.html">How It Works</a>
      <a href="#subscribe">Get Alerts</a>
      <a href="https://github.com/tagmark-dev/tagmark-watch">GitHub</a>
      <a href="https://tagmark.dev">tagmark.dev</a>
    </nav>
  </header>

  <p class="lead">{{.Site.SiteDescription}} Tracks opaque/encrypted payloads, WebAssembly modules, macOS entitlements, privacy permissions, network domains, telemetry endpoints, and host-recon indicators across updates.</p>

  <h2>Tracked AI Clients ({{len .Targets}})</h2>
  <div class="grid">
    {{range .Targets}}
    <div class="card">
      <div class="card-head">
        <div>
          <a class="card-title" href="{{.TargetPageURL}}">{{.Config.Name}}</a>
          <div class="vendor">{{.Config.Vendor}} · {{.Config.Category}}</div>
        </div>
        {{if .LatestRisk}}
          <span class="badge {{riskClass .LatestRisk}}">{{upper (printf "%s" .LatestRisk)}}</span>
        {{else if .Snapshot}}
          <span class="badge badge-info">BASELINE</span>
        {{else}}
          <span class="badge badge-info">PENDING</span>
        {{end}}
      </div>
      {{if .Snapshot}}
        <div class="ver">v{{.Snapshot.Version}}</div>
        <div class="stats-row">
          <span><strong>{{len .Snapshot.Entitlements}}</strong> entitlements</span>
          <span><strong>{{.Snapshot.Stats.WasmModules}}</strong> wasm</span>
          <span><strong>{{.Snapshot.Stats.OpaqueHighEnt}}</strong> high-entropy</span>
          <span><strong>{{len .Snapshot.Endpoints}}</strong> endpoints</span>
        </div>
        <div class="diff-meta">
          <a href="{{.TargetPageURL}}">Inspect surface</a>
          {{if .LatestDiffURL}} · <a href="{{.LatestDiffURL}}">Latest diff</a>{{end}}
        </div>
      {{else}}
        <div class="diff-meta">Awaiting first upstream sync ({{.Config.Source.Type}})</div>
      {{end}}
    </div>
    {{end}}
  </div>

  <h2>Recent Release Diffs ({{len .Diffs}})</h2>
  {{if .Diffs}}
  <div class="pill-bar" role="group" aria-label="Filter diffs">
    <button class="pill active" data-filter="all">All</button>
    <button class="pill" data-filter="elevated">Critical &amp; High</button>
    <button class="pill" data-filter="desktop">Desktop</button>
    <button class="pill" data-filter="cli">CLI</button>
  </div>
  <div class="list" id="diff-list">
    {{range .Diffs}}
    <div class="diff-row" data-risk="{{.Report.RiskLevel}}" data-cat="{{.Category}}">
      <div class="diff-main">
        <a class="diff-title" href="{{.ReportURL}}">{{.TargetName}}: <code>{{.Report.FromVersion}}</code> → <code>{{.Report.ToVersion}}</code></a>
        <div class="diff-meta">
          {{fmtTime .GeneratedAt}} · Critical {{.Report.Summary.Critical}} · High {{.Report.Summary.High}} · Medium {{.Report.Summary.Medium}} · +{{len .Report.AddedDomains}} domains · +{{len .Report.AddedEndpoints}} endpoints
        </div>
      </div>
      <span class="badge {{riskClass .Report.RiskLevel}}">{{upper (printf "%s" .Report.RiskLevel)}}</span>
    </div>
    {{end}}
  </div>
  {{else}}
  <p class="lead">No multi-version diffs yet—once a second release lands for any tracked client, diffs appear here automatically.</p>
  {{end}}

  <section class="alert-box" id="subscribe">
    <div class="alert-box-head">
      <span class="alert-box-title">Subscribe to Alerts</span>
      <span class="alert-box-sub">No signup required — plug straight into RSS, Slack, webhooks, or GitHub email alerts.</span>
    </div>
    <div class="alert-grid">
      <div class="sub-card">
        <div class="sub-card-top">
          <span class="sub-card-name">High &amp; Critical RSS</span>
          <span class="badge badge-critical">ALERTS ONLY</span>
        </div>
        <div class="sub-card-desc">Only fires on elevated diffs (new encrypted blobs, Wasm, permissions, telemetry).</div>
        <div class="sub-actions">
          <button class="btn-copy" data-copy="{{.Site.SiteURL}}/alerts.xml">Copy URL</button>
          <button class="btn-copy" data-copy="/feed subscribe {{.Site.SiteURL}}/alerts.xml">Copy Slack cmd</button>
          <a href="alerts.xml" style="font-family:var(--mono);font-size:.76rem">open</a>
        </div>
      </div>
      <div class="sub-card">
        <div class="sub-card-top">
          <span class="sub-card-name">Email via GitHub</span>
          <span class="badge badge-high">ZERO NOISE</span>
        </div>
        <div class="sub-card-desc">CI opens a GitHub Issue on every <code>HIGH</code>/<code>CRITICAL</code> diff. Click <strong>Watch → Custom → Issues</strong>.</div>
        <div class="sub-actions">
          <a class="btn-copy" href="https://github.com/tagmark-dev/tagmark-watch/issues?q=is%3Aissue+label%3Aalert">Watch Alerts on GitHub →</a>
        </div>
      </div>
      <div class="sub-card">
        <div class="sub-card-top">
          <span class="sub-card-name">JSON Feed &amp; All RSS</span>
          <span class="badge badge-info">AUTOMATION</span>
        </div>
        <div class="sub-card-desc">Structured JSON Feed 1.1 for bots/webhooks, plus the full all-releases RSS feed.</div>
        <div class="sub-actions">
          <button class="btn-copy" data-copy="{{.Site.SiteURL}}/alerts.json">Copy alerts.json</button>
          <a href="feed.xml" style="font-family:var(--mono);font-size:.76rem">feed.xml</a>
          <a href="api/latest.json" style="font-family:var(--mono);font-size:.76rem">api</a>
        </div>
      </div>
    </div>
  </section>

  <footer>
    <span>Generated {{fmtTime .GeneratedAt}} by tagmark-watch</span>
    <span><a href="https://github.com/tagmark-dev/tagmark-watch">Open source (PR a new client)</a> · Metadata indicators only</span>
  </footer>
</div>
<script>
document.querySelectorAll('.pill').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.pill').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const mode = btn.dataset.filter;
    document.querySelectorAll('#diff-list .diff-row').forEach(row => {
      const risk = row.dataset.risk, cat = row.dataset.cat;
      let show = true;
      if (mode === 'elevated') show = (risk === 'critical' || risk === 'high');
      else if (mode === 'desktop' || mode === 'cli') show = (cat === mode);
      row.style.display = show ? '' : 'none';
    });
  });
});
document.querySelectorAll('button.btn-copy[data-copy]').forEach(btn => {
  btn.addEventListener('click', async () => {
    const text = btn.dataset.copy;
    const orig = btn.textContent;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = 'Copied!';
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
  {{template "styles"}}
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <h1><a href="../index.html" style="color:inherit">{{.Site.SiteTitle}}</a> / {{.Target.Config.Name}}</h1>
    </div>
    <nav class="links">
      <a href="../index.html">← All Clients</a>
      <a href="{{.Target.Config.Homepage}}">Homepage</a>
    </nav>
  </header>

  {{if .Target.Snapshot}}
  {{$s := .Target.Snapshot}}
  <p class="lead">
    Version <code>{{$s.Version}}</code> · Kind <code>{{$s.Kind}}</code>{{if $s.BundleID}} · Bundle <code>{{$s.BundleID}}</code>{{end}} · Scanned {{fmtTime $s.ScannedAt}} ({{$s.DurationMS}} ms) · {{$s.Stats.TotalFiles}} files ({{humanBytes $s.Stats.TotalBytes}}), {{$s.Stats.AsarArchives}} ASAR archives ({{$s.Stats.AsarEntries}} entries), {{$s.Stats.NativeBinaries}} native binaries, {{$s.Stats.WasmModules}} Wasm modules, <strong>{{$s.Stats.OpaqueHighEnt}} high-entropy opaque files</strong>.
  </p>

  {{if .Target.Diffs}}
  <h2>Release Diffs</h2>
  <div class="list">
    {{range .Target.Diffs}}
    <div class="diff-row">
      <div class="diff-main">
        <a class="diff-title" href="../{{.ReportURL}}"><code>{{.Report.FromVersion}}</code> → <code>{{.Report.ToVersion}}</code></a>
        <div class="diff-meta">{{fmtTime .GeneratedAt}} · Critical {{.Report.Summary.Critical}} · High {{.Report.Summary.High}} · Medium {{.Report.Summary.Medium}}</div>
      </div>
      <span class="badge {{riskClass .Report.RiskLevel}}">{{upper (printf "%s" .Report.RiskLevel)}}</span>
    </div>
    {{end}}
  </div>
  {{end}}

  {{if $s.Entitlements}}
  <h2>macOS Entitlements ({{len $s.Entitlements}})</h2>
  <ul class="clean">
    {{range sortedKeys $s.Entitlements}}<li><code>{{.}}</code>: <code>{{index $s.Entitlements .}}</code></li>{{end}}
  </ul>
  {{end}}

  {{if $s.PrivacyKeys}}
  <h2>macOS Privacy Permissions ({{len $s.PrivacyKeys}})</h2>
  <ul class="clean">
    {{range sortedKeys $s.PrivacyKeys}}<li><code>{{.}}</code> — {{index $s.PrivacyKeys .}}</li>{{end}}
  </ul>
  {{end}}

  {{if $s.ReconSignals}}
  <h2>Host-Recon &amp; Fingerprinting Indicators ({{len $s.ReconSignals}})</h2>
  <ul class="clean">
    {{range $s.ReconSignals}}
    <li><span class="badge badge-medium">{{.Category}}</span> <code>{{.Signal}}</code><div class="diff-meta" style="margin-top:4px">{{join .Files ", "}}</div></li>
    {{end}}
  </ul>
  {{end}}

  {{if $s.Endpoints}}
  <h2>High-Signal API / Telemetry Paths ({{len $s.Endpoints}})</h2>
  <ul class="clean">
    {{range capSlice $s.Endpoints 40}}<li><code>{{.}}</code></li>{{end}}
  </ul>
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
  {{template "styles"}}
</head>
<body>
<div class="wrap">
  {{$r := .Diff.Report}}
  <header class="top">
    <div class="brand">
      <h1>{{.Diff.TargetName}} <code>{{$r.FromVersion}}</code> → <code>{{$r.ToVersion}}</code></h1>
      <span class="badge {{riskClass $r.RiskLevel}}">{{upper (printf "%s" $r.RiskLevel)}}</span>
    </div>
    <nav class="links">
      <a href="../../index.html">← Dashboard</a>
      <a href="../../targets/{{.Diff.TargetID}}.html">Client Surface</a>
      <a href="{{.Diff.Slug}}.json">Raw JSON</a>
    </nav>
  </header>

  <p class="lead">Generated {{fmtTime $r.GeneratedAt}} · Critical: <strong>{{$r.Summary.Critical}}</strong> · High: <strong>{{$r.Summary.High}}</strong> · Medium: <strong>{{$r.Summary.Medium}}</strong> · Low: <strong>{{$r.Summary.Low}}</strong></p>

  <h2>Findings ({{len $r.Findings}})</h2>
  {{if $r.Findings}}
  <ul class="clean">
    {{range $r.Findings}}
    <li>
      <span class="badge {{riskClass .Severity}}">{{upper (printf "%s" .Severity)}}</span>
      <strong>{{.Title}}</strong>
      {{if .Detail}}<div class="diff-meta" style="margin-top:4px">{{.Detail}}</div>{{end}}
    </li>
    {{end}}
  </ul>
  {{else}}
  <p class="lead">No new permissions, opaque binaries, domains, telemetry endpoints, or host-recon indicators detected in this release.</p>
  {{end}}

  {{if or $r.AddedFiles $r.RemovedFiles $r.ModifiedFiles}}
  <h2>Binary &amp; Artifact Changes</h2>
  <table>
    <thead><tr><th>Change</th><th>Path</th><th>Kind</th><th>Size Delta</th><th>Entropy</th></tr></thead>
    <tbody>
      {{range capAddedFiles $r.AddedFiles 25}}<tr><td><span class="badge badge-critical">+ ADD</span></td><td><code>{{.Path}}</code></td><td><code>{{.Kind}}</code></td><td>{{humanBytes .Size}}</td><td>{{printf "%.3f" .Entropy}}</td></tr>{{end}}
      {{$moreAdd := overflowAddedFiles $r.AddedFiles 25}}{{if gt $moreAdd 0}}<tr><td><span class="badge badge-info">+ MORE</span></td><td colspan="4" style="color:var(--muted)"><em>…and {{$moreAdd}} additional files (see <a href="{{.Diff.Slug}}.json">Raw JSON</a> for the complete list)</em></td></tr>{{end}}
      {{range $r.RemovedFiles}}<tr><td><span class="badge badge-info">- REM</span></td><td><code>{{.Path}}</code></td><td><code>{{.Kind}}</code></td><td>{{humanBytes .Size}}</td><td>{{printf "%.3f" .Entropy}}</td></tr>{{end}}
      {{range $r.ModifiedFiles}}{{if not (isResignedDylib .)}}<tr><td><span class="badge badge-medium">~ MOD</span></td><td><code>{{.Path}}</code></td><td><code>{{.Kind}}</code></td><td>{{deltaBytes .OldSize .NewSize}}</td><td>{{printf "%.3f → %.3f" .OldEntropy .NewEntropy}}</td></tr>{{end}}{{end}}
      {{$resigned := countResignedDylibs $r.ModifiedFiles}}{{if gt $resigned 0}}<tr><td><span class="badge badge-info">~ SIGN</span></td><td colspan="4" style="color:var(--muted)"><em>{{$resigned}} same-size <code>.dylib</code> libraries re-signed/rebuilt with unchanged entropy</em></td></tr>{{end}}
    </tbody>
  </table>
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
        <div class="sev-title">Silent payloads, new Wasm, or sensitive OS permissions</div>
        <div class="sev-desc">New high-entropy/encrypted binary, new WebAssembly module, new sensitive macOS entitlement or privacy prompt, or new input-monitoring / dynamic-loader hook.</div>
      </div>
    </div>
    <div class="sev-card sev-high">
      <div><span class="badge badge-high">HIGH</span></div>
      <div class="sev-body">
        <div class="sev-title">New native code, telemetry endpoints, or host recon</div>
        <div class="sev-desc">New native binary (<code>.node</code>, <code>.dylib</code>, Mach-O), new analytics/telemetry domain, sensitive telemetry/device-check endpoint, or hardware/network recon signature.</div>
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
