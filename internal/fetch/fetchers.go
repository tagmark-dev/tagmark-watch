package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DownloadResult captures the saved file path plus independent artifact provenance
// computed while streaming the download.
type DownloadResult struct {
	Path         string
	SHA256       string
	Size         int64
	ETag         string
	LastModified string
	FinalURL     string
}

// RemoteMetadata holds lightweight HTTP HEAD metadata for same-version replacement checks.
type RemoteMetadata struct {
	ETag          string
	LastModified  string
	ContentLength int64
	FinalURL      string
}

type Client struct {
	HTTP        *http.Client
	GitHubToken string
	UserAgent   string
}

func NewClient() *Client {
	return &Client{
		HTTP: &http.Client{
			Timeout: 10 * time.Minute,
		},
		GitHubToken: os.Getenv("GITHUB_TOKEN"),
		UserAgent:   "tagmark-watch/0.1 (+https://watch.tagmark.dev)",
	}
}

// ResolveLatest queries the upstream feed configured for target and returns the latest Release metadata.
func (c *Client) ResolveLatest(ctx context.Context, target TargetConfig) (*Release, error) {
	switch target.Source.Type {
	case "npm":
		return c.resolveNPM(ctx, target.ID, target.Source.Package, target.Source.PlatformPackage)
	case "github_release":
		rel, err := c.resolveGitHubRelease(ctx, target.ID, target.Source.Repo, target.Source.AssetPattern)
		if err != nil && target.Source.FallbackNPM != "" {
			return c.resolveNPM(ctx, target.ID, target.Source.FallbackNPM, target.Source.PlatformPackage)
		}
		return rel, err
	case "squirrel_json":
		return c.resolveSquirrelJSON(ctx, target.ID, target.Source.URL)
	case "sparkle_appcast":
		return c.resolveSparkleAppcast(ctx, target.ID, target.Source.URL)
	case "homebrew_cask":
		return c.resolveHomebrewCask(ctx, target.ID, target.Source.Cask)
	case "json_api":
		return c.resolveJSONAPI(ctx, target.ID, target.Source.URL)
	default:
		return nil, fmt.Errorf("unsupported source type: %s", target.Source.Type)
	}
}

// HeadMetadata issues a lightweight HTTP HEAD request to inspect ETag, Last-Modified,
// and Content-Length without downloading the full binary.
func (c *Client) HeadMetadata(ctx context.Context, rawURL string) (*RemoteMetadata, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HEAD %s: HTTP %d", rawURL, resp.StatusCode)
	}

	var cl int64
	if raw := resp.Header.Get("Content-Length"); raw != "" {
		cl, _ = strconv.ParseInt(raw, 10, 64)
	}
	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return &RemoteMetadata{
		ETag:          strings.TrimSpace(resp.Header.Get("ETag")),
		LastModified:  strings.TrimSpace(resp.Header.Get("Last-Modified")),
		ContentLength: cl,
		FinalURL:      finalURL,
	}, nil
}

// Download streams a Release artifact into destDir while computing its SHA-256 hash
// and recording HTTP provenance headers.
func (c *Client) Download(ctx context.Context, rel *Release, destDir string) (*DownloadResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rel.DownloadURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("download %s: HTTP %d", rel.DownloadURL, resp.StatusCode)
	}

	finalURL := rel.DownloadURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	filename := rel.Filename
	if filename == "" {
		// Prefer the requested URL: GitHub redirects to storage URLs named by a random ID, and
		// unpacking depends on the file extension.
		filename = path.Base(req.URL.Path)
		if path.Ext(filename) == "" {
			if u, err := url.Parse(finalURL); err == nil {
				filename = path.Base(u.Path)
			}
		}
	}
	if filename == "" || filename == "/" || filename == "." {
		filename = rel.TargetID + "-" + rel.Version + ".bin"
	}

	destPath := path.Join(destDir, filename)
	f, err := os.Create(destPath)
	if err != nil {
		return nil, err
	}
	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hasher), resp.Body)
	if err != nil {
		f.Close()
		os.Remove(destPath)
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return &DownloadResult{
		Path:         destPath,
		SHA256:       hex.EncodeToString(hasher.Sum(nil)),
		Size:         n,
		ETag:         strings.TrimSpace(resp.Header.Get("ETag")),
		LastModified: strings.TrimSpace(resp.Header.Get("Last-Modified")),
		FinalURL:     finalURL,
	}, nil
}

func (c *Client) getBytes(ctx context.Context, rawURL string, githubAuth bool) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	if githubAuth {
		req.Header.Set("Accept", "application/vnd.github+json")
		if c.GitHubToken != "" {
			req.Header.Set("Authorization", "Bearer "+c.GitHubToken)
		}
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("GET %s: HTTP %d: %s", rawURL, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
}

// --- 1. npm Registry ---

func (c *Client) resolveNPM(ctx context.Context, targetID, pkg, platformPkg string) (*Release, error) {
	return c.resolveNPMVersion(ctx, targetID, pkg, platformPkg, "latest")
}

// ResolveNPMVersion resolves one specific published version (rather than the latest) of an
// npm-distributed target, including its companion wrapper tarball.
func (c *Client) ResolveNPMVersion(ctx context.Context, target TargetConfig, version string) (*Release, error) {
	return c.resolveNPMVersion(ctx, target.ID, target.Source.Package, target.Source.PlatformPackage, version)
}

func (c *Client) resolveNPMVersion(ctx context.Context, targetID, pkg, platformPkg, version string) (*Release, error) {
	// npm's version routes require unescaped "/" in scoped packages (@scope/name/latest)
	endpoint := "https://registry.npmjs.org/" + strings.TrimPrefix(pkg, "/") + "/" + version
	body, err := c.getBytes(ctx, endpoint, false)
	if err != nil {
		return nil, err
	}
	wrapperRel, err := ParseNPMResponse(targetID, body)
	if err != nil {
		return nil, err
	}
	wrapperRel.PublishedAt = c.npmPublishTime(ctx, pkg, wrapperRel.Version)
	if platformPkg == "" {
		return wrapperRel, nil
	}

	// Resolve matching version of the platform-specific binary package (e.g. @anthropic-ai/claude-code-darwin-arm64)
	platEndpoint := "https://registry.npmjs.org/" + strings.TrimPrefix(platformPkg, "/") + "/" + wrapperRel.Version
	platBody, err := c.getBytes(ctx, platEndpoint, false)
	if err != nil {
		return nil, fmt.Errorf("resolve platform package %s@%s: %w", platformPkg, wrapperRel.Version, err)
	}
	platRel, err := ParseNPMResponse(targetID, platBody)
	if err != nil {
		return nil, fmt.Errorf("parse platform package %s@%s: %w", platformPkg, wrapperRel.Version, err)
	}
	// Make the platform binary tarball primary (for SHA-256 provenance & HEAD checks)
	// and keep the JS wrapper tarball as a companion so BOTH are scanned together.
	platRel.CompanionURL = wrapperRel.DownloadURL
	platRel.CompanionFilename = wrapperRel.Filename
	// The wrapper is what users install, so its publish time is the release time.
	platRel.PublishedAt = wrapperRel.PublishedAt
	return platRel, nil
}

// npmPublishTime looks up when a version was published. The per-version routes don't carry
// it, only the full package document does. Returns the zero time when it can't be determined:
// an unknown release date must never be filled in with the time of our check.
func (c *Client) npmPublishTime(ctx context.Context, pkg, version string) time.Time {
	body, err := c.getBytes(ctx, "https://registry.npmjs.org/"+strings.TrimPrefix(pkg, "/"), false)
	if err != nil {
		return time.Time{}
	}
	var data struct {
		Time map[string]string `json:"time"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return time.Time{}
	}
	return parsePubDate(data.Time[version])
}

func ParseNPMResponse(targetID string, body []byte) (*Release, error) {
	var data struct {
		Version string `json:"version"`
		Dist    struct {
			Tarball string `json:"tarball"`
		} `json:"dist"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("parse npm response: %w", err)
	}
	if data.Version == "" || data.Dist.Tarball == "" {
		return nil, fmt.Errorf("npm response missing version or tarball")
	}
	return &Release{
		TargetID:    targetID,
		Version:     data.Version,
		DownloadURL: data.Dist.Tarball,
		Filename:    path.Base(data.Dist.Tarball),
		SourceType:  "npm",
	}, nil
}

// --- 2. GitHub Releases ---

func (c *Client) resolveGitHubRelease(ctx context.Context, targetID, repo, assetPattern string) (*Release, error) {
	endpoint := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	body, err := c.getBytes(ctx, endpoint, true)
	if err != nil {
		return nil, err
	}
	return ParseGitHubReleaseResponse(targetID, assetPattern, body)
}

func ParseGitHubReleaseResponse(targetID, assetPattern string, body []byte) (*Release, error) {
	var data struct {
		TagName     string    `json:"tag_name"`
		PublishedAt time.Time `json:"published_at"`
		Assets      []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("parse github release: %w", err)
	}
	re, err := regexp.Compile("(?i)" + assetPattern)
	if err != nil {
		return nil, fmt.Errorf("invalid asset_pattern %q: %w", assetPattern, err)
	}
	for _, a := range data.Assets {
		if re.MatchString(a.Name) {
			ver := strings.TrimPrefix(strings.TrimPrefix(data.TagName, "v"), "rust-v")
			return &Release{
				TargetID:    targetID,
				Version:     ver,
				DownloadURL: a.BrowserDownloadURL,
				Filename:    a.Name,
				PublishedAt: data.PublishedAt,
				SourceType:  "github_release",
			}, nil
		}
	}
	return nil, fmt.Errorf("no github release asset in %s matched %q", data.TagName, assetPattern)
}

// --- 3. Squirrel RELEASES.json (Claude Desktop) ---

func (c *Client) resolveSquirrelJSON(ctx context.Context, targetID, feedURL string) (*Release, error) {
	body, err := c.getBytes(ctx, feedURL, false)
	if err != nil {
		return nil, err
	}
	return ParseSquirrelJSON(targetID, body)
}

func ParseSquirrelJSON(targetID string, body []byte) (*Release, error) {
	var data struct {
		CurrentRelease string `json:"currentRelease"`
		Releases       []struct {
			Version  string `json:"version"`
			UpdateTo struct {
				Version string `json:"version"`
				PubDate string `json:"pub_date"`
				URL     string `json:"url"`
			} `json:"updateTo"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("parse squirrel json: %w", err)
	}
	if data.CurrentRelease == "" {
		return nil, fmt.Errorf("squirrel json missing currentRelease")
	}
	for _, r := range data.Releases {
		if r.Version == data.CurrentRelease || r.UpdateTo.Version == data.CurrentRelease {
			if r.UpdateTo.URL == "" {
				continue
			}
			u, _ := url.Parse(r.UpdateTo.URL)
			fname := ""
			if u != nil {
				fname = path.Base(u.Path)
			}
			return &Release{
				TargetID:    targetID,
				Version:     data.CurrentRelease,
				DownloadURL: r.UpdateTo.URL,
				Filename:    fname,
				PublishedAt: parsePubDate(r.UpdateTo.PubDate),
				SourceType:  "squirrel_json",
			}, nil
		}
	}
	return nil, fmt.Errorf("currentRelease %q not found in releases list", data.CurrentRelease)
}

// --- 4. Sparkle Appcast XML (ChatGPT / Codex Desktop) ---

func (c *Client) resolveSparkleAppcast(ctx context.Context, targetID, feedURL string) (*Release, error) {
	body, err := c.getBytes(ctx, feedURL, false)
	if err != nil {
		return nil, err
	}
	return ParseSparkleAppcast(targetID, body)
}

func ParseSparkleAppcast(targetID string, body []byte) (*Release, error) {
	var rss struct {
		Channel struct {
			Items []struct {
				Title       string `xml:"title"`
				PubDate     string `xml:"pubDate"`
				ShortVer    string `xml:"shortVersionString"`
				Version     string `xml:"version"`
				Enclosure   struct {
					URL      string `xml:"url,attr"`
					ShortVer string `xml:"shortVersionString,attr"`
					Version  string `xml:"version,attr"`
				} `xml:"enclosure"`
			} `xml:"item"`
		} `xml:"channel"`
	}
	if err := xml.Unmarshal(body, &rss); err != nil {
		return nil, fmt.Errorf("parse sparkle appcast: %w", err)
	}
	for _, item := range rss.Channel.Items {
		if item.Enclosure.URL == "" {
			continue
		}
		ver := firstNonEmpty(item.ShortVer, item.Enclosure.ShortVer, item.Version, item.Enclosure.Version, item.Title)
		if ver == "" {
			continue
		}
		pub := parsePubDate(item.PubDate)
		u, _ := url.Parse(item.Enclosure.URL)
		fname := ""
		if u != nil {
			fname = path.Base(u.Path)
		}
		return &Release{
			TargetID:    targetID,
			Version:     strings.TrimSpace(ver),
			DownloadURL: item.Enclosure.URL,
			Filename:    fname,
			PublishedAt: pub,
			SourceType:  "sparkle_appcast",
		}, nil
	}
	return nil, fmt.Errorf("no valid enclosure items found in appcast")
}

// --- 5. Homebrew Cask JSON API (Cursor, etc.) ---

func (c *Client) resolveHomebrewCask(ctx context.Context, targetID, cask string) (*Release, error) {
	endpoint := fmt.Sprintf("https://formulae.brew.sh/api/cask/%s.json", url.PathEscape(cask))
	body, err := c.getBytes(ctx, endpoint, false)
	if err != nil {
		return nil, err
	}
	return ParseHomebrewCask(targetID, body)
}

func ParseHomebrewCask(targetID string, body []byte) (*Release, error) {
	var data struct {
		Version    string `json:"version"`
		URL        string `json:"url"`
		Variations map[string]struct {
			URL     string `json:"url"`
			Version string `json:"version"`
		} `json:"variations"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("parse homebrew cask json: %w", err)
	}

	dlURL := data.URL
	ver := data.Version
	// Prefer Apple Silicon (arm64) variation if available
	for _, key := range []string{"arm64_tahoe", "arm64_sequoia", "arm64_sonoma", "arm64_ventura"} {
		if v, ok := data.Variations[key]; ok {
			if v.URL != "" {
				dlURL = v.URL
			}
			if v.Version != "" {
				ver = v.Version
			}
			break
		}
	}
	if ver == "" || dlURL == "" {
		return nil, fmt.Errorf("homebrew cask missing version or url")
	}
	// Trim Homebrew comma-separated build hashes (e.g., "0.48.7,abc123")
	if idx := strings.Index(ver, ","); idx > 0 {
		ver = ver[:idx]
	}
	u, _ := url.Parse(dlURL)
	fname := ""
	if u != nil {
		fname = path.Base(u.Path)
	}
	return &Release{
		TargetID:    targetID,
		Version:     ver,
		DownloadURL: dlURL,
		Filename:    fname,
		SourceType:  "homebrew_cask",
	}, nil
}

// --- 6. Generic Update JSON API (Cursor, VS Code forks, etc.) ---

func (c *Client) resolveJSONAPI(ctx context.Context, targetID, feedURL string) (*Release, error) {
	body, err := c.getBytes(ctx, feedURL, false)
	if err != nil {
		return nil, err
	}
	return ParseJSONAPI(targetID, body)
}

func ParseJSONAPI(targetID string, body []byte) (*Release, error) {
	var data struct {
		Version     string `json:"version"`
		Name        string `json:"name"`
		DownloadURL string `json:"downloadUrl"`
		URL         string `json:"url"`
		PubDate     string `json:"pub_date"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("parse json_api: %w", err)
	}
	ver := firstNonEmpty(data.Version, data.Name)
	dlURL := firstNonEmpty(data.DownloadURL, data.URL)
	if ver == "" || dlURL == "" {
		return nil, fmt.Errorf("json_api missing version/name or downloadUrl/url")
	}
	u, _ := url.Parse(dlURL)
	fname := ""
	if u != nil {
		fname = path.Base(u.Path)
	}
	return &Release{
		TargetID:    targetID,
		Version:     strings.TrimSpace(ver),
		DownloadURL: dlURL,
		Filename:    fname,
		PublishedAt: parsePubDate(data.PubDate),
		SourceType:  "json_api",
	}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// parsePubDate returns the zero time when the vendor gives no usable date.
func parsePubDate(raw string) time.Time {
	for _, layout := range []string{time.RFC1123Z, time.RFC1123, time.RFC3339, "Mon, 2 Jan 2006 15:04:05 -0700"} {
		if t, err := time.Parse(layout, strings.TrimSpace(raw)); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
