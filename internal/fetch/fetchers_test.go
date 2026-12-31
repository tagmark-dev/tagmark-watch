package fetch_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark-watch/internal/fetch"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestParseNPMResponse(t *testing.T) {
	raw := []byte(`{"name":"@anthropic-ai/claude-code","version":"2.1.358","dist":{"tarball":"https://registry.npmjs.org/@anthropic-ai/claude-code/-/claude-code-2.1.358.tgz"}}`)
	rel, err := fetch.ParseNPMResponse("claude-code", raw)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Version != "2.1.358" || rel.Filename != "claude-code-2.1.358.tgz" {
		t.Fatalf("unexpected release: %+v", rel)
	}
}

func TestParseGitHubReleaseResponse(t *testing.T) {
	raw := []byte(`{
		"tag_name": "v2.3.2",
		"published_at": "2026-12-28T12:00:00Z",
		"assets": [
			{"name": "opencode-desktop-linux.AppImage", "browser_download_url": "https://example.com/linux.AppImage"},
			{"name": "opencode-desktop-mac-arm64.dmg", "browser_download_url": "https://example.com/opencode-desktop-mac-arm64.dmg"}
		]
	}`)
	rel, err := fetch.ParseGitHubReleaseResponse("opencode-desktop", `opencode-desktop-mac-arm64\.(dmg|zip)$`, raw)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Version != "2.3.2" || rel.Filename != "opencode-desktop-mac-arm64.dmg" {
		t.Fatalf("unexpected release: %+v", rel)
	}
}

func TestParseSquirrelJSON(t *testing.T) {
	raw := []byte(`{
		"currentRelease": "20.3155.2",
		"releases": [
			{"version": "20.3155.1", "updateTo": {"version": "20.3155.1", "url": "https://downloads.claude.ai/releases/darwin/universal/Claude-20.3155.1.zip"}},
			{"version": "20.3155.2", "updateTo": {"version": "20.3155.2", "pub_date": "2026-12-29T00:00:00Z", "url": "https://downloads.claude.ai/releases/darwin/universal/Claude-20.3155.2.zip"}}
		]
	}`)
	rel, err := fetch.ParseSquirrelJSON("claude-desktop", raw)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Version != "20.3155.2" || rel.Filename != "Claude-20.3155.2.zip" {
		t.Fatalf("unexpected release: %+v", rel)
	}
}

func TestParseSparkleAppcast(t *testing.T) {
	raw := []byte(`<?xml version="1.0" encoding="utf-8"?>
	<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
	  <channel>
	    <item>
	      <title>26.1218.42203</title>
	      <pubDate>Thu, 18 Dec 2026 18:00:00 +0000</pubDate>
	      <sparkle:shortVersionString>26.1218.42203</sparkle:shortVersionString>
	      <enclosure url="https://persistent.oaistatic.com/codex-app-prod/Codex-26.1218.42203.dmg" length="12345" type="application/octet-stream"/>
	    </item>
	  </channel>
	</rss>`)
	rel, err := fetch.ParseSparkleAppcast("chatgpt-desktop", raw)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Version != "26.1218.42203" || rel.Filename != "Codex-26.1218.42203.dmg" {
		t.Fatalf("unexpected release: %+v", rel)
	}
}

func TestParseHomebrewCask(t *testing.T) {
	raw := []byte(`{
		"version": "0.49.1,deadbeef",
		"url": "https://downloads.cursor.com/production/x64/Cursor.dmg",
		"variations": {
			"arm64_sequoia": {
				"url": "https://downloads.cursor.com/production/arm64/Cursor-0.49.1-arm64.dmg",
				"version": "0.49.1,deadbeef"
			}
		}
	}`)
	rel, err := fetch.ParseHomebrewCask("cursor", raw)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Version != "0.49.1" || rel.Filename != "Cursor-0.49.1-arm64.dmg" {
		t.Fatalf("unexpected release: %+v", rel)
	}
}

func TestParseJSONAPI(t *testing.T) {
	raw := []byte(`{"version":"0.49.2","downloadUrl":"https://downloads.cursor.com/production/arm64/Cursor-darwin-arm64.dmg"}`)
	rel, err := fetch.ParseJSONAPI("cursor", raw)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Version != "0.49.2" || rel.Filename != "Cursor-darwin-arm64.dmg" {
		t.Fatalf("unexpected release: %+v", rel)
	}
}

func TestDownloadAndHeadMetadataProvenance(t *testing.T) {
	payload := []byte("verified-artifact-bytes-v1")
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])

	client := fetch.NewClient()
	client.HTTP = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hdr := make(http.Header)
			hdr.Set("ETag", `"etag-v1"`)
			hdr.Set("Last-Modified", "Tue, 29 Dec 2026 20:00:00 GMT")
			hdr.Set("Content-Length", "26")
			var body io.ReadCloser = io.NopCloser(bytes.NewReader(payload))
			if r.Method == http.MethodHead {
				body = io.NopCloser(bytes.NewReader(nil))
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     hdr,
				Body:       body,
				Request:    r,
			}, nil
		}),
	}

	meta, err := client.HeadMetadata(context.Background(), "https://example.invalid/app.tgz")
	if err != nil {
		t.Fatal(err)
	}
	if meta.ETag != `"etag-v1"` || meta.ContentLength != 26 {
		t.Fatalf("unexpected head metadata: %+v", meta)
	}

	dl, err := client.Download(context.Background(), &fetch.Release{
		TargetID:    "test-app",
		Version:     "1.0.0",
		DownloadURL: "https://example.invalid/app.tgz",
		Filename:    "app.tgz",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if dl.SHA256 != wantHash || dl.Size != int64(len(payload)) || dl.ETag != `"etag-v1"` {
		t.Fatalf("unexpected download provenance: %+v", dl)
	}
}

func TestResolveNPMWithPlatformPackage(t *testing.T) {
	client := fetch.NewClient()
	client.HTTP = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			var body string
			switch r.URL.Path {
			case "/@anthropic-ai/claude-code/latest":
				body = `{"name":"@anthropic-ai/claude-code","version":"2.1.358","dist":{"tarball":"https://registry.npmjs.org/@anthropic-ai/claude-code/-/claude-code-2.1.358.tgz"}}`
			case "/@anthropic-ai/claude-code-darwin-arm64/2.1.358":
				body = `{"name":"@anthropic-ai/claude-code-darwin-arm64","version":"2.1.358","dist":{"tarball":"https://registry.npmjs.org/@anthropic-ai/claude-code-darwin-arm64/-/claude-code-darwin-arm64-2.1.358.tgz"}}`
			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader(nil)), Request: r}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader([]byte(body))),
				Request:    r,
			}, nil
		}),
	}

	rel, err := client.ResolveLatest(context.Background(), fetch.TargetConfig{
		ID:   "claude-code",
		Name: "Claude Code",
		Source: fetch.SourceConfig{
			Type:            "npm",
			Package:         "@anthropic-ai/claude-code",
			PlatformPackage: "@anthropic-ai/claude-code-darwin-arm64",
		},
	})
	if err != nil {
		t.Fatalf("ResolveLatest failed: %v", err)
	}
	if rel.Version != "2.1.358" {
		t.Fatalf("expected version 2.1.358, got %s", rel.Version)
	}
	if rel.Filename != "claude-code-darwin-arm64-2.1.358.tgz" {
		t.Fatalf("expected primary platform package filename, got %s", rel.Filename)
	}
	if rel.CompanionFilename != "claude-code-2.1.358.tgz" || rel.CompanionURL == "" {
		t.Fatalf("expected companion wrapper tarball, got %+v", rel)
	}
}

func TestNPMReleaseDateIsPublishTimeNotCheckTime(t *testing.T) {
	const pkg = "/@anthropic-ai/claude-code"
	serve := func(withTime bool) *fetch.Client {
		client := fetch.NewClient()
		client.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			code, body := http.StatusOK, ""
			switch {
			case r.URL.Path == pkg+"/latest":
				body = `{"version":"2.1.358","dist":{"tarball":"https://registry.npmjs.org/x/-/x-2.1.358.tgz"}}`
			case r.URL.Path == pkg && withTime:
				body = `{"time":{"2.1.357":"2026-12-23T00:00:00.000Z","2.1.358":"2026-12-24T03:45:46.127Z"}}`
			default:
				code = http.StatusNotFound
			}
			return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader([]byte(body))), Request: r}, nil
		})}
		return client
	}
	target := fetch.TargetConfig{ID: "claude-code", Source: fetch.SourceConfig{Type: "npm", Package: "@anthropic-ai/claude-code"}}

	rel, err := serve(true).ResolveLatest(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 24, 3, 45, 46, 127e6, time.UTC); !rel.PublishedAt.Equal(want) {
		t.Fatalf("PublishedAt = %v, want %v", rel.PublishedAt, want)
	}

	rel, err = serve(false).ResolveLatest(context.Background(), target)
	if err != nil {
		t.Fatalf("a missing publish time must not fail the release: %v", err)
	}
	if !rel.PublishedAt.IsZero() {
		t.Fatalf("unknown publish time must stay empty, got %v", rel.PublishedAt)
	}
}

func TestFeedsWithoutDatesLeaveReleaseDateEmpty(t *testing.T) {
	cask, err := fetch.ParseHomebrewCask("x", []byte(`{"version":"1.0","url":"https://example.com/a.dmg"}`))
	if err != nil {
		t.Fatal(err)
	}
	api, err := fetch.ParseJSONAPI("x", []byte(`{"version":"1.0","url":"https://example.com/a.dmg"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !cask.PublishedAt.IsZero() || !api.PublishedAt.IsZero() {
		t.Fatalf("expected empty release dates, got cask=%v json_api=%v", cask.PublishedAt, api.PublishedAt)
	}
}

func TestDownloadKeepsRequestedNameAcrossRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/app.dmg" {
			http.Redirect(w, r, "/storage/63557dad-6dcb-4b8a", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("image"))
	}))
	defer srv.Close()

	dl, err := fetch.NewClient().Download(context.Background(), &fetch.Release{DownloadURL: srv.URL + "/v1/app.dmg"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := filepath.Base(dl.Path); got != "app.dmg" {
		t.Fatalf("expected app.dmg, got %s", got)
	}
}
