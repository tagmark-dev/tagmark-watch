package fetch_test

import (
	"testing"

	"github.com/tagmark-dev/tagmark-watch/internal/fetch"
)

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
