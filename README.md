# Tagmark Watch (`watch.tagmark.dev`)

Automated static security, permission, binary, and telemetry diff tracker for AI desktop apps & CLIs.

Companion to **[Tagmark](https://tagmark.dev)** (which audits local agent transcripts/configs for secret leaks and plants post-egress canaries). **Tagmark Watch** covers the **client wrapper layer**—catching silent modules, opaque/encrypted payloads, new macOS entitlements, privacy permission requests, telemetry endpoints, and host-recon indicators introduced across app updates.

Built in pure Go (**stdlib only, zero third-party dependencies**) so the same analyzer runs both:
- **In CI** (powering `watch.tagmark.dev` with public diffs, RSS, JSON Feed, and JSON API), and
- **Locally** on your machine (or embedded straight into `tagmark`).

---

## Quickstart

Requires **Go 1.24+**. On macOS, `.dmg` mounting uses built-in `hdiutil` and `.app` `Info.plist` parsing uses built-in `plutil`.

```bash
go build -o tagmark-watch ./cmd/tagmark-watch

# 1. See which AI apps & cached CLI versions are installed locally
./tagmark-watch discover

# 2. Scan an installed app bundle, directory, binary, or .tgz tarball
./tagmark-watch scan /Applications/Claude.app
./tagmark-watch scan /Applications/Claude.app --format json --save-snapshot claude.json

# 3. Compare two releases (or two saved snapshot JSON files)
./tagmark-watch diff /path/to/old-release /path/to/new-release --name "Codex CLI" --from-version 0.179.0 --to-version 0.180.0
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `tagmark-watch discover` | Lists installed AI desktop apps (`/Applications/*.app`) and cached multi-version local CLI releases (Claude Code, Codex). |
| `tagmark-watch scan <path>` | Inspects a `.app` bundle, directory, standalone binary, or `.tgz`/`.tar.gz` archive. Flags: `--name`, `--version`, `--format md\|json`, `--out FILE`, `--save-snapshot FILE`. |
| `tagmark-watch diff <old> <new>` | Diffs two release paths or two `.json` snapshots. Flags: `--name`, `--from-version`, `--to-version`, `--format md\|json`, `--out FILE`. |
| `tagmark-watch ingest <target-id> <path>` | Scans a local build into `data/snapshots/<target-id>/` and automatically computes & saves a diff if a previous version exists. Flags: `--version`, `--targets`, `--data`. |
| `tagmark-watch sync` | Polls upstream feeds in `targets.json`, downloads/unpacks new versions, updates `data/`, writes CI job summaries for `HIGH`/`CRITICAL` diffs, and rebuilds `site/`. Flags: `--targets`, `--target ID`, `--data`, `--site`, `--dry-run`, `--force`. |
| `tagmark-watch build-site` | Rebuilds `site/` (`index.html`, `about.html`, `targets/*.html`, `reports/*/*.html`, `feed.xml`, `feed.json`, `api/latest.json`, `CNAME`) from `data/` and `targets.json`. Flags: `--targets`, `--data`, `--out`. |

### Example: Seeding from local installs & previewing the site

```bash
./tagmark-watch ingest claude-desktop /Applications/Claude.app
./tagmark-watch ingest chatgpt-desktop /Applications/ChatGPT.app
./tagmark-watch build-site

# Preview locally
python3 -m http.server 8765 --bind 127.0.0.1 --directory site
# Open http://127.0.0.1:8765/
```

### Example: Checking upstream feeds before downloading

```bash
# Dry-run checks latest upstream versions without downloading anything
./tagmark-watch sync --dry-run

# Sync a single target end-to-end
./tagmark-watch sync --target claude-desktop

# Sync all configured targets
./tagmark-watch sync
```

---

## Severity Rubric

| Risk Level | What Triggers It |
| :--- | :--- |
| **`CRITICAL`** | New opaque/high-entropy binary (entropy >= 7.5, non-standard archive/media), existing file suddenly becoming high-entropy/encrypted, new WebAssembly (`.wasm`) module (excluding Vite/Webpack content-hash rebuilds), new sensitive macOS entitlement or `Info.plist` privacy permission, or new `input_monitoring` / `dynamic_loader` recon indicator. |
| **`HIGH`** | New native binary (`.node`, `.dylib`, Mach-O, ELF, PE), new telemetry/analytics domain, new sensitive API/telemetry path (`/device_check*`, `/api/event_logging*`, `/v1/telemetry*`, `/attest*`, `/fingerprint*`), or new hardware/network/security-posture recon indicator. |
| **`MEDIUM`** | New external domain, new general API path, new non-sensitive entitlement, or new custom URL scheme. |
| **`INFO`** | Routine code/binary updates with no new permissions, opaque payloads, domains, endpoints, or recon indicators. |

---

## Adding or Editing Targets (`targets.json`)

Each entry in `targets.json` uses one of 6 built-in upstream fetchers:

```jsonc
// 1. npm package
{ "type": "npm", "package": "@anthropic-ai/claude-code" }

// 2. GitHub Releases (regex matches asset name; optional npm fallback)
{ "type": "github_release", "repo": "anomalyco/opencode", "asset_pattern": "opencode-desktop-mac-arm64\\.(dmg|zip)$" }

// 3. Squirrel RELEASES.json (Electron macOS updater)
{ "type": "squirrel_json", "url": "https://downloads.claude.ai/releases/darwin/universal/RELEASES.json" }

// 4. Sparkle Appcast XML (macOS native/hybrid apps)
{ "type": "sparkle_appcast", "url": "https://persistent.oaistatic.com/codex-app-prod/appcast.xml" }

// 5. Generic JSON update API (expects version|name + downloadUrl|url)
{ "type": "json_api", "url": "https://www.cursor.com/api/download?platform=darwin-arm64&releaseTrack=stable" }

// 6. Homebrew Cask JSON API (automatically prefers arm64 variation)
{ "type": "homebrew_cask", "cask": "some-cask-token" }
```

Currently tracked in `targets.json`:
- `claude-code` (Anthropic, `npm`)
- `codex-cli` (OpenAI, `github_release` + `npm` fallback)
- `claude-desktop` (Anthropic, `squirrel_json`)
- `chatgpt-desktop` (OpenAI, `sparkle_appcast`)
- `opencode-desktop` (Anomaly, `github_release`)
- `t3-code` (T3 Tools, `github_release`)
- `cursor` (Anysphere, `json_api`)

---

## Deploying `watch.tagmark.dev` (GitHub Actions + GitHub Pages)

The included workflow [`.github/workflows/watch.yml`](.github/workflows/watch.yml) runs every 6 hours: a fast `ubuntu-latest` check job polls upstream feeds first and only spins up `macos-latest` when a new release is detected (so unchanged runs deploy in seconds), then commits updated metadata snapshots/diffs under `data/` and deploys `site/` to GitHub Pages.

1. **Create a GitHub repository** (e.g. `tagmark-dev/tagmark-watch`) and push this directory.
2. **Enable GitHub Pages:**
   - Go to **Settings → Pages → Build and deployment → Source** and select **GitHub Actions**.
3. **Configure custom domain DNS (`watch.tagmark.dev`):**
   - Add a `CNAME` record at your DNS provider: `watch` → `<org-or-user>.github.io`.
   - `tagmark-watch build-site` automatically writes `site/CNAME` from `site_url` in `targets.json`.
   - Once DNS propagates, enable **Enforce HTTPS** in GitHub Pages settings.
4. **Run the first sync manually:**
   - Go to **Actions → Tagmark Watch Sync → Run workflow** (optionally pass a single `target` ID to test first).

> **Note on `data/` hygiene:** Snapshots store only hashes, sizes, entropy scores, entitlements, domain/endpoint sets, and indicator names—never proprietary source code or binaries—so committing `data/` keeps the git repo lightweight and legally clean.

---

## Feeds, Alerts & Machine-Readable API

Once deployed (or served locally), consumers can subscribe or automate against:
- **High & Critical Alerts RSS:** `/alerts.xml` (only `HIGH`/`CRITICAL` diffs — works with RSS readers, Slack `/feed subscribe https://watch.tagmark.dev/alerts.xml`, Discord)
- **High & Critical Alerts JSON Feed:** `/alerts.json` (structured JSON Feed 1.1 for webhooks/bots)
- **Email Alerts via GitHub:** CI automatically opens a GitHub Issue labeled `alert` on every `HIGH`/`CRITICAL` diff—watchers of the repo (**Watch → Custom → Issues**) get instant email alerts with zero signup
- **All Releases RSS & JSON Feed:** `/feed.xml` and `/feed.json`
- **Latest status API:** `/api/latest.json` (latest snapshot stats and risk badge per tracked client)
- **Per-release JSON:** `/reports/<target-id>/<from>__to__<to>.json`

---

## Running Tests

```bash
go test -v ./...
```
