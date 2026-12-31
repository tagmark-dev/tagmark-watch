# Tagmark Watch

**Live dashboard:** [watch.tagmark.dev](https://watch.tagmark.dev) · **Compare all clients:** [watch.tagmark.dev/matrix.html](https://watch.tagmark.dev/matrix.html) · **Alerts RSS:** [`alerts.xml`](https://watch.tagmark.dev/alerts.xml)

An independent, verifiable security and binary changelog for AI desktop apps and CLIs.

Companion to **[Tagmark](https://tagmark.dev)** (which audits local agent transcripts/configs for secret leaks and plants post-egress canaries). **Tagmark Watch** monitors the **client distribution layer**—tracking macOS entitlements, TCC privacy prompts, code-signing identities, SHA-256 artifact provenance, Electron ASAR internals, high-entropy/encrypted payloads, API/telemetry paths, and static host-recon references across upstream updates.

Built in pure Go (**stdlib only, zero third-party dependencies**) so the same binary runs both in CI (powering `watch.tagmark.dev`) and locally on your machine.

---

## Currently Tracked Clients

Every stored release was downloaded from its vendor's official distribution channel, with the download URL and SHA-256 recorded and the macOS signature checked with `codesign`. Feeds are polled every 6 hours, so a build that a vendor replaces between polls may not be recorded:

| Client | Vendor | Channel | Live Surface |
| :--- | :--- | :--- | :--- |
| **Claude Desktop** | Anthropic (`Q6L2SF6YDW`) | Squirrel (`downloads.claude.ai`) | [Inspect →](https://watch.tagmark.dev/targets/claude-desktop.html) |
| **Claude Code** | Anthropic (`Q6L2SF6YDW`) | npm (`darwin-arm64` native binary + wrapper) | [Inspect →](https://watch.tagmark.dev/targets/claude-code.html) |
| **ChatGPT / Codex Desktop** | OpenAI (`2DC432GLL2`) | Sparkle Appcast | [Inspect →](https://watch.tagmark.dev/targets/chatgpt-desktop.html) |
| **Codex CLI** | OpenAI (`2DC432GLL2`) | GitHub Releases (`aarch64-apple-darwin`) | [Inspect →](https://watch.tagmark.dev/targets/codex-cli.html) |
| **OpenCode Desktop** | Anomaly (`5NZ4Q7NXJ4`) | GitHub Releases | [Inspect →](https://watch.tagmark.dev/targets/opencode-desktop.html) |
| **T3 Code** | T3 Tools (`ARK85ZXQ4Z`) | GitHub Releases | [Inspect →](https://watch.tagmark.dev/targets/t3-code.html) |

See all declared permissions and unrecognized high-entropy file counts side-by-side at **[watch.tagmark.dev/matrix.html](https://watch.tagmark.dev/matrix.html)** (signing identity and recorded SHA-256 hashes are listed on each client's individual report page).

---

## Retrospective Analysis (December 2026 Claude Desktop Builds)

**Credit:** `umber-finch.bin` was discovered and publicly disclosed by [LiteLoaderCC](https://github.com/LiteLoaderCC) on December 26, 2026. Tagmark Watch was started on December 29, after that disclosure, and did not find it independently.

To evaluate whether generic static heuristics—specifically Shannon entropy and magic-byte classification inside Electron `app.asar` archives—surface the December 2026 `umber-finch.bin` payload in Claude Desktop, we performed a retrospective analysis across 6 official macOS universal archives from `downloads.claude.ai` (each `codesign`-verified with Team ID `Q6L2SF6YDW` and recorded SHA-256 hashes):

| Release Transition | Vendor Released | Verdict | Generic Detection |
| :--- | :--- | :--- | :--- |
| `19.9903.1` → `19.28495.1` | 2026-12-15 | `CRITICAL` (`RETROSPECTIVE`) | New high-entropy binary inside `app.asar` (`51.5 KB`, entropy `7.996`) — [Report](https://watch.tagmark.dev/reports/claude-desktop/19.9903.1__to__19.28495.1.html) |
| `19.28495.1` → `19.39161.1` | 2026-12-17 | `HIGH` (`RETROSPECTIVE`) | Modified high-entropy binary (`51.5 KB → 186.9 KB`, entropy `7.999`) — [Report](https://watch.tagmark.dev/reports/claude-desktop/19.28495.1__to__19.39161.1.html) |
| `19.39161.1` → `19.56994.1` | 2026-12-22 | `HIGH` (`RETROSPECTIVE`) | Modified high-entropy binary (`186.9 KB → 248.8 KB`, entropy `7.999`) — [Report](https://watch.tagmark.dev/reports/claude-desktop/19.39161.1__to__19.56994.1.html) |
| `19.56994.1` → `20.3155.1` | 2026-12-24 | `HIGH` (`RETROSPECTIVE`) | Modified high-entropy binary (`248.8 KB → 249.6 KB`, entropy `7.999`) — [Report](https://watch.tagmark.dev/reports/claude-desktop/19.56994.1__to__20.3155.1.html) |
| `20.3155.1` → `20.10192.0` | 2026-12-29 | `MEDIUM` + Notable Removal | Previously flagged high-entropy binary removed — [Report](https://watch.tagmark.dev/reports/claude-desktop/20.3155.1__to__20.10192.0.html) |

> **Methodology & honesty notes:**
> - **Development history:** Early prototype commits included an `umber-finch` string indicator; we removed it (see `git log`) because the generic high-entropy check flags the file without it. That check looks at content, not names: see [what it can miss](#what-the-high-entropy-check-covers-and-misses).
> - **Retrospective timestamps:** All backfilled snapshots and diffs are explicitly marked `RETROSPECTIVE` with separate **Released** (the date given by the vendor's feed or registry) and **Scanned/Analyzed** timestamps, and are excluded from live alert feeds.
> - **Static scope:** Static binary indicators establish structural changes in distributed artifacts only; they do not establish runtime execution or intent.

### Reproducing the December 15 Finding Independently

You can reproduce the `19.9903.1 → 19.28495.1` finding directly from Anthropic's public macOS archives (no pre-generated snapshots required):

```bash
go build -o tagmark-watch ./cmd/tagmark-watch

# 1. Download the official Dec 10 and Dec 15 archives from downloads.claude.ai
curl -fsSL -o Claude-19.9903.1.zip \
  "https://downloads.claude.ai/releases/darwin/universal/19.9903.1/Claude-f254c3e77c997354f53c20415f7be138de1bcb8e.zip"
curl -fsSL -o Claude-19.28495.1.zip \
  "https://downloads.claude.ai/releases/darwin/universal/19.28495.1/Claude-be6e82c95ab7bafdada597dc61e8c231289b62a4.zip"

# 2. Verify recorded SHA-256 hashes
shasum -a 256 Claude-19.9903.1.zip Claude-19.28495.1.zip
# Expected:
# 169aa653f368f3f78ca702d4d77f421a368f614d5b2c6caaeecfa2651c66f46e  Claude-19.9903.1.zip
# 6239450fffb2a35dbaf8fb0980939da09f403fdaf211896263d9da17af4e0721  Claude-19.28495.1.zip

# 3. Extract and scan both bundles locally (macOS)
mkdir -p /tmp/claude-19.9903.1 /tmp/claude-19.28495.1
ditto -xk Claude-19.9903.1.zip /tmp/claude-19.9903.1
ditto -xk Claude-19.28495.1.zip /tmp/claude-19.28495.1

./tagmark-watch scan /tmp/claude-19.9903.1/Claude.app --name "Claude Desktop" --version 19.9903.1 --format json --out /tmp/s1.json
./tagmark-watch scan /tmp/claude-19.28495.1/Claude.app --name "Claude Desktop" --version 19.28495.1 --format json --out /tmp/s2.json
./tagmark-watch diff /tmp/s1.json /tmp/s2.json
```

Or reproduce the comparison directly from the committed metadata snapshots:

```bash
./tagmark-watch diff data/snapshots/claude-desktop/19.9903.1.json data/snapshots/claude-desktop/19.28495.1.json
```

---

## Quickstart (Run Locally)

Requires **Go 1.24+**. On macOS, `.dmg` mounting uses built-in `hdiutil`, `Info.plist` parsing uses `plutil`, and signing verification uses `codesign`.

```bash
go build -o tagmark-watch ./cmd/tagmark-watch

# 1. Discover installed AI apps & cached CLI releases on this Mac
./tagmark-watch discover

# 2. Scan an app bundle, directory, binary, or .tgz tarball
./tagmark-watch scan /Applications/Claude.app
./tagmark-watch scan /Applications/Claude.app --format json --save-snapshot claude.json

# 3. Compare two builds or two saved snapshot JSON files
./tagmark-watch diff old.json new.json
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `tagmark-watch discover` | Lists installed AI desktop apps (`/Applications/*.app`) and cached multi-version local CLI releases. |
| `tagmark-watch scan <path>` | Inspects a `.app` bundle, directory, standalone binary, or `.tgz`/`.tar.gz` archive. Flags: `--name`, `--version`, `--format md\|json`, `--out FILE`, `--save-snapshot FILE`. |
| `tagmark-watch diff <old> <new>` | Diffs two release paths or two `.json` snapshots. Flags: `--name`, `--from-version`, `--to-version`, `--format md\|json`, `--out FILE`. |
| `tagmark-watch ingest <target-id> <path>` | Scans a local build into `data/snapshots/<target-id>/` and computes a diff against the previous snapshot. |
| `tagmark-watch sync` | Polls upstream feeds in `targets.json`, detects new or silently replaced releases, verifies provenance & signing, updates `data/health.json`, and rebuilds `site/`. Flags: `--targets`, `--target ID`, `--data`, `--site`, `--dry-run`, `--write-health`, `--force`. Exits `2` if some clients failed but others were processed, `1` if none were. |
| `tagmark-watch rescan` | Re-downloads stored releases, verifies their recorded SHA-256, and scans them again with the current analyzer. Flags: `--target ID`, `--version`, `--all`, `--targets`, `--data`; plus `--url`, `--sha256`, `--published` to give a snapshot without provenance its official source. |
| `tagmark-watch rediff` | Recomputes all stored release diffs under `data/diffs/` using the current analyzer rules and rebuilds `site/`. |
| `tagmark-watch build-site` | Rebuilds `site/` (`index.html`, `matrix.html`, `about.html`, `targets/*.html`, `reports/*/*.html`, `alerts.xml`, `alerts.json`, `feed.xml`, `feed.json`, `api/latest.json`, `og-image.png`, `CNAME`). |

---

## Severity & Confidence Model

Each finding separates **Impact** (`CRITICAL` / `HIGH` / `MEDIUM` / `INFO`) from **Evidence Confidence** (`high` / `medium` / `low`):

| Risk Level | What Triggers It |
| :--- | :--- |
| **`CRITICAL`** | Correlated multi-signal changes, new unexplained high-entropy/encrypted binary (entropy ≥ 7.5, non-standard archive/media), existing file becoming encrypted, silent same-version artifact replacement, invalid macOS code signature / Team ID change, or new sensitive macOS entitlement or TCC privacy prompt. |
| **`HIGH`** | Modified high-entropy/encrypted binary, unknown high-entropy resource pack, new native binary (`.node`, `.dylib`, Mach-O, ELF, PE), new Wasm module/bundle, new telemetry domain/endpoint, or static input-monitoring / hardware / network recon reference. |
| **`MEDIUM`** | New external domain, general API path, low-entropy binary data file, non-sensitive entitlement, or custom URL scheme. |
| **`INFO` / `REMOVALS`** | Routine updates with no new capability/telemetry/payload signals, or permission/telemetry removals surfaced under Notable Removals. |
| **`INCOMPLETE`** | One or more archives (e.g., corrupted ASAR) or per-target expectations (`min_native_binaries`) failed—never shown as a clean verdict. |

### What the High-Entropy Check Covers and Misses

Every file in a build is hashed and measured, including files inside `app.asar`. A file of 4 KB or more with entropy ≥ 7.5 is flagged unless its **content** starts with a recognized native-code, archive, media, font, or Apple format header. A name or extension never exempts a file: random data named `logo.png` is flagged. A few formats with short, generic headers (such as `.ttf`, `.ico`, `.mp3`, `.pak`) must match on both header and extension.

It can miss:
- data given a fake header of a recognized format;
- data inside a recognized file, such as an encrypted entry in a ZIP or a blob in a native binary (containers other than `app.asar` are not opened);
- files under 4 KB, and encrypted data stored in a low-entropy form such as Base64.

Stock Electron/Chromium frameworks, `.lproj` folders, and `_CodeSignature` get this check only: their files are not listed or searched for domains, endpoints, or host-recon strings, and new native binaries there are not reported. Media and font files are not searched for strings either. Symlinks are not followed.

It can also flag harmless files. Brotli (`.br`) has no header to recognize, and custom resource packs look the same as encrypted data.

---

## Feeds, Alerts & Machine-Readable API

No signup required:
- **High & Critical Alerts RSS:** `https://watch.tagmark.dev/alerts.xml` (works in RSS readers and Slack via `/feed subscribe https://watch.tagmark.dev/alerts.xml`)
- **High & Critical Alerts JSON Feed 1.1:** `https://watch.tagmark.dev/alerts.json`
- **Email Alerts via GitHub Issues:** CI opens a GitHub Issue labeled `alert` on every live `HIGH`/`CRITICAL` diff—click **Watch → Custom → Issues** on this repo
- **All Releases RSS & JSON Feed:** `https://watch.tagmark.dev/feed.xml` and `https://watch.tagmark.dev/feed.json`
- **Latest Status JSON API:** `https://watch.tagmark.dev/api/latest.json`
- **Per-Release Diff JSON:** `https://watch.tagmark.dev/reports/<target-id>/<from>__to__<to>.json`

---

## Adding a New AI Client (PRs Welcome)

Add an entry to [`targets.json`](targets.json) using one of the 6 built-in upstream fetchers (`npm` with optional `platform_package`, `github_release`, `squirrel_json`, `sparkle_appcast`, `json_api`, or `homebrew_cask`) plus `"expectations": { "min_native_binaries": 1 }`, then test locally:

```bash
./tagmark-watch sync --target your-new-client --dry-run
```

> **Note on `data/` hygiene:** Stored snapshots record only structural metadata (hashes, sizes, entropy, entitlements, signing identity, domain/endpoint sets, and indicator names)—never proprietary source code or redistributed binaries.

---

## Running Tests

```bash
go vet ./...
go test -v -cover ./...
```

---

## Independence, Boundaries & Vendor Contact

Tagmark Watch is an independent public-interest project and is not affiliated with, endorsed by, or sponsored by Anthropic, OpenAI, Anomaly, T3 Tools, or any other software vendor. Automated scans fetch only publicly distributed, unauthenticated release artifacts; they do not execute applications, decrypt protected payloads, bypass authentication or DRM, or redistribute proprietary binaries or source code. Published reports contain factual static metadata indicators only and make no claims regarding runtime execution or vendor intent.

For factual corrections, release context, or inquiries regarding automated tracking, email **security@tagmark.dev** or open an issue on GitHub.

---

## License

MIT — see [LICENSE](LICENSE).
