# Changelog

## 1.2.0

End-to-end encryption (`e2ee-v1`) and Cloudflare Tunnel support.

- **Application-layer E2EE (`wx_e2ee.py`, `POST /v1/sealed`)**:
  - Per-device 256-bit keys (`WX_KEY=wxk1.<kid>.<secret>`) stored in `e2ee-keys.json` (mode `600`) with instant mtime hot-reload and per-device revocation (`wx serve --keygen <device>`, `--list-keys`, `--revoke-key <kid>`)
  - Per-request 16B salt + HKDF-SHA256 direction-separated subkeys (`req` / `resp`) + RFC 8439 ChaCha20-Poly1305 AEAD with AAD binding (`kid`, `req_id`, `ts`), ±60s clock-skew check, and sliding-window replay cache
  - `--require-e2ee` rejects plaintext `/v1/exec` and `/v1/describe` with `403 E2EE_REQUIRED` and reduces `/v1/health` to minimal protocol info so proxies/CDNs see zero plaintext or local paths
- **Cloudflare Tunnel integration & universal configuration**:
  - Universal host config `~/.config/wechat-local-vault/cloudflare.json` (`600`) supporting three modes: `quick` (zero-domain `*.trycloudflare.com`), `token` (Zero Trust Dashboard token file), and `named` (local `cloudflared.yml`)
  - Portable templates in `config/` (`cloudflare.example.json`, `cloudflared.example.yml`, `wxc.example.env`)
  - Lifecycle commands: `wx serve --tunnel-init`, `--install-tunnel` (installs both `com.wxchatcli.serve` on `127.0.0.1 --require-e2ee` and `com.wxchatcli.cloudflared`), `--tunnel-status`, `--uninstall-tunnel`; `--keygen` auto-fills active `WX_REMOTE`
  - Foreground `wx serve --tunnel quick|token|named [--tunnel-protocol http2|quic|auto]`
  - `wxc.py` automatically sends `CF-Access-Client-Id` / `CF-Access-Client-Secret` when `WX_CF_CLIENT_ID`/`WX_CF_CLIENT_SECRET` (or `CF_ACCESS_*`) are set
  - Single-file `wxc.py` stays zero-dependency (uses `cryptography` → `pycryptodome` → embedded pure-Python RFC 8439 ChaCha20-Poly1305)
  - Added [docs/CLOUDFLARE.md](docs/CLOUDFLARE.md) covering all three modes, Cloudflare Access edge gating, and the `e2ee-v1` wire spec
- **Security audit & tests**: `wx security` now verifies `e2ee-keys.json` permissions (`0o600`); added RFC 8439 test vector, cross-backend interop, tamper/replay, hot-reload revocation, and live HTTP roundtrip tests

## 1.1.0

Search engine, context navigation, data integrity checks, and local ASR tooling.

- **Local SQLite FTS5 (`trigram`) search index** (`search_index.py`, `wx index [--build|--rebuild]`):
  - Incremental shard-watermark sync (0 ms skip for unchanged cold shards); auto-synced by `wx refresh`
  - Read-only `fts5+delta` mode under `wx serve` sandbox (merges hot-shard deltas in memory without writing)
  - Fast direct-scan fallback (`--no-index`) with strict `partial: true` and `truncated_reasons` reporting
- **New `wx context` command**: fetch surrounding messages across shards via `--around-id` (with `--db` disambiguation) or `--around-time`
- **Richer querying and token-efficient output**:
  - `wx search`: `--and`, `--any`, `--not`, `--regex`, `--sender`, `--group-by chat`, `--context N`, `--no-index`, `--brief`, `--fields`
  - `wx history`: `--from-start`, `--order asc|desc`, `--sender`, `--brief`, `--fields`
  - `wx find`: optional query, `--groups-only` / `--contacts-only`, `--sort name|messages|recent` (exact cross-shard counts)
  - `wx export`: `--type` filter and `unresolved_placeholders` check
- **Enhanced AppMsg & system message parsing**:
  - Decodes HTML entities, extracts `<url>`, `<refermsg>`, `<finderFeed>`, stickers, pats, files, and merged chat records
  - Granular `--type` filters: `url`, `file`, `quote`, `chat_record`, `miniapp`, `finder`, `pat`
  - Normalises revoke system XML into readable text
- **Data integrity & safety guards**:
  - `wx doctor` now includes an `integrity` report (`manifest_miss`, missing DB/table, AppMsg placeholder sampling, shard count) and index status
  - `wx refresh` checks WeChat container read permission before launching the upstream decryptor, preventing silent vault wipe on missing Full Disk Access
- **Remote bridge (`wx_serve.py`)**: allows `context` and read-only `index` in read-only mode, clamps `--before`/`--after`/`--context`, and applies dedicated scan caps for `--per-slice`/`--max-scan`
- **Voice tools**: fixed `tools/export_voice.py --until YYYY-MM-DD` to include the full day (`23:59:59`); added `tools/asr_voice.py` for local `whisper.cpp` transcription
- **Tests**: added synthetic-vault unit & integration test suite (`tests/test_wx_cli.py`)

## 1.0.0

First public release.

- Agent-first CLI: 19 subcommands, single JSON envelope, exit codes mirroring `error.code`
- `find` returns candidates instead of guessing; `search` slices by time and reports `partial`
- Canned integrations: `pull` (all chats in a window), `calls` (duration/outcome/initiator),
  `scan` (one message type vs total volume), `voice` (SILK → MP3/WAV + manifest for external ASR)
- Tailscale bridge: `wx serve` + single-file client `wxc.py`, raw HTTP for any language
- Decryption isolation: `sandbox-exec` profile denying the key file and the encrypted container,
  reader-mode code guard, read-only allowlist
- `wx security`: machine-verifiable audit of the isolation guarantee
- Per-request subprocess execution (threads shared the GIL: 4 concurrent calls went 32 s → 0.55 s)
