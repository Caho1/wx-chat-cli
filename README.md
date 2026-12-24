# wx-chat-cli

An **agent-first CLI** over your locally decrypted WeChat (macOS) vault: one command, one JSON
envelope, predictable exit codes — plus a **Cloudflare Tunnel + end-to-end encrypted (`e2ee-v1`)**
or Tailscale HTTP bridge with a kernel-level sandbox that makes **remote decryption physically
impossible**.

> Reads **your own** data on **your own** machine. No upload, no third-party API, no telemetry.
>
> **Upstream dependency:** the decryption backend is 逸尘 (Yichen)'s
> [`yichen-wechat-local-vault`](https://github.com/mcncarl/yichen-skills/tree/main/yichen-wechat-local-vault),
> installed separately. This repo is the reader layer on top of it and ships **no**
> decryption or key-extraction code — see [Backend](#backend).

```
Agent ──▶ wx <command>  ──▶  JSON {ok, command, data, meta}
                            └─▶ vault/*.db (already decrypted, read-only)
```

## Why another CLI

Most WeChat export tools are interactive scripts. Agents need:

| Requirement | How this repo answers it |
| --- | --- |
| Parseable output | Single envelope `{ok, command, data, meta}`; `meta` always carries `decrypted_at` + `vault_age_minutes` |
| Branchable failures | `error.code` + matching process exit code (`2/3/4/5/6/9`) — never parse Chinese error strings |
| No silent wrong answers | Ambiguous names return `CHAT_AMBIGUOUS` with candidates instead of picking the first fuzzy hit |
| No silent data loss | `search` uses a local SQLite FTS5 trigram index (or falls back to sliced scan) and always reports `partial: true` with reasons if any scan cap is hit |
| Self-discovery | `wx describe` returns a machine-readable manifest of every command |
| Integrity checks | `wx doctor` verifies manifest misses, core DB/table presence, AppMsg parse quality, shard count, and FTS5 index freshness |
| Remote access without trust | Read-only HTTP bridge with application-layer E2EE (`ChaCha20-Poly1305`) over Cloudflare Tunnel or Tailscale; Cloudflare sees zero plaintext and the serving process cannot read keys or encrypted DBs |

## Install

```bash
git clone https://github.com/<you>/wx-chat-cli.git
cd wx-chat-cli

# Point at your backend (see below) — either export once or let auto-discovery find it
export WX_SKILL_DIR="$HOME/code/yichen-skills/yichen-wechat-local-vault"

# Optional: a venv with pycryptodome (needed by `wx key`), zstandard (compressed messages),
# pilk + ffmpeg (only for `wx voice`)
python3 -m venv .venv && .venv/bin/pip install pycryptodome zstandard
export WX_PYTHON="$PWD/.venv/bin/python"     # launcher uses this for `wx refresh` too

ln -sf "$PWD/bin/wx"  ~/.local/bin/wx
ln -sf "$PWD/bin/wxc" ~/.local/bin/wxc

wx doctor
```

Requirements: macOS (uses `sandbox-exec` for the remote bridge), Python ≥ 3.9.
Linux runs the read path fine; the sandboxed bridge is macOS-only by design.

<a id="backend"></a>

## Backend: 逸尘 (Yichen)'s yichen-wechat-local-vault

This CLI is a **reader**. All key handling and decryption live in the upstream project:

| | |
| --- | --- |
| Author | **逸尘 (Yichen)** — WeChat `yichen365ai` |
| Repo | [`mcncarl/yichen-skills`](https://github.com/mcncarl/yichen-skills) |
| Skill | [`yichen-wechat-local-vault`](https://github.com/mcncarl/yichen-skills/tree/main/yichen-wechat-local-vault) |
| Licence | [Personal learning / non-commercial](https://github.com/mcncarl/yichen-skills/blob/main/LICENSE) — **not** MIT |

Install it first, then point this CLI at it:

```bash
git clone https://github.com/mcncarl/yichen-skills.git ~/code/yichen-skills
export WX_SKILL_DIR="$HOME/code/yichen-skills/yichen-wechat-local-vault"
```

What it must provide:

| Need | Path |
| --- | --- |
| Query backend | `<WX_SKILL_DIR>/scripts/vault_cli.py` (required) |
| Decrypt entry | `<WX_SKILL_DIR>/scripts/decrypt_all_dbs.py` (required for `wx refresh`) |
| Decrypted vault | `~/Library/Application Support/wechat-local-vault/decrypted/current` |
| Path config | `~/.config/wechat-local-vault.json` (`wxid`, `db_base_path`, `decrypted_dir`, …) |
| Keys | `~/.config/wechat-keys.json` — produced by the upstream tooling, read only by `wx key` on the host |

### Why nothing is bundled

The upstream licence forbids redistributing the project **or derivative works**. So this repo
contains no hooking code, no SQLCipher body decryption, and no copy of upstream files — only a
generic page-0 validity check in `wx key` (decrypt 4096 bytes, assert the SQLite page size).

Practical consequences:

- `wx refresh`, `wx key --capture` and first-time setup are **upstream's job**, not this repo's.
- `wx key --capture` will explain this and exit `DEPENDENCY_MISSING` unless you drop your own
  `grab_keys.py` next to `wx.py`.
- If you need a self-contained decryptor, ask Yichen for written permission first.

### Known upstream issue on recent macOS

If `extract_keys.py` reports *0 PBKDF2 calls*, the hook never installed: on newer macOS
`CCKeyDerivationPBKDF` lives in a dyld shared-cache library whose export table is not returned by
`Module.enumerateExports()`. Resolve it through the global export table instead —
[PR #33](https://github.com/mcncarl/yichen-skills/pull/33) describes the one-function change.
Also note `frida` ≥ 18 removed `Module.getGlobalExportByName`; pin `frida<18` if you rely on it.
See [docs/BACKEND.md](docs/BACKEND.md) for details.

## Commands (21)

```bash
wx doctor                     # self-check: vault, keys, shards, integrity, FTS5 index
wx describe [--verify]        # machine-readable capability manifest
wx key                        # validate stored keys (usable / stale / missing source)
wx security                   # audit the decryption-isolation guarantee
wx refresh [--full]           # LOCAL ONLY — decrypt incrementally / fully (auto-syncs FTS5 index)
wx index [--build | --rebuild]  # inspect / build / rebuild local SQLite FTS5 search index

wx chats [--unread] [--limit N]
wx find [query] [--groups-only | --contacts-only] [--sort name|messages|recent] [--limit N]
wx history <chat> [--since --until --hours --from-start --order asc|desc --sender --type --limit --offset --media --brief --fields]
wx context <chat> (--around-id ID [--db SHARD] | --around-time T) [--before 15 --after 25 --brief --fields]
wx search [keyword] [--chat ...] [--sender X] [--and K] [--any K] [--not K] [--regex P] [--type T]
          [--since --until --hours] [--group-by chat] [--context N] [--limit N] [--no-index] [--brief --fields]
wx stats <chat> [--since --until --hours]
wx export <chat> [--doc-format markdown|txt] [--out] [--inline] [--type] [--limit]
wx pull [--hours 24 | --since --until] [--limit-per-chat] [--save]

wx calls <chat> [--since --duration-min N]     # duration / outcome / initiator
wx voice <chat>|--all-chats [--since --dry-run] [--audio-format mp3|wav]   # for external ASR
wx moments --name <person> | --username <id>
wx favorites [--type text|image|article|card|video] [--query]
wx scan --type <type> [--by year|month|day]  |  wx scan --find-tables <word>

wx serve [--host 127.0.0.1] [--port N] [--require-e2ee] [--tunnel quick]
         [--keygen <device>] [--list-keys] [--revoke-key <kid>]
         [--allow-write] [--install-service] [--no-sandbox]
```

## Output contract

Success:

```json
{"ok": true, "command": "history",
 "data": {"chat": "…", "count": 2, "messages": [{"time": "…", "sender": "…", "content": "…"}]},
 "meta": {"vault": "…", "decrypted_at": "2026-01-01T00:00:00",
          "vault_age_minutes": 3.5, "wechat_running": true, "took_ms": 412}}
```

Failure (stderr, still JSON):

```json
{"ok": false, "command": "history",
 "error": {"code": "CHAT_AMBIGUOUS", "message": "…",
           "hints": ["…"], "candidates": [{"display_name": "…", "username": "…"}]}}
```

| Exit | `error.code` | Action |
| --- | --- | --- |
| 0 | — | read `data` |
| 2 | `BAD_ARGUMENT` | read `error.hints` |
| 3 | `CHAT_NOT_FOUND` | `wx find <shorter query>` |
| 4 | `CHAT_AMBIGUOUS` | pick a `candidates[].username` |
| 5 | `VAULT_MISSING` / `KEY_MISSING` | `wx refresh --full` / `wx key` |
| 6 | `DEPENDENCY_MISSING` | install deps / set `WX_PYTHON` |
| 9 | `WRITE_FORBIDDEN` / `READER_FORBIDDEN` | remote read-only, or decryption — do it locally |

`--format text` renders for humans; `--compact` prints single-line JSON.

## Remote access (Cloudflare Tunnel + E2EE, or Tailscale)

Agent on **any** device, server, container, or cloud sandbox — no VPN, no VPS, no venv, no clone,
just single-file `wxc.py`:

```bash
# host — Mode 1: Quick Tunnel (no domain, no Cloudflare account)
brew install cloudflared
wx serve --tunnel quick                 # foreground: binds 127.0.0.1, enforces E2EE, prints HTTPS URL + WX_KEY
# or persistent background services via LaunchAgents:
wx serve --tunnel-init --tunnel quick && wx serve --install-tunnel
wx serve --tunnel-status                # prints live https://*.trycloudflare.com URL

# host — Mode 2: Permanent domain (Cloudflare Zero Trust Dashboard token)
wx serve --tunnel-init --tunnel token --hostname wx.example.com --tunnel-token-file /path/to/token
wx serve --install-tunnel
wx serve --keygen laptop                # prints ready-to-copy WX_REMOTE + WX_KEY

# any other device (only needs python3 + wxc.py; template in config/wxc.example.env)
export WX_REMOTE=https://wx.example.com
export WX_KEY=wxk1.laptop.<secret>
# optional Cloudflare Access edge gate:
# export WX_CF_CLIENT_ID=... WX_CF_CLIENT_SECRET=...
wxc doctor && wxc security
wxc search keyword --since 2026-12-01
```

Cloudflare Edge terminates TLS but only ever sees opaque `e2ee-v1` (`ChaCha20-Poly1305` +
`HKDF-SHA256`) ciphertext — never your commands, search keywords, chat names, or messages.
Full Cloudflare + E2EE setup guide: [docs/CLOUDFLARE.md](docs/CLOUDFLARE.md).
Legacy Tailscale Bearer mode is still supported: [docs/REMOTE.md](docs/REMOTE.md).

## Security model

Decryption stays local — enforced by the kernel, not by an `if`:

```
wx serve ─ sandbox-exec + reader.sb ─┬─ ~/.config/wechat-keys.json   ✗ unreadable
                                     ├─ WeChat container (encrypted)  ✗ unreadable
                                     └─ decrypted vault               ✓ readable
```

| Layer | Mechanism | Guarantee |
| --- | --- | --- |
| L1 kernel | `reader.sb` denies key file + container + debug copy | no key and no ciphertext ⇒ decryption impossible |
| L2 code | child processes run with `WX_READER=1`; `refresh`/`key` return `READER_FORBIDDEN` | no decryption code path reachable |
| L3 server | read-only allowlist; `--allow-write` only permits **writing files**; `--yes/--force/--capture` refused remotely | no remote trigger of destructive/confirm-required actions |

`--allow-write` never unlocks decryption. To get fresh data, a human runs `wx refresh` on the host.

Verify any time:

```bash
wx security      # host  : 5/5 checks
wxc security     # remote: let the other agent verify itself
```

Manual proof:

```bash
sandbox-exec -f ~/.config/wechat-local-vault/reader.sb /bin/sh -c 'head -c8 ~/.config/wechat-keys.json'
# → Operation not permitted
```

See [docs/SECURITY.md](docs/SECURITY.md) for the full matrix and residual risks.

## Canned scripts

These wrap the same backend and are also reachable through `wx`:

| Script | Purpose |
| --- | --- |
| `tools/latest_messages.py` | all chats within a window, grouped (`wx pull`) |
| `tools/call_log.py` | call records: time / duration / outcome / initiator (`wx calls`) |
| `tools/scan_types.py` | one message type across all chats **plus total volume** — proves "missing data" vs "never recorded" (`wx scan`) |
| `tools/export_voice.py` | SILK → MP3/WAV + `manifest.jsonl` for external ASR (`wx voice`) |
| `tools/asr_voice.py` | local speech-to-text over exported voice manifests via `whisper.cpp` |

## Known behaviours worth knowing

- **Snapshot, not a stream.** WeChat writes to WAL; the vault only reflects checkpointed pages.
  Expect minutes of lag, and check `meta.vault_age_minutes`.
- **`search` uses local FTS5 when built** (`wx index --build`), dropping full-vault queries from
  tens of seconds to ~200 ms, and supports read-only `fts5+delta` scanning in sandboxed remote mode.
  Without an index (or with `--no-index`), it falls back to direct scanning and strictly reports
  `partial: true` with `truncated_reasons` whenever a scan cap is hit.
- **AppMsg sub-types.** Beyond `link` (all `local_type=49`), `--type` supports `url`, `file`,
  `quote`, `chat_record`, `miniapp`, `finder`, and `pat`, with HTML-entity decoding and URL /
  `<refermsg>` extraction.
- **`--media` needs the encrypted container**, so it is downgraded on the sandboxed server
  (`meta.media_hints_disabled`).
- **`Name2Id` rowids are per-shard.** Never join sender ids across shards — `wx calls` builds the
  mapping per database file.
- **Newsletters have no body.** Official-account posts never enter `Msg_*` tables; only session
  summaries exist.

## Licence

MIT for the code in this repo. The backend is separately licensed (non-commercial) — see above.
No decryption or key-extraction code is included here, by design.

## Disclaimer

Personal data tooling. Use it only on accounts and machines you own, and respect local law and
the WeChat terms of service. The authors are not responsible for misuse.
