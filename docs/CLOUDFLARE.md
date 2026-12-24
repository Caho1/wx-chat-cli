# Remote access over Cloudflare Tunnel + E2EE

Expose `wx` to any device, server, container, or cloud agent over standard HTTPS — **no VPS, no
Tailscale client, no port forwarding**, and **zero plaintext visible to Cloudflare**.

```
Any Agent / Device (wxc.py)
   │  1. Encrypts {"argv": [...]} with e2ee-v1 (ChaCha20-Poly1305 + HKDF-SHA256)
   ▼  2. HTTPS POST /v1/sealed (+ optional CF-Access Service Token)
Cloudflare Edge (sees ONLY opaque ciphertext, never chat names / keywords / messages)
   │  Outbound-only HTTP/2 tunnel (cloudflared)
   ▼
Host Mac: cloudflared ──▶ 127.0.0.1:8765 (wx serve --require-e2ee, sandbox-exec)
                              │  3. Verifies kid, timestamp (±60s), replay cache, Poly1305 tag
                              │  4. Runs wx child (WX_READER=1, keys & encrypted DBs kernel-denied)
                              └─ 5. Encrypts response with response subkey and returns ciphertext
```

## Security model (3 independent layers)

| Layer | Mechanism | What it protects |
| --- | --- | --- |
| **L0 Edge Gate (optional)** | Cloudflare Access Service Token (`CF-Access-Client-Id` / `CF-Access-Client-Secret`) | Blocks internet scanners & DDoS at Cloudflare Edge before traffic reaches your Mac (Free tier: up to 1,000 service tokens) |
| **L1 Application E2EE (mandatory)** | `e2ee-v1` over `POST /v1/sealed`: per-device 256-bit PSK (`WX_KEY`), per-request 16B salt + HKDF-SHA256 direction-separated keys (`req`/`resp`), RFC 8439 ChaCha20-Poly1305 AEAD, AAD binding `kid`/`req_id`/`ts`, ±60s skew + replay cache | **Cloudflare Edge, ISPs, and proxies see zero plaintext** — neither commands/keywords nor WeChat messages or error candidates |
| **L2 Kernel Decryption Isolation** | macOS `sandbox-exec` (`reader.sb`) + `WX_READER=1` + read-only allowlist | Even if a client's `WX_KEY` leaks, the server process physically cannot read `wechat-keys.json` or the encrypted WeChat container |

When `--require-e2ee` is enabled (automatic for all `--tunnel` and `--install-tunnel` modes):
- Plaintext `POST /v1/exec` and `GET /v1/describe` return HTTP `403 E2EE_REQUIRED`.
- `GET /v1/health` returns only `{"protocol": "e2ee-v1", "e2ee_required": true}` — no vault path,
  timestamps, or command list are leaked.

---

## Universal configuration (`~/.config/wechat-local-vault/cloudflare.json`)

The repo ships portable templates under [`config/`](../config/) (never commit real tokens or keys):

| Template | Purpose |
| --- | --- |
| [`config/cloudflare.example.json`](../config/cloudflare.example.json) | Host tunnel mode (`quick` / `token` / `named`), protocol (`http2`), local port, optional custom hostname |
| [`config/cloudflared.example.yml`](../config/cloudflared.example.yml) | Named Tunnel YAML template (only needed for `mode: "named"`) |
| [`config/wxc.example.env`](../config/wxc.example.env) | Client environment template (`WX_REMOTE`, `WX_KEY`, optional Cloudflare Access headers) |

All three Cloudflare modes share the exact same lifecycle commands:

```bash
wx serve --tunnel-init ...      # write ~/.config/wechat-local-vault/cloudflare.json (600)
wx serve --install-tunnel       # install BOTH com.wxchatcli.serve (127.0.0.1 + E2EE) & com.wxchatcli.cloudflared
wx serve --tunnel-status        # check both services + print active public_url
wx serve --keygen <device>      # issue per-device WX_KEY (auto-fills WX_REMOTE from active tunnel)
wx serve --revoke-key <device>  # revoke immediately (hot-reloaded, no restart needed)
wx serve --uninstall-tunnel     # remove com.wxchatcli.cloudflared LaunchAgent
```

---

## Mode 1: Quick Tunnel (no domain, no Cloudflare account — 30 seconds)

Best for trying it immediately or using a temporary `*.trycloudflare.com` URL.

```bash
# 1. Install cloudflared on host Mac
brew install cloudflared

# 2a. Foreground (Ctrl-C stops both server and tunnel):
wx serve --tunnel quick

# 2b. Or run persistently in the background via LaunchAgents:
wx serve --tunnel-init --tunnel quick
wx serve --install-tunnel
wx serve --tunnel-status            # prints live https://*.trycloudflare.com URL
```

Issue a device key and copy the printed `client_env` to any remote machine:

```bash
wx serve --keygen laptop
# Copy output to the client:
#   export WX_REMOTE=https://<subdomain>.trycloudflare.com
#   export WX_KEY=wxk1.laptop.<secret>
```

> Note: Quick Tunnel assigns a new `*.trycloudflare.com` subdomain whenever `cloudflared` restarts.
> Run `wx serve --tunnel-status` on the host to read the current URL.

---

## Mode 2: Dashboard Tunnel Token (permanent domain, easiest self-hosting)

Bring your own domain managed on Cloudflare (Free plan):

1. Open Cloudflare Zero Trust Dashboard → **Networks → Tunnels → Create a tunnel → Cloudflared**.
2. Copy the Tunnel Token into a local file (e.g. `/tmp/cf-token.txt`).
3. In the dashboard **Public Hostname** tab, route `wx.yourdomain.com` → `http://127.0.0.1:8765`.
4. On your host Mac, run two commands:

```bash
wx serve --tunnel-init --tunnel token \
  --hostname wx.yourdomain.com \
  --tunnel-token-file /tmp/cf-token.txt
rm /tmp/cf-token.txt   # already copied to ~/.config/wechat-local-vault/cloudflared-token (600)

wx serve --install-tunnel
wx serve --keygen laptop
```

`wx serve --install-tunnel` installs:
- `com.wxchatcli.serve` bound to `127.0.0.1:8765` with `--require-e2ee` and macOS `sandbox-exec`;
- `com.wxchatcli.cloudflared` running `cloudflared tunnel run --token-file ~/.config/wechat-local-vault/cloudflared-token` over `http2`.

---

## Mode 3: CLI Named Tunnel (`cloudflared.yml`)

If you prefer managing tunnels purely from the CLI without the Zero Trust Dashboard:

```bash
cloudflared tunnel login
cloudflared tunnel create wx-chat-cli
cloudflared tunnel route dns wx-chat-cli wx.yourdomain.com

# Generate ~/.config/wechat-local-vault/cloudflared.yml (600) + cloudflare.json (600)
wx serve --tunnel-init --tunnel named \
  --hostname wx.yourdomain.com \
  --tunnel-id <TUNNEL-UUID>

wx serve --install-tunnel
wx serve --keygen laptop
```

---

## Optional Edge Gate: Cloudflare Access Service Token

For a permanent domain (`Mode 2` or `Mode 3`), add a Cloudflare Access Service Token so unauthorized
internet traffic is dropped at Cloudflare Edge before ever reaching your Mac:

1. Cloudflare Zero Trust Dashboard → **Access → Service Auth → Service Tokens** → create a token.
2. Add a Self-Hosted Application for `wx.yourdomain.com` with a **Service Auth** policy allowing that token.
3. On client devices (see [`config/wxc.example.env`](../config/wxc.example.env)):

```bash
export WX_REMOTE=https://wx.yourdomain.com
export WX_KEY=wxk1.laptop.<secret>
export WX_CF_CLIENT_ID=<client-id>
export WX_CF_CLIENT_SECRET=<client-secret>

wxc doctor
wxc security
```

`wxc.py` automatically attaches `CF-Access-Client-Id` and `CF-Access-Client-Secret` headers when
`WX_CF_CLIENT_ID`/`WX_CF_CLIENT_SECRET` (or `CF_ACCESS_CLIENT_ID`/`CF_ACCESS_CLIENT_SECRET`) are set.

---

## Wire protocol (`e2ee-v1`)

Client credential:

```
WX_KEY = wxk1.<kid>.<base64url_no_pad(32_byte_psk)>
```

Request (`POST /v1/sealed`):

```json
{
  "v": 1,
  "kid": "laptop",
  "ts": 1798116300,
  "req_id": "<32-char hex>",
  "salt": "<base64url 16 bytes>",
  "nonce": "<base64url 12 bytes>",
  "ct": "<base64url ChaCha20-Poly1305(plaintext) || 16B tag>"
}
```

- **Key derivation (HKDF-SHA256, RFC 5869)**:
  - `prk    = HMAC-SHA256(key=salt, msg=psk)`
  - `k_req  = HMAC-SHA256(key=prk,  msg="wx-e2ee-v1|req|"  + kid + "\x01")`
  - `k_resp = HMAC-SHA256(key=prk,  msg="wx-e2ee-v1|resp|" + kid + "\x01")`
- **AAD**:
  - Request:  `"wx-e2ee-v1|req|<kid>|<req_id>|<ts>"`
  - Response: `"wx-e2ee-v1|resp|<kid>|<req_id>|<resp_ts>"`
- **Plaintext**:
  - Request:  `{"argv": ["search", "keyword", "--since", "2026-12-01"]}`
  - Response: `{"exit_code": 0, "payload": {"ok": true, "command": "search", ...}}`
- **Client crypto backend**: `wxc.py` automatically selects `cryptography` → `pycryptodome` →
  built-in pure-Python RFC 8439 ChaCha20-Poly1305, so it remains a single copy-anywhere file with
  zero mandatory pip installs (installing `cryptography` or `pycryptodome` is recommended for
  multi-megabyte exports).
