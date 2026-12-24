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

When `--require-e2ee` is enabled:
- Plaintext `POST /v1/exec` and `GET /v1/describe` return HTTP `403 E2EE_REQUIRED`.
- `GET /v1/health` returns only `{"protocol": "e2ee-v1", "e2ee_required": true}` — no vault path,
  timestamps, or command list are leaked.

---

## Quick trial (30 seconds, no domain or Cloudflare account needed)

```bash
# 1. Install cloudflared on host Mac
brew install cloudflared

# 2. Start sandboxed loopback server + E2EE + temporary TryCloudflare tunnel
wx serve --tunnel quick
# Prints public https://*.trycloudflare.com URL and (if first run) a generated WX_KEY

# 3. On ANY other machine (only needs python3 + single-file wxc.py)
export WX_REMOTE=https://<printed-subdomain>.trycloudflare.com
export WX_KEY=wxk1.<kid>.<secret>
wxc doctor
wxc security
wxc search keyword --since 2026-12-01
```

`--tunnel quick` always binds `127.0.0.1` and enforces `--require-e2ee` automatically.

---

## Production setup: Named Tunnel (permanent URL + launchd)

Prerequisites: a domain managed on Cloudflare (Free plan is sufficient) and `brew install cloudflared`.

### Step 1 — Issue per-device E2EE keys on the host

```bash
wx serve --keygen laptop
wx serve --keygen cloud-agent
wx serve --list-keys          # metadata only; never prints secrets
```

Revoking a lost or compromised device takes effect immediately (hot-reloaded without restart):

```bash
wx serve --revoke-key laptop
```

### Step 2 — Run `wx serve` persistently on loopback with mandatory E2EE

```bash
wx serve --install-service --host 127.0.0.1 --port 8765 --require-e2ee
wx serve --service-status
```

### Step 3 — Create and run the Cloudflare Named Tunnel

```bash
# One-time browser login to pick your Cloudflare zone
cloudflared tunnel login

# Create a named tunnel and route a subdomain (e.g. wx.example.com)
cloudflared tunnel create wx-chat-cli
cloudflared tunnel route dns wx-chat-cli wx.example.com
```

Write `~/.cloudflared/config.yml`:

```yaml
tunnel: <TUNNEL-UUID>
credentials-file: /Users/<you>/.cloudflared/<TUNNEL-UUID>.json
protocol: http2   # more reliable than QUIC on networks with proxies / UDP throttling

ingress:
  - hostname: wx.example.com
    service: http://127.0.0.1:8765
  - service: http_status:404
```

Start `cloudflared` (and optionally install it as a persistent LaunchAgent):

```bash
# Foreground test
cloudflared tunnel run wx-chat-cli

# Or install as a persistent macOS service
cloudflared service install
```

### Step 4 — Optional edge gate (Cloudflare Access Service Token)

In Cloudflare Zero Trust Dashboard → **Access → Service Auth → Service Tokens**:
1. Create a Service Token (`Client ID` + `Client Secret`).
2. Create a Self-Hosted Application for `wx.example.com` with a **Service Auth** policy allowing
   that token.
3. On client devices, export the token alongside `WX_KEY`:

```bash
export WX_REMOTE=https://wx.example.com
export WX_KEY=wxk1.<kid>.<secret>
export WX_CF_CLIENT_ID=<client-id>
export WX_CF_CLIENT_SECRET=<client-secret>

wxc doctor
wxc security
```

`wxc.py` automatically attaches `CF-Access-Client-Id` and `CF-Access-Client-Secret` headers when
either `WX_CF_CLIENT_ID`/`WX_CF_CLIENT_SECRET` or `CF_ACCESS_CLIENT_ID`/`CF_ACCESS_CLIENT_SECRET`
are set.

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
