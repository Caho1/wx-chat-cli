#!/usr/bin/env python3
"""wxc — 远程 `wx` 客户端（单文件，零强制外部依赖，可直接拷到任意设备）。

支持两种模式：
  1. 端到端加密模式（推荐，适配 Cloudflare Tunnel / 任意 HTTPS 反代，中间层零明文）：
       export WX_REMOTE=https://wx.example.com
       export WX_KEY=wxk1.<kid>.<secret>
       # 若前置了 Cloudflare Access Service Token，可选：
       export WX_CF_CLIENT_ID=<cf-access-client-id>
       export WX_CF_CLIENT_SECRET=<cf-access-client-secret>
       wxc doctor
       wxc search 关键词 --since 2026-12-01

  2. 明文 Bearer 模式（兼容局域网 / Tailscale）：
       export WX_REMOTE=http://<tailscale-ip>:8765
       export WX_TOKEN=<从服务端 wx serve --token-show 复制>
       wxc doctor

密码学后端优先级（自动选择，完全互通）：
  cryptography -> pycryptodome -> 内置纯 Python RFC 8439 ChaCha20-Poly1305
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

TIMEOUT = float(os.environ.get("WX_TIMEOUT", "180"))
E2EE_VERSION = 1
KEY_PREFIX = "wxk1"
MAX_SKEW = 60
KID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


# ── Embedded RFC 8439 ChaCha20-Poly1305 + HKDF-SHA256 (single-file zero-dep) ─

def _b64u_enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qr(x: list[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 7)


def _chacha_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [
        0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
        *struct.unpack("<8I", key),
        counter & 0xFFFFFFFF,
        *struct.unpack("<3I", nonce),
    ]
    w = list(state)
    for _ in range(10):
        _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13); _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12); _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *((w[i] + state[i]) & 0xFFFFFFFF for i in range(16)))


def _chacha_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    mv = memoryview(data)
    pos, total = 0, len(data)
    while pos < total:
        blk = _chacha_block(key, counter, nonce)
        counter = (counter + 1) & 0xFFFFFFFF
        chunk = mv[pos:pos + 64]
        for i in range(len(chunk)):
            out[pos + i] = chunk[i] ^ blk[i]
        pos += len(chunk)
    return bytes(out)


def _poly1305(otk: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(otk[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(otk[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        acc = ((acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _mac_data(aad: bytes, ct: bytes) -> bytes:
    return (
        aad + b"\x00" * ((16 - len(aad) % 16) % 16)
        + ct + b"\x00" * ((16 - len(ct) % 16) % 16)
        + struct.pack("<QQ", len(aad), len(ct))
    )


def _aead_encrypt(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        return ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
    except Exception:
        pass
    try:
        from Crypto.Cipher import ChaCha20_Poly1305
        c = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        c.update(aad)
        ct, tag = c.encrypt_and_digest(pt)
        return ct + tag
    except Exception:
        pass
    otk = _chacha_block(key, 0, nonce)[:32]
    ct = _chacha_xor(key, 1, nonce, pt)
    return ct + _poly1305(otk, _mac_data(aad, ct))


def _aead_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, aad: bytes) -> bytes:
    if len(ct_tag) < 16:
        raise ValueError("密文长度不足")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        return ChaCha20Poly1305(key).decrypt(nonce, ct_tag, aad)
    except ImportError:
        pass
    except Exception as exc:
        raise ValueError("AEAD 认证校验失败") from exc
    try:
        from Crypto.Cipher import ChaCha20_Poly1305
        c = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        c.update(aad)
        return c.decrypt_and_verify(ct_tag[:-16], ct_tag[-16:])
    except ImportError:
        pass
    except Exception as exc:
        raise ValueError("AEAD 认证校验失败") from exc
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    otk = _chacha_block(key, 0, nonce)[:32]
    if not hmac.compare_digest(tag, _poly1305(otk, _mac_data(aad, ct))):
        raise ValueError("AEAD 认证校验失败")
    return _chacha_xor(key, 1, nonce, ct)


def _derive_subkey(psk: bytes, salt: bytes, direction: str, kid: str) -> bytes:
    prk = hmac.new(salt, psk, hashlib.sha256).digest()
    info = f"wx-e2ee-v{E2EE_VERSION}|{direction}|{kid}".encode("utf-8") + b"\x01"
    return hmac.new(prk, info, hashlib.sha256).digest()


def _parse_key(key_str: str) -> tuple[str, bytes]:
    parts = key_str.strip().split(".")
    if len(parts) != 3 or parts[0] != KEY_PREFIX or not KID_RE.match(parts[1]):
        raise ValueError("WX_KEY 格式错误，期望 wxk1.<kid>.<base64url>")
    psk = _b64u_dec(parts[2])
    if len(psk) != 32:
        raise ValueError(f"WX_KEY 长度错误（需 32 字节，实际 {len(psk)}）")
    return parts[1], psk


def _seal_request(kid: str, psk: bytes, argv: list[str]) -> tuple[dict, bytes, str]:
    ts = int(time.time())
    req_id = secrets.token_hex(16)
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    k_req = _derive_subkey(psk, salt, "req", kid)
    aad = f"wx-e2ee-v{E2EE_VERSION}|req|{kid}|{req_id}|{ts}".encode("utf-8")
    pt = json.dumps({"argv": argv}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = _aead_encrypt(k_req, nonce, pt, aad)
    return {
        "v": E2EE_VERSION, "kid": kid, "ts": ts, "req_id": req_id,
        "salt": _b64u_enc(salt), "nonce": _b64u_enc(nonce), "ct": _b64u_enc(ct),
    }, salt, req_id


def _open_response(env: dict, kid: str, psk: bytes, salt: bytes, req_id: str) -> dict:
    if not isinstance(env, dict) or env.get("v") != E2EE_VERSION:
        raise ValueError("服务端返回的加密信封版本不支持")
    if env.get("kid") != kid or env.get("req_id") != req_id:
        raise ValueError("响应 kid 或 req_id 不匹配")
    ts = env.get("ts")
    if not isinstance(ts, int) or isinstance(ts, bool):
        raise ValueError("响应缺少合法时间戳")
    if abs(time.time() - ts) > MAX_SKEW:
        raise ValueError(f"响应时间戳偏差超过 ±{MAX_SKEW}s")
    nonce = _b64u_dec(env.get("nonce", ""))
    ct = _b64u_dec(env.get("ct", ""))
    k_resp = _derive_subkey(psk, salt, "resp", kid)
    aad = f"wx-e2ee-v{E2EE_VERSION}|resp|{kid}|{req_id}|{ts}".encode("utf-8")
    pt = _aead_decrypt(k_resp, nonce, ct, aad)
    return json.loads(pt.decode("utf-8"))


# ── Credential loading & CLI entrypoint ─────────────────────────────────────

def _read_secret_file(env_name: str, default_path: str | None = None) -> str:
    raw_path = os.environ.get(env_name) or default_path
    if not raw_path:
        return ""
    try:
        return Path(raw_path).expanduser().read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _cf_access_headers() -> dict[str, str]:
    cid = (os.environ.get("WX_CF_CLIENT_ID") or os.environ.get("CF_ACCESS_CLIENT_ID") or "").strip()
    csec = (os.environ.get("WX_CF_CLIENT_SECRET") or os.environ.get("CF_ACCESS_CLIENT_SECRET") or "").strip()
    if cid and csec:
        return {"CF-Access-Client-Id": cid, "CF-Access-Client-Secret": csec}
    return {}


def _exit_code_for(error_code: str) -> int:
    return {
        "BAD_ARGUMENT": 2, "CHAT_NOT_FOUND": 3, "CHAT_AMBIGUOUS": 4,
        "VAULT_MISSING": 5, "KEY_MISSING": 5, "DEPENDENCY_MISSING": 6,
        "UNREACHABLE": 7, "UNAUTHORIZED": 8, "E2EE_REQUIRED": 8,
        "REPLAY_REJECTED": 8, "CLOCK_SKEW": 8, "AUTH_FAILED": 8,
        "WRITE_FORBIDDEN": 9, "CONFIRM_REQUIRED": 9, "READER_FORBIDDEN": 9,
        "PERMISSION_DENIED": 9, "BUSY": 10, "TIMEOUT": 11,
    }.get(error_code, 1)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    remote = os.environ.get("WX_REMOTE", "").rstrip("/")
    key_str = os.environ.get("WX_KEY") or _read_secret_file("WX_KEY_FILE")
    token = os.environ.get("WX_TOKEN") or _read_secret_file(
        "WX_TOKEN_FILE", "~/.config/wechat-local-vault/serve-token",
    )

    i = 0
    rest: list[str] = []
    while i < len(args):
        a = args[i]
        if a == "--remote" and i + 1 < len(args):
            remote = args[i + 1].rstrip("/")
            i += 2
        elif a.startswith("--remote="):
            remote = a.split("=", 1)[1].rstrip("/")
            i += 1
        elif a == "--key" and i + 1 < len(args):
            key_str = args[i + 1]
            i += 2
        elif a.startswith("--key="):
            key_str = a.split("=", 1)[1]
            i += 1
        elif a == "--token" and i + 1 < len(args):
            token = args[i + 1]
            i += 2
        elif a.startswith("--token="):
            token = a.split("=", 1)[1]
            i += 1
        else:
            rest.append(a)
            i += 1

    if not remote:
        print("wxc: 需要 WX_REMOTE 或 --remote <https://wx.example.com>", file=sys.stderr)
        return 2
    if not key_str and not token:
        print("wxc: 需要 WX_KEY（推荐 E2EE）或 WX_TOKEN", file=sys.stderr)
        return 2
    if not rest:
        print("wxc: 需要子命令，例如 wxc doctor / wxc describe", file=sys.stderr)
        return 2

    headers = {"Content-Type": "application/json", "User-Agent": "wxc/1.2"}
    headers.update(_cf_access_headers())

    use_e2ee = bool(key_str)
    kid, psk, salt, req_id = "", b"", b"", ""
    if use_e2ee:
        try:
            kid, psk = _parse_key(key_str)
        except Exception as exc:
            print(json.dumps({"ok": False, "command": "wxc",
                              "error": {"code": "BAD_ARGUMENT", "message": str(exc)}},
                             ensure_ascii=False, indent=2), file=sys.stderr)
            return 2
        sealed_req, salt, req_id = _seal_request(kid, psk, rest)
        url = f"{remote}/v1/sealed"
        body = json.dumps(sealed_req, separators=(",", ":")).encode("utf-8")
    else:
        url = f"{remote}/v1/exec"
        body = json.dumps({"argv": rest}).encode("utf-8")
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            wire = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            print(f"wxc: HTTP {exc.code} {raw[:400]}", file=sys.stderr)
            return 1
        print(json.dumps(payload, ensure_ascii=False, indent=2), file=sys.stderr)
        err = payload.get("error") or {}
        return _exit_code_for(err.get("code", ""))
    except urllib.error.URLError as exc:
        print(json.dumps({"ok": False, "command": "wxc",
                          "error": {"code": "UNREACHABLE",
                                    "message": f"连不上 {remote}：{exc.reason}",
                                    "hints": ["确认宿主机 wx serve 与 Cloudflare Tunnel / Tailscale 在运行"]}},
                         ensure_ascii=False, indent=2), file=sys.stderr)
        return 7
    except TimeoutError:
        print(json.dumps({"ok": False, "command": "wxc",
                          "error": {"code": "TIMEOUT", "message": f"超过 {TIMEOUT}s 未返回"}},
                         ensure_ascii=False), file=sys.stderr)
        return 11

    exit_code_override: int | None = None
    if use_e2ee:
        try:
            opened = _open_response(wire, kid, psk, salt, req_id)
            payload = opened["payload"]
            exit_code_override = int(opened.get("exit_code", 0 if payload.get("ok") else 1))
        except Exception as exc:
            print(json.dumps({"ok": False, "command": "wxc",
                              "error": {"code": "AUTH_FAILED",
                                        "message": f"服务端响应解密/验签失败：{exc}",
                                        "hints": ["检查 WX_KEY 是否正确、系统时间是否同步",
                                                  "若经过 Cloudflare Access，检查是否返回了登录页而非 JSON"]}},
                             ensure_ascii=False, indent=2), file=sys.stderr)
            return 8
    else:
        payload = wire

    if payload.get("ok"):
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    err = payload.get("error") or {}
    print(json.dumps(payload, ensure_ascii=False, indent=2), file=sys.stderr)
    return exit_code_override if exit_code_override is not None else _exit_code_for(err.get("code", ""))


if __name__ == "__main__":
    raise SystemExit(main())
