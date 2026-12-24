#!/usr/bin/env python3
"""wx_e2ee — wx-chat-cli 应用层端到端加密（e2ee-v1）。

目标：让 wx serve 可以安全部署在 Cloudflare Tunnel / 任意 HTTPS 代理之后，
中间层（Cloudflare Edge、CDN、ISP、反代）只能看到不透明密文，看不到任何
命令参数、群名、搜索词、聊天记录或错误候选人。

协议 e2ee-v1：
  - 客户端凭据：WX_KEY="wxk1.<kid>.<b64url_no_pad(32B_psk)>"
  - 密钥派生（HKDF-SHA256，RFC 5869 单块）：
      prk    = HMAC-SHA256(key=salt_16B, msg=psk_32B)
      k_req  = HMAC-SHA256(key=prk, msg=b"wx-e2ee-v1|req|"  + kid + b"\\x01")
      k_resp = HMAC-SHA256(key=prk, msg=b"wx-e2ee-v1|resp|" + kid + b"\\x01")
  - AEAD：ChaCha20-Poly1305（RFC 8439，12B nonce，16B tag）
      优先使用 cryptography -> pycryptodome -> 内置纯 Python RFC 8439 兜底
  - AAD 绑定：
      req : b"wx-e2ee-v1|req|<kid>|<req_id>|<ts>"
      resp: b"wx-e2ee-v1|resp|<kid>|<req_id>|<resp_ts>"
  - 防重放：校验 |now - ts| <= MAX_SKEW（默认 60s）+ 内存滑动窗口去重 (kid, req_id)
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
import threading
import time
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = 1
KEY_PREFIX = "wxk1"
DEFAULT_MAX_SKEW = 60
KID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class E2EEError(Exception):
    """端到端加密/解密/鉴权失败。"""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# ── Base64url helpers ───────────────────────────────────────────────────────

def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise E2EEError("BAD_ENVELOPE", "空的 base64url 字段")
    pad = "=" * ((4 - len(text) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(text + pad)
    except Exception as exc:
        raise E2EEError("BAD_ENVELOPE", f"base64url 解码失败：{exc}") from None


# ── Pure-Python RFC 8439 ChaCha20-Poly1305 (fallback) ───────────────────────

def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(x: list[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = [
        0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
        *struct.unpack("<8I", key),
        counter & 0xFFFFFFFF,
        *struct.unpack("<3I", nonce),
    ]
    working = list(state)
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    out = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    mv = memoryview(data)
    pos = 0
    total = len(data)
    while pos < total:
        block = _chacha20_block(key, counter, nonce)
        counter = (counter + 1) & 0xFFFFFFFF
        chunk = mv[pos:pos + 64]
        n = len(chunk)
        for i in range(n):
            out[pos + i] = chunk[i] ^ block[i]
        pos += n
    return bytes(out)


def _poly1305_mac(otk: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(otk[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(otk[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _poly1305_input(aad: bytes, ciphertext: bytes) -> bytes:
    pad_aad = b"\x00" * ((16 - len(aad) % 16) % 16)
    pad_ct = b"\x00" * ((16 - len(ciphertext) % 16) % 16)
    return aad + pad_aad + ciphertext + pad_ct + struct.pack("<QQ", len(aad), len(ciphertext))


def py_aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise E2EEError("BAD_KEY", "ChaCha20-Poly1305 需要 32B 密钥与 12B nonce")
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    tag = _poly1305_mac(otk, _poly1305_input(aad, ct))
    return ct + tag


def py_aead_decrypt(key: bytes, nonce: bytes, ct_and_tag: bytes, aad: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12 or len(ct_and_tag) < 16:
        raise E2EEError("AUTH_FAILED", "密文或参数长度无效")
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    otk = _chacha20_block(key, 0, nonce)[:32]
    expected = _poly1305_mac(otk, _poly1305_input(aad, ct))
    if not hmac.compare_digest(tag, expected):
        raise E2EEError("AUTH_FAILED", "AEAD 认证校验失败")
    return _chacha20_xor(key, 1, nonce, ct)


# ── Backend selection: cryptography -> pycryptodome -> pure-python ──────────

def _detect_backend() -> str:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # noqa: F401
        return "cryptography"
    except Exception:
        pass
    try:
        from Crypto.Cipher import ChaCha20_Poly1305  # noqa: F401
        return "pycryptodome"
    except Exception:
        pass
    return "pure-python"


CRYPTO_BACKEND = _detect_backend()


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes,
                 backend: str | None = None) -> bytes:
    use = backend or CRYPTO_BACKEND
    if use == "cryptography":
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    if use == "pycryptodome":
        from Crypto.Cipher import ChaCha20_Poly1305
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        cipher.update(aad)
        ct, tag = cipher.encrypt_and_digest(plaintext)
        return ct + tag
    return py_aead_encrypt(key, nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ct_and_tag: bytes, aad: bytes,
                 backend: str | None = None) -> bytes:
    if len(ct_and_tag) < 16:
        raise E2EEError("AUTH_FAILED", "密文长度不足")
    use = backend or CRYPTO_BACKEND
    if use == "cryptography":
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        try:
            return ChaCha20Poly1305(key).decrypt(nonce, ct_and_tag, aad)
        except Exception:
            raise E2EEError("AUTH_FAILED", "AEAD 认证校验失败") from None
    if use == "pycryptodome":
        from Crypto.Cipher import ChaCha20_Poly1305
        try:
            cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
            cipher.update(aad)
            return cipher.decrypt_and_verify(ct_and_tag[:-16], ct_and_tag[-16:])
        except Exception:
            raise E2EEError("AUTH_FAILED", "AEAD 认证校验失败") from None
    return py_aead_decrypt(key, nonce, ct_and_tag, aad)


# ── HKDF-SHA256 & Key Parsing ───────────────────────────────────────────────

def derive_subkey(psk: bytes, salt: bytes, direction: str, kid: str) -> bytes:
    prk = hmac.new(salt, psk, hashlib.sha256).digest()
    info = f"wx-e2ee-v{PROTOCOL_VERSION}|{direction}|{kid}".encode("utf-8") + b"\x01"
    return hmac.new(prk, info, hashlib.sha256).digest()


def make_aad(direction: str, kid: str, req_id: str, ts: int) -> bytes:
    return f"wx-e2ee-v{PROTOCOL_VERSION}|{direction}|{kid}|{req_id}|{ts}".encode("utf-8")


def format_client_key(kid: str, psk: bytes) -> str:
    if not KID_RE.match(kid):
        raise ValueError(f"非法的设备名/kid：{kid}（仅允许字母/数字/._-，最长 64）")
    if len(psk) != 32:
        raise ValueError("PSK 必须为 32 字节")
    return f"{KEY_PREFIX}.{kid}.{b64u_encode(psk)}"


def parse_client_key(key_str: str) -> tuple[str, bytes]:
    parts = (key_str or "").strip().split(".")
    if len(parts) != 3 or parts[0] != KEY_PREFIX:
        raise E2EEError("BAD_KEY", "WX_KEY 格式错误，期望 wxk1.<kid>.<base64url>")
    kid = parts[1]
    if not KID_RE.match(kid):
        raise E2EEError("BAD_KEY", f"非法 kid：{kid}")
    psk = b64u_decode(parts[2])
    if len(psk) != 32:
        raise E2EEError("BAD_KEY", f"密钥长度应为 32 字节，实际 {len(psk)}")
    return kid, psk


# ── High-level seal / open for Request & Response ───────────────────────────

def seal_request(kid: str, psk: bytes, payload: dict[str, Any],
                 *, ts: int | None = None, req_id: str | None = None,
                 backend: str | None = None) -> tuple[dict[str, Any], bytes, str]:
    """加密客户端请求，返回 (wire_envelope, salt_bytes, req_id)。"""
    now = int(time.time()) if ts is None else int(ts)
    rid = req_id or secrets.token_hex(16)
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    k_req = derive_subkey(psk, salt, "req", kid)
    aad = make_aad("req", kid, rid, now)
    pt = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = aead_encrypt(k_req, nonce, pt, aad, backend=backend)
    envelope = {
        "v": PROTOCOL_VERSION,
        "kid": kid,
        "ts": now,
        "req_id": rid,
        "salt": b64u_encode(salt),
        "nonce": b64u_encode(nonce),
        "ct": b64u_encode(ct),
    }
    return envelope, salt, rid


def open_request(envelope: dict[str, Any], psk: bytes,
                 *, max_skew: int = DEFAULT_MAX_SKEW,
                 now: float | None = None,
                 backend: str | None = None) -> tuple[dict[str, Any], bytes, str, str]:
    """服务端解封请求，返回 (plaintext_dict, salt_bytes, req_id, kid)。"""
    if not isinstance(envelope, dict) or envelope.get("v") != PROTOCOL_VERSION:
        raise E2EEError("BAD_ENVELOPE", "不支持的加密信封版本")
    kid = envelope.get("kid")
    rid = envelope.get("req_id")
    ts = envelope.get("ts")
    if not isinstance(kid, str) or not KID_RE.match(kid):
        raise E2EEError("BAD_ENVELOPE", "缺少合法 kid")
    if not isinstance(rid, str) or not (8 <= len(rid) <= 128):
        raise E2EEError("BAD_ENVELOPE", "缺少合法 req_id")
    if not isinstance(ts, int) or isinstance(ts, bool):
        raise E2EEError("BAD_ENVELOPE", "缺少合法时间戳 ts")
    cur = time.time() if now is None else now
    if max_skew > 0 and abs(cur - ts) > max_skew:
        raise E2EEError("CLOCK_SKEW", f"请求时间戳偏差过大（允许 ±{max_skew}s）")

    salt = b64u_decode(envelope.get("salt", ""))
    nonce = b64u_decode(envelope.get("nonce", ""))
    ct = b64u_decode(envelope.get("ct", ""))
    if len(salt) != 16 or len(nonce) != 12:
        raise E2EEError("BAD_ENVELOPE", "salt 或 nonce 长度非法")

    k_req = derive_subkey(psk, salt, "req", kid)
    aad = make_aad("req", kid, rid, ts)
    pt = aead_decrypt(k_req, nonce, ct, aad, backend=backend)
    try:
        data = json.loads(pt.decode("utf-8"))
    except Exception as exc:
        raise E2EEError("BAD_ENVELOPE", f"明文 JSON 解析失败：{exc}") from None
    if not isinstance(data, dict):
        raise E2EEError("BAD_ENVELOPE", "明文必须是 JSON 对象")
    return data, salt, rid, kid


def seal_response(kid: str, psk: bytes, salt: bytes, req_id: str,
                  payload: dict[str, Any], *, ts: int | None = None,
                  backend: str | None = None) -> dict[str, Any]:
    """服务端加密响应，使用与本次请求绑定的 salt 与 req_id，方向为 resp。"""
    now = int(time.time()) if ts is None else int(ts)
    nonce = secrets.token_bytes(12)
    k_resp = derive_subkey(psk, salt, "resp", kid)
    aad = make_aad("resp", kid, req_id, now)
    pt = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = aead_encrypt(k_resp, nonce, pt, aad, backend=backend)
    return {
        "v": PROTOCOL_VERSION,
        "kid": kid,
        "ts": now,
        "req_id": req_id,
        "nonce": b64u_encode(nonce),
        "ct": b64u_encode(ct),
    }


def open_response(envelope: dict[str, Any], kid: str, psk: bytes,
                  salt: bytes, expected_req_id: str,
                  *, max_skew: int = DEFAULT_MAX_SKEW,
                  now: float | None = None,
                  backend: str | None = None) -> dict[str, Any]:
    """客户端解封响应并校验 req_id / kid / AEAD 标签。"""
    if not isinstance(envelope, dict) or envelope.get("v") != PROTOCOL_VERSION:
        raise E2EEError("BAD_ENVELOPE", "服务端返回了不支持的加密信封版本")
    if envelope.get("kid") != kid or envelope.get("req_id") != expected_req_id:
        raise E2EEError("AUTH_FAILED", "响应 kid 或 req_id 与请求不匹配")
    ts = envelope.get("ts")
    if not isinstance(ts, int) or isinstance(ts, bool):
        raise E2EEError("BAD_ENVELOPE", "响应缺少合法时间戳")
    cur = time.time() if now is None else now
    if max_skew > 0 and abs(cur - ts) > max_skew:
        raise E2EEError("CLOCK_SKEW", f"响应时间戳偏差过大（允许 ±{max_skew}s）")
    nonce = b64u_decode(envelope.get("nonce", ""))
    ct = b64u_decode(envelope.get("ct", ""))
    if len(nonce) != 12:
        raise E2EEError("BAD_ENVELOPE", "响应 nonce 长度非法")
    k_resp = derive_subkey(psk, salt, "resp", kid)
    aad = make_aad("resp", kid, expected_req_id, ts)
    pt = aead_decrypt(k_resp, nonce, ct, aad, backend=backend)
    try:
        data = json.loads(pt.decode("utf-8"))
    except Exception as exc:
        raise E2EEError("BAD_ENVELOPE", f"响应明文 JSON 解析失败：{exc}") from None
    if not isinstance(data, dict):
        raise E2EEError("BAD_ENVELOPE", "响应明文必须是 JSON 对象")
    return data


# ── Replay Cache & Multi-Device KeyStore (with mtime hot-reload) ────────────

class ReplayCache:
    """线程安全的滑动窗口防重放缓存。"""

    def __init__(self, ttl: int = DEFAULT_MAX_SKEW * 2, max_entries: int = 10000):
        self.ttl = ttl
        self.max_entries = max_entries
        self._seen: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()

    def check_and_record(self, kid: str, req_id: str, now: float | None = None) -> bool:
        """首次见到返回 True；窗口内重复返回 False。"""
        cur = time.time() if now is None else now
        key = (kid, req_id)
        with self._lock:
            if len(self._seen) >= self.max_entries or len(self._seen) % 128 == 0:
                expired = [k for k, exp in self._seen.items() if exp <= cur]
                for k in expired:
                    del self._seen[k]
            if key in self._seen and self._seen[key] > cur:
                return False
            self._seen[key] = cur + self.ttl
            return True


class KeyStore:
    """宿主机多设备 E2EE 密钥仓库（600 权限，支持运行中 mtime 热加载）。"""

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._mtime_ns: int = -1
        self._keys: dict[str, dict[str, Any]] = {}

    def _ensure_dir(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass

    def _reload_if_changed(self) -> None:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            self._keys = {}
            self._mtime_ns = -1
            return
        if st.st_mtime_ns == self._mtime_ns:
            return
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self._keys = dict(raw.get("keys") or {})
        self._mtime_ns = st.st_mtime_ns

    def _save(self, keys: dict[str, dict[str, Any]]) -> None:
        self._ensure_dir()
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps({"version": PROTOCOL_VERSION, "keys": keys},
                                  ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)
        os.chmod(self.path, 0o600)
        self._keys = keys
        self._mtime_ns = self.path.stat().st_mtime_ns

    def get_active_key(self, kid: str) -> tuple[bytes, dict[str, Any]] | None:
        with self._lock:
            self._reload_if_changed()
            rec = self._keys.get(kid)
            if not rec or rec.get("revoked"):
                return None
            try:
                psk = b64u_decode(rec["secret"])
            except E2EEError:
                return None
            if len(psk) != 32:
                return None
            return psk, dict(rec)

    def create_key(self, kid: str, *, allow_write: bool = False,
                   overwrite: bool = False) -> tuple[str, dict[str, Any]]:
        if not KID_RE.match(kid):
            raise ValueError(f"非法设备名/kid：{kid}（仅允许字母/数字/._-，最长 64）")
        with self._lock:
            self._reload_if_changed()
            if kid in self._keys and not self._keys[kid].get("revoked") and not overwrite:
                raise FileExistsError(f"设备密钥已存在：{kid}（如需轮换请先吊销或换名）")
            psk = secrets.token_bytes(32)
            rec = {
                "secret": b64u_encode(psk),
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "allow_write": bool(allow_write),
                "revoked": False,
            }
            keys = dict(self._keys)
            keys[kid] = rec
            self._save(keys)
            return format_client_key(kid, psk), {
                "kid": kid,
                "created_at": rec["created_at"],
                "allow_write": rec["allow_write"],
                "revoked": False,
            }

    def revoke_key(self, kid: str) -> bool:
        with self._lock:
            self._reload_if_changed()
            rec = self._keys.get(kid)
            if not rec:
                return False
            keys = dict(self._keys)
            updated = dict(rec)
            updated["revoked"] = True
            updated["revoked_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            keys[kid] = updated
            self._save(keys)
            return True

    def list_keys(self) -> list[dict[str, Any]]:
        """只返回元数据，绝不返回明文 secret。"""
        with self._lock:
            self._reload_if_changed()
            out = []
            for kid in sorted(self._keys):
                rec = self._keys[kid]
                item = {
                    "kid": kid,
                    "created_at": rec.get("created_at", ""),
                    "allow_write": bool(rec.get("allow_write", False)),
                    "revoked": bool(rec.get("revoked", False)),
                }
                if rec.get("revoked_at"):
                    item["revoked_at"] = rec["revoked_at"]
                out.append(item)
            return out

    def active_count(self) -> int:
        return sum(1 for item in self.list_keys() if not item["revoked"])
