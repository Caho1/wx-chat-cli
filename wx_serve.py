#!/usr/bin/env python3
"""wx serve — 通过 Tailscale 或 Cloudflare Tunnel 把 `wx` 暴露给其他设备的 Agent（只读优先）。

协议（全部 JSON）：
  POST /v1/sealed                → 应用层端到端加密（e2ee-v1，推荐，Cloudflare/代理零明文）
  GET  /v1/health                → 存活检查（--require-e2ee 时只返回最小协议信息，不泄漏本地路径）
  GET  /v1/describe              → 等价 `wx describe`（--require-e2ee 时拒绝）
  POST /v1/exec  {"argv": [...]} → 明文 Bearer 模式（--require-e2ee 时拒绝）

安全默认：
  - 只绑定 Tailscale IPv4 或 127.0.0.1；拒绝 0.0.0.0，除非显式 WX_ALLOW_LAN=1
  - macOS sandbox-exec 内核级隔离：禁止读 wechat-keys.json 与微信加密容器，物理上无法解密
  - 应用层 E2EE（e2ee-v1）：按设备独立密钥（e2ee-keys.json，600 权限，支持热加载与即时吊销）
  - 只读白名单；写命令（export 落盘 / digest / voice）需要 --allow-write（refresh 永远禁止）
  - 审计日志只记命令名、设备 kid 与耗时，不记消息内容与搜索关键词
"""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import wx_e2ee

CONFIG_DIR = Path("~/.config/wechat-local-vault").expanduser()
TOKEN_FILE = CONFIG_DIR / "serve-token"
E2EE_KEYS_FILE = CONFIG_DIR / "e2ee-keys.json"
CF_CONFIG_FILE = CONFIG_DIR / "cloudflare.json"
CF_TOKEN_FILE = CONFIG_DIR / "cloudflared-token"
CF_YML_FILE = CONFIG_DIR / "cloudflared.yml"
AUDIT_FILE = CONFIG_DIR / "serve-audit.log"
PROFILE_FILE = CONFIG_DIR / "reader.sb"
SERVICE_LABEL = "com.wxchatcli.serve"
SERVICE_PLIST = Path("~/Library/LaunchAgents/com.wxchatcli.serve.plist").expanduser()
TUNNEL_LABEL = "com.wxchatcli.cloudflared"
TUNNEL_PLIST = Path("~/Library/LaunchAgents/com.wxchatcli.cloudflared.plist").expanduser()
SERVICE_LOG_DIR = Path("~/Library/Logs").expanduser()
TUNNEL_OUT_LOG = SERVICE_LOG_DIR / "wx-cloudflared.out.log"
TUNNEL_ERR_LOG = SERVICE_LOG_DIR / "wx-cloudflared.err.log"
SANDBOX_EXEC = "/usr/bin/sandbox-exec"
MAX_BODY = 2 << 20          # 2 MB 请求体（兼容 base64 加密信封）
MAX_RESPONSE = 16 << 20     # 16 MB 明文响应上限
MAX_WIRE_RESPONSE = 24 << 20  # 24 MB 加密后响应上限（base64 约 1.33x）
LIMIT_KEYS = {"--limit", "--limit-per-chat", "--duration-minute", "--before", "--after", "--context"}
SCAN_LIMIT_KEYS = {"--per-slice", "--max-scan"}

READ_ONLY = {"doctor", "describe", "chats", "find", "history", "context", "search", "stats",
             "pull", "calls", "moments", "favorites", "scan", "key", "security"}
WRITE = {"refresh", "index", "export", "digest", "voice"}
TRY_CF_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")


def ensure_token() -> tuple[str, bool]:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(CONFIG_DIR, 0o700)
    except OSError:
        pass
    if TOKEN_FILE.exists():
        token = TOKEN_FILE.read_text().strip()
        if token:
            return token, False
    token = secrets.token_urlsafe(32)
    TOKEN_FILE.write_text(token + "\n")
    os.chmod(TOKEN_FILE, 0o600)
    return token, True


def get_keystore() -> wx_e2ee.KeyStore:
    return wx_e2ee.KeyStore(E2EE_KEYS_FILE)


def tailscale_ipv4() -> str | None:
    try:
        out = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True, timeout=10)
        ip = out.stdout.strip().splitlines()[0].strip() if out.stdout.strip() else ""
        return ip or None
    except Exception:
        return None


_WHO_CACHE: dict[str, tuple[float, str]] = {}
_WHO_TTL = 60.0


def tailscale_whoami(host: str) -> str:
    """反查对端主机名；带 60s 缓存，避免每个请求都 spawn 一次 tailscale。"""
    if host in ("127.0.0.1", "::1", "localhost"):
        return "localhost"
    now = time.time()
    cached = _WHO_CACHE.get(host)
    if cached and now - cached[0] < _WHO_TTL:
        return cached[1]
    name = _tailscale_lookup(host)
    _WHO_CACHE[host] = (now, name)
    return name


def _tailscale_lookup(host: str) -> str:
    try:
        out = subprocess.run(["tailscale", "status", "--json"], capture_output=True, text=True, timeout=10)
        data = json.loads(out.stdout or "{}")
        for peer in (data.get("Peer") or {}).values():
            for ip in peer.get("TailscaleIPs") or []:
                if ip == host:
                    return peer.get("HostName") or peer.get("DNSName", "").split(".")[0] or ""
    except Exception:
        pass
    return ""


def build_reader_profile() -> tuple[Path, list[str]]:
    """生成 reader 沙箱 profile：禁读密钥与加密源库，因此**物理上无法解密**。"""
    config = {}
    try:
        config = json.loads(Path("~/.config/wechat-local-vault.json").expanduser().read_text())
    except Exception:
        pass
    db_base = config.get("db_base_path") or ""
    container = ""
    if db_base:
        idx = db_base.find("/Library/Containers/")
        if idx > 0:
            container = db_base[:idx] + "/Library/Containers/com.tencent.xinWeChat"
    if not container:
        container = str(Path("~/Library/Containers/com.tencent.xinWeChat").expanduser())

    deny_paths = [
        str(Path("~/.config/wechat-keys.json").expanduser()),
        container,
        str(Path("~/Desktop/WeChat.app").expanduser()),
    ]
    lines = ["(version 1)", "(allow default)"]
    for path in deny_paths:
        lines.append("(deny file-read*")
        lines.append(f'  (subpath "{path}"))')
    profile = "\n".join(lines) + "\n"

    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    PROFILE_FILE.write_text(profile)
    os.chmod(PROFILE_FILE, 0o600)
    return PROFILE_FILE, deny_paths


def maybe_reexec_in_sandbox(enabled: bool) -> None:
    """若启用沙箱且当前不在沙箱内，则用 sandbox-exec 重启自己。"""
    if not enabled or os.environ.get("WX_SANDBOXED"):
        return
    if not Path(SANDBOX_EXEC).exists():
        print(json.dumps({
            "ok": False, "command": "serve",
            "error": {"code": "SANDBOX_UNAVAILABLE",
                      "message": f"找不到 {SANDBOX_EXEC}，拒绝以无沙箱方式对外提供数据",
                      "hints": ["确认系统有 /usr/bin/sandbox-exec",
                                "确需无沙箱运行请加 --no-sandbox（不推荐）"]},
        }, ensure_ascii=False, indent=2), file=sys.stderr)
        raise SystemExit(6)

    profile, deny_paths = build_reader_profile()
    argv = [SANDBOX_EXEC, "-f", str(profile), sys.executable, *sys.argv]
    env = dict(os.environ, WX_SANDBOXED="1", WX_READER="1")
    print(json.dumps({
        "ok": True, "command": "serve",
        "data": {"sandbox": "enabled", "profile": str(profile),
                 "denied_read": deny_paths,
                 "note": "密钥与加密源库对服务进程不可读，解密在结构上不可能"},
    }, ensure_ascii=False, indent=2), file=sys.stderr, flush=True)
    os.execve(SANDBOX_EXEC, argv, env)


def start_quick_tunnel(port: int, protocol: str = "http2",
                       wait_seconds: float = 25.0) -> tuple[subprocess.Popen, str]:
    """启动 cloudflared 临时隧道（TryCloudflare），解析分配的 https://*.trycloudflare.com 地址。"""
    cf = shutil.which("cloudflared")
    if not cf:
        raise RuntimeError("找不到 cloudflared，请先安装：brew install cloudflared")
    cmd = [cf, "tunnel", "--url", f"http://127.0.0.1:{port}", "--no-autoupdate"]
    if protocol and protocol != "auto":
        cmd += ["--protocol", protocol]
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
    )
    found: dict[str, str] = {}
    tail: list[str] = []
    ready = threading.Event()

    def _drain(stream):
        try:
            for line in stream:
                s = line.strip()
                if s:
                    tail.append(s)
                    if len(tail) > 20:
                        del tail[:-20]
                    m = TRY_CF_RE.search(s)
                    if m and "url" not in found:
                        found["url"] = m.group(0)
                        ready.set()
        except Exception:
            pass
        finally:
            ready.set()

    for stream in (proc.stderr, proc.stdout):
        if stream is not None:
            threading.Thread(target=_drain, args=(stream,), daemon=True).start()

    ready.wait(timeout=wait_seconds)
    if "url" not in found:
        proc.terminate()
        raise RuntimeError(
            "cloudflared 未能在超时内建立隧道：" + (" | ".join(tail[-4:]) or "无输出")
        )
    return proc, found["url"]


class Handler(BaseHTTPRequestHandler):
    server_version = "wx-serve"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # 静音默认访问日志，用审计日志
        pass

    def _send(self, code: int, payload: dict, *, max_bytes: int = MAX_RESPONSE):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if len(body) > max_bytes:
            body = json.dumps({
                "ok": False, "command": "serve",
                "error": {"code": "RESPONSE_TOO_LARGE",
                          "message": f"响应 {len(body)} 字节超过上限 {max_bytes}",
                          "hints": ["缩小 --limit", "缩短时间窗"]},
            }, ensure_ascii=False).encode("utf-8")
            code = 413
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if code >= 400:
            # 提前拒绝 POST（如 401/403）时未消费请求体，必须关闭连接，
            # 否则 cloudflared/反代的 HTTP/1.1 keep-alive 连接池会把残留 body 拼到下一条请求行前。
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def _audit(self, command: str, argv: list[str], code: int, ms: int,
               *, kid: str = "", e2ee: bool = False):
        try:
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            peer = self.client_address[0]
            who = tailscale_whoami(peer) or "-"
            entry = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "peer": peer, "peer_name": who,
                "command": command, "argc": len(argv),
                "exit": code, "ms": ms, "e2ee": e2ee,
            }
            if kid:
                entry["kid"] = kid
            with AUDIT_FILE.open("a") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            os.chmod(AUDIT_FILE, 0o600)
        except Exception:
            pass

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        token = header[7:].strip() if header.lower().startswith("bearer ") else ""
        if not token:
            token = (self.headers.get("X-WX-Token") or "").strip()
        return bool(token) and hmac.compare_digest(token, self.server.token)  # type: ignore[attr-defined]

    def _deny(self, code: str, message: str, hints: list[str] | None = None, status: int = 401):
        self._send(status, {"ok": False, "command": "serve",
                            "error": {"code": code, "message": message, "hints": hints or []}})

    def _read_json_body(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            self._deny("BAD_REQUEST", f"请求体为空或超过 {MAX_BODY} 字节", status=400)
            return None
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception as exc:
            self._deny("BAD_REQUEST", f"JSON 解析失败：{exc}", status=400)
            return None
        if not isinstance(payload, dict):
            self._deny("BAD_REQUEST", "请求体必须是 JSON 对象", status=400)
            return None
        return payload

    def _execute_argv(self, argv: object, started: float) -> tuple[int, int, dict, str]:
        """校验策略并执行一条 argv，返回 (http_status, exit_code, envelope, command)。"""
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            return 400, 2, {
                "ok": False, "command": "serve",
                "error": {"code": "BAD_REQUEST",
                          "message": '需要 {"argv": ["history", "<chat>", ...]}',
                          "hints": []},
            }, "argv"

        command = next((a for a in argv if not a.startswith("-")), "argv")
        inline_export = command == "export" and "--inline" in argv
        readonly_index = command == "index" and "--build" not in argv and "--rebuild" not in argv
        if (command not in READ_ONLY and not inline_export and not readonly_index
                and not getattr(self.server, "allow_write", False)):
            return 403, 9, {
                "ok": False, "command": "serve",
                "error": {"code": "WRITE_FORBIDDEN",
                          "message": f"服务端为只读模式，不允许 {command}",
                          "hints": ["只读模式允许 wx export --inline（不写文件）",
                                    "需要落盘能力时在本机启动：wx serve --allow-write"]},
            }, command

        try:
            clamped = self._clamp(argv)
        except PermissionError as exc:
            return 403, 9, {
                "ok": False, "command": "serve",
                "error": {"code": "CONFIRM_REQUIRED",
                          "message": f"{exc.args[0]} 需要在本机人工确认，远程不可触发",
                          "hints": ["在本机跑该命令", "或改用只读等价命令（如 wx key 不带 --capture）"]},
            }, command

        acquired = self.server.slots.acquire(timeout=1.0)  # type: ignore[attr-defined]
        if not acquired:
            return 503, 10, {
                "ok": False, "command": "serve",
                "error": {"code": "BUSY", "message": "服务端并发已满，稍后重试",
                          "hints": [f"当前上限 {getattr(self.server, 'max_workers', 0)}"]},
            }, command
        try:
            code, envelope = self._run_subprocess(clamped, started)
        finally:
            self.server.slots.release()  # type: ignore[attr-defined]
        return 200, code, envelope, command

    # ---- 路由

    def do_GET(self):
        started = time.time()
        path = self.path.split("?", 1)[0]
        require_e2ee = bool(getattr(self.server, "require_e2ee", False))

        if require_e2ee:
            if path in ("/v1/health", "/health", "/"):
                # 强制 E2EE 模式下只返回最小存活状态，不泄漏本机 vault 路径与命令清单
                self._send(200, {
                    "ok": True, "command": "health",
                    "data": {"protocol": "e2ee-v1", "e2ee_required": True},
                    "meta": {"took_ms": int((time.time() - started) * 1000)},
                })
                return
            self._deny("E2EE_REQUIRED",
                       "服务端已开启强制端到端加密，拒绝明文 GET 接口",
                       ["请使用 POST /v1/sealed（wxc 设置 WX_KEY 后自动启用）"],
                       status=403)
            self._audit("GET " + path, [], 403, 0)
            return

        if not self._authorized():
            self._deny("UNAUTHORIZED", "缺少或错误的 token",
                       ["请求头加 Authorization: Bearer <token>", "在本机跑 wx serve --token-show 查看"])
            self._audit("GET " + path, [], 401, 0)
            return

        if path in ("/v1/health", "/health", "/"):
            import wx
            decrypted, vault = wx.vault_paths()
            keystore: wx_e2ee.KeyStore = getattr(self.server, "keystore", get_keystore())
            payload = {
                "ok": True, "command": "health",
                "data": {
                    "version": wx.VERSION,
                    "vault": str(decrypted),
                    "decrypted_at": wx.decrypted_at(vault),
                    "vault_age_minutes": wx.base_meta(started).get("vault_age_minutes"),
                    "wechat_running": wx.wechat_running(),
                    "read_only": not getattr(self.server, "allow_write", False),
                    "e2ee_enabled": keystore.active_count() > 0,
                    "e2ee_required": False,
                    "max_limit": getattr(self.server, "max_limit", 2000),
                    "max_workers": getattr(self.server, "max_workers", 4),
                    "commands": sorted(READ_ONLY | (WRITE if getattr(self.server, "allow_write", False) else set())),
                },
                "meta": {"took_ms": int((time.time() - started) * 1000)},
            }
            self._send(200, payload)
            self._audit("health", [], 200, int((time.time() - started) * 1000))
            return
        if path in ("/v1/describe", "/describe"):
            import wx
            code, env, _ = wx.execute(["describe"])
            self._send(200 if code == 0 else 500, env)
            self._audit("describe", [], code, int((time.time() - started) * 1000))
            return
        self._send(404, {"ok": False, "command": "serve",
                         "error": {"code": "NOT_FOUND", "message": f"未知路径 {path}",
                                   "hints": ["可用：POST /v1/sealed, GET /v1/health, GET /v1/describe, POST /v1/exec"]}})

    def do_POST(self):
        started = time.time()
        path = self.path.split("?", 1)[0]

        if path in ("/v1/sealed", "/sealed"):
            self._handle_sealed(started)
            return

        if path not in ("/v1/exec", "/exec"):
            self._send(404, {"ok": False, "command": "serve",
                             "error": {"code": "NOT_FOUND", "message": f"未知路径 {path}"}})
            return

        if getattr(self.server, "require_e2ee", False):
            self._deny("E2EE_REQUIRED",
                       "服务端已开启强制端到端加密，拒绝明文 /v1/exec",
                       ["客户端请设置 WX_KEY（格式 wxk1.<kid>.<secret>），wxc 会自动走 POST /v1/sealed",
                        "在本机跑 wx serve --keygen <device> 生成设备密钥"],
                       status=403)
            self._audit("POST " + path, [], 403, 0)
            return

        if not self._authorized():
            self._deny("UNAUTHORIZED", "缺少或错误的 token",
                       ["请求头加 Authorization: Bearer <token>", "在本机跑 wx serve --token-show 查看"])
            self._audit("POST " + path, [], 401, 0)
            return

        payload = self._read_json_body()
        if payload is None:
            return
        http_status, code, envelope, command = self._execute_argv(payload.get("argv"), started)
        self._send(http_status, envelope)
        argv = payload.get("argv") if isinstance(payload.get("argv"), list) else []
        self._audit(command, argv, code, int((time.time() - started) * 1000))

    def _handle_sealed(self, started: float) -> None:
        envelope = self._read_json_body()
        if envelope is None:
            return
        kid = envelope.get("kid")
        if not isinstance(kid, str) or not wx_e2ee.KID_RE.match(kid):
            self._deny("UNAUTHORIZED", "端到端认证失败（缺少合法 kid）",
                       ["确认客户端设置了正确的 WX_KEY"], status=401)
            self._audit("sealed", [], 401, 0, e2ee=True)
            return

        keystore: wx_e2ee.KeyStore = self.server.keystore  # type: ignore[attr-defined]
        found = keystore.get_active_key(kid)
        if not found:
            self._deny("UNAUTHORIZED", "端到端认证失败（设备密钥不存在或已吊销）",
                       ["在本机跑 wx serve --keygen <device> 生成设备密钥"], status=401)
            self._audit("sealed", [], 401, 0, kid=kid, e2ee=True)
            return

        psk, _meta = found
        try:
            inner_req, salt, req_id, kid = wx_e2ee.open_request(envelope, psk)
        except wx_e2ee.E2EEError as exc:
            code = "CLOCK_SKEW" if exc.code == "CLOCK_SKEW" else "UNAUTHORIZED"
            hints = ["检查客户端与宿主机系统时间是否同步（允许 ±60s）"] if code == "CLOCK_SKEW" else [
                "确认客户端 WX_KEY 与宿主机一致，未损坏或被篡改"
            ]
            self._deny(code, f"端到端认证失败：{exc.message}", hints, status=401)
            self._audit("sealed", [], 401, 0, kid=kid, e2ee=True)
            return

        replay: wx_e2ee.ReplayCache = self.server.replay  # type: ignore[attr-defined]
        if not replay.check_and_record(kid, req_id):
            self._deny("REPLAY_REJECTED", "检测到重复请求（防重放拦截）",
                       ["重新发起请求即可"], status=401)
            self._audit("sealed", [], 401, 0, kid=kid, e2ee=True)
            return

        argv = inner_req.get("argv")
        _http_status, exit_code, resp_payload, command = self._execute_argv(argv, started)

        # 检查明文响应体积（若过大，仍把 RESPONSE_TOO_LARGE 错误加密后返回，不向中间层泄露细节）
        raw_plain = json.dumps({"exit_code": exit_code, "payload": resp_payload},
                               ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(raw_plain) > MAX_RESPONSE:
            resp_payload = {
                "ok": False, "command": command,
                "error": {"code": "RESPONSE_TOO_LARGE",
                          "message": f"响应 {len(raw_plain)} 字节超过上限 {MAX_RESPONSE}",
                          "hints": ["缩小 --limit", "缩短时间窗", "或加 --brief"]},
            }
            exit_code = 1

        sealed_resp = wx_e2ee.seal_response(
            kid, psk, salt, req_id,
            {"exit_code": exit_code, "payload": resp_payload},
        )
        self._send(200, sealed_resp, max_bytes=MAX_WIRE_RESPONSE)
        arg_list = argv if isinstance(argv, list) else []
        self._audit(command, arg_list, exit_code, int((time.time() - started) * 1000),
                    kid=kid, e2ee=True)

    def _run_subprocess(self, argv: list[str], started: float) -> tuple[int, dict]:
        import wx as wxmod
        script = Path(wxmod.__file__).resolve()
        # 子进程必须只走本地执行：清掉所有远程变量，否则会转发给自己
        strip_env = {
            "WX_REMOTE", "WX_TOKEN", "WX_TOKEN_FILE", "WX_KEY", "WX_KEY_FILE",
            "WX_TIMEOUT", "WX_CF_CLIENT_ID", "WX_CF_CLIENT_SECRET",
            "CF_ACCESS_CLIENT_ID", "CF_ACCESS_CLIENT_SECRET",
        }
        env = {k: v for k, v in os.environ.items() if k not in strip_env}
        env["WX_READER"] = "1"
        try:
            proc = subprocess.run(
                [sys.executable, str(script), *argv, "--format", "json", "--compact"],
                capture_output=True, text=True, env=env,
                timeout=getattr(self.server, "timeout", 300),
            )
        except subprocess.TimeoutExpired:
            return 504, {"ok": False, "command": argv[0],
                         "error": {"code": "TIMEOUT",
                                   "message": f"超过 {getattr(self.server, 'timeout', 300)}s",
                                   "hints": ["缩小时间窗", "降低 --limit"]}}
        for stream in (proc.stdout, proc.stderr):
            raw = (stream or "").strip()
            if not raw:
                continue
            try:
                payload = json.loads(raw)
                if isinstance(payload, dict) and "ok" in payload:
                    return proc.returncode, payload
            except json.JSONDecodeError:
                continue
        err = ((proc.stderr or "") + (proc.stdout or "")).strip().splitlines()[-6:]
        return 500, {"ok": False, "command": argv[0],
                     "error": {"code": "INTERNAL", "message": "子进程输出不是 JSON",
                               "detail": err,
                               "hints": ["本机直接跑同一条命令复现"]}}

    # ---- 参数收敛

    def _clamp(self, argv: list[str]) -> list[str]:
        """把 --limit 类参数压到服务端上限，并禁用危险开关。"""
        cap = getattr(self.server, "max_limit", 2000)
        out: list[str] = []
        i = 0
        while i < len(argv):
            a = argv[i]
            if a in LIMIT_KEYS and i + 1 < len(argv):
                try:
                    value = min(int(argv[i + 1]), cap)
                except ValueError:
                    out.append(a)
                    i += 1
                    continue
                out.extend([a, str(value)])
                i += 2
                continue
            if a in SCAN_LIMIT_KEYS and i + 1 < len(argv):
                try:
                    value = min(int(argv[i + 1]), max(cap, 300000))
                except ValueError:
                    out.append(a)
                    i += 1
                    continue
                out.extend([a, str(value)])
                i += 2
                continue
            if a == "--format":            # 输出格式由服务端统一为 JSON
                i += 2
                continue
            if a.startswith("--format="):
                i += 1
                continue
            if a in ("--compact",):
                i += 1
                continue
            if a in ("--yes", "--force", "--capture"):
                raise PermissionError(a)
            out.append(a)
            i += 1
        return out


def service_state() -> dict:
    """返回常驻服务的当前状态（不修改任何东西）。"""
    loaded = False
    detail = ""
    try:
        out = subprocess.run(["launchctl", "print", f"gui/{os.getuid()}/{SERVICE_LABEL}"],
                             capture_output=True, text=True, timeout=10)
        loaded = out.returncode == 0
        if loaded:
            for line in (out.stdout or "").splitlines():
                if "state = " in line or "pid = " in line:
                    detail += line.strip() + " "
    except Exception as exc:  # noqa: BLE001
        detail = str(exc)
    return {
        "label": SERVICE_LABEL,
        "plist": str(SERVICE_PLIST),
        "installed": SERVICE_PLIST.exists(),
        "loaded": loaded,
        "detail": detail.strip(),
        "logs": {"out": str(SERVICE_LOG_DIR / "wx-serve.out.log"),
                 "err": str(SERVICE_LOG_DIR / "wx-serve.err.log")},
    }


def _service_argv(port: int, allow_write: bool, max_limit: int, max_workers: int,
                  timeout: int, host: str | None, no_sandbox: bool,
                  require_e2ee: bool = False) -> list[str]:
    argv = [sys.executable, str(Path(__file__).resolve().parent / "wx.py"), "serve",
            "--port", str(port), "--max-limit", str(max_limit),
            "--max-workers", str(max_workers), "--timeout", str(timeout)]
    if host:
        argv += ["--host", host]
    if allow_write:
        argv.append("--allow-write")
    if no_sandbox:
        argv.append("--no-sandbox")
    if require_e2ee:
        argv.append("--require-e2ee")
    return argv


def install_service(port: int, allow_write: bool, max_limit: int, max_workers: int,
                    timeout: int, host: str | None, no_sandbox: bool,
                    require_e2ee: bool = False) -> dict:
    """写 LaunchAgent 并加载：开机自启、崩溃自动重启。"""
    import wx as wxmod

    argv = _service_argv(port, allow_write, max_limit, max_workers, timeout,
                         host, no_sandbox, require_e2ee=require_e2ee)
    env = {
        "PATH": "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(Path("~").expanduser()),
        "WX_SKILL_DIR": str(wxmod.SKILL_DIR),
        "WX_PYTHON": str(wxmod.VENV_PY),
    }
    env_xml = "\n".join(
        "    <key>%s</key>\n    <string>%s</string>" % (k, v) for k, v in env.items()
    )
    args_xml = "\n".join("    <string>%s</string>" % a for a in argv)
    out_log = SERVICE_LOG_DIR / "wx-serve.out.log"
    err_log = SERVICE_LOG_DIR / "wx-serve.err.log"
    plist = "\n".join([
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
        '<dict>',
        '  <key>Label</key>',
        '  <string>%s</string>' % SERVICE_LABEL,
        '  <key>ProgramArguments</key>',
        '  <array>',
        args_xml,
        '  </array>',
        '  <key>EnvironmentVariables</key>',
        '  <dict>',
        env_xml,
        '  </dict>',
        '  <key>RunAtLoad</key>',
        '  <true/>',
        '  <key>KeepAlive</key>',
        '  <true/>',
        '  <key>ThrottleInterval</key>',
        '  <integer>10</integer>',
        '  <key>ProcessType</key>',
        '  <string>Background</string>',
        '  <key>StandardOutPath</key>',
        '  <string>%s</string>' % out_log,
        '  <key>StandardErrorPath</key>',
        '  <string>%s</string>' % err_log,
        '</dict>',
        '</plist>',
        '',
    ])
    SERVICE_PLIST.parent.mkdir(parents=True, exist_ok=True)
    SERVICE_LOG_DIR.mkdir(parents=True, exist_ok=True)
    SERVICE_PLIST.write_text(plist)
    os.chmod(SERVICE_PLIST, 0o600)

    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{SERVICE_LABEL}"],
                   capture_output=True, text=True)
    proc = subprocess.run(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(SERVICE_PLIST)],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        proc = subprocess.run(["launchctl", "load", "-w", str(SERVICE_PLIST)],
                              capture_output=True, text=True)
    return {
        "installed": SERVICE_PLIST.exists(),
        "loaded": proc.returncode == 0,
        "plist": str(SERVICE_PLIST),
        "program": argv,
        "require_e2ee": require_e2ee,
        "logs": {"out": str(out_log), "err": str(err_log)},
        "error": (proc.stderr or "").strip()[:300],
        "next": "lsof -nP -iTCP:%d -sTCP:LISTEN" % port,
    }


def uninstall_service() -> dict:
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{SERVICE_LABEL}"],
                   capture_output=True, text=True)
    subprocess.run(["launchctl", "unload", "-w", str(SERVICE_PLIST)],
                   capture_output=True, text=True)
    removed = False
    if SERVICE_PLIST.exists():
        SERVICE_PLIST.unlink()
        removed = True
    return {"removed": removed, "plist": str(SERVICE_PLIST),
            "note": "已卸载；vault、token 与 e2ee 密钥未受影响"}


# ── Universal Cloudflare Tunnel configuration & LaunchAgent ─────────────────

def _default_cf_config() -> dict:
    return {
        "mode": "quick",
        "protocol": "http2",
        "port": 8765,
        "hostname": "",
        "tunnel_name": "wx-chat-cli",
        "token_file": str(CF_TOKEN_FILE),
        "config_file": str(CF_YML_FILE),
    }


def load_cf_config(path: Path | None = None) -> dict:
    cfg = _default_cf_config()
    target = path or CF_CONFIG_FILE
    if target.exists():
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k in ("mode", "protocol", "port", "hostname", "tunnel_name", "token_file", "config_file"):
                    if k in raw and raw[k] not in (None, ""):
                        cfg[k] = raw[k]
        except Exception:
            pass
    return cfg


def save_cf_config(cfg: dict, path: Path | None = None) -> Path:
    target = path or CF_CONFIG_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass
    clean = {k: cfg[k] for k in ("mode", "protocol", "port", "hostname", "tunnel_name", "token_file", "config_file") if k in cfg}
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(clean, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(target)
    os.chmod(target, 0o600)
    return target


def latest_quick_tunnel_url(err_log: Path | None = None, offset: int = 0) -> str:
    """从 cloudflared 日志中提取最新分配的 https://*.trycloudflare.com 地址。"""
    for log_path in (err_log or TUNNEL_ERR_LOG, TUNNEL_OUT_LOG):
        if not log_path.exists():
            continue
        try:
            data = log_path.read_bytes()
            if offset > 0 and log_path == (err_log or TUNNEL_ERR_LOG):
                data = data[offset:]
            text = data[-65536:].decode("utf-8", "replace")
            matches = TRY_CF_RE.findall(text)
            if matches:
                return matches[-1]
        except OSError:
            continue
    return ""


def resolve_public_url(cfg: dict | None = None) -> str:
    """解析当前应提供给客户端的公网 HTTPS 地址（自定义域名优先，其次 Quick Tunnel 日志）。"""
    c = cfg or load_cf_config()
    host = (c.get("hostname") or "").strip()
    if host:
        if host.startswith(("https://", "http://")):
            return host.rstrip("/")
        return f"https://{host.rstrip('/')}"
    if c.get("mode") == "quick":
        return latest_quick_tunnel_url()
    return ""


def init_cf_config(*, mode: str = "quick", protocol: str = "http2", port: int = 8765,
                   hostname: str = "", tunnel_name: str = "wx-chat-cli",
                   token_file: str | None = None, config_file: str | None = None,
                   tunnel_id: str = "", credentials_file: str = "") -> dict:
    """生成/更新本机通用 Cloudflare Tunnel 配置（~/.config/wechat-local-vault/cloudflare.json）。"""
    if mode not in ("quick", "token", "named"):
        raise ValueError(f"不支持的隧道模式：{mode}（可选 quick / token / named）")
    if protocol not in ("http2", "quic", "auto"):
        raise ValueError(f"不支持的协议：{protocol}（可选 http2 / quic / auto）")

    cfg = load_cf_config()
    cfg["mode"] = mode
    cfg["protocol"] = protocol
    cfg["port"] = int(port)
    cfg["tunnel_name"] = tunnel_name or cfg.get("tunnel_name") or "wx-chat-cli"
    if hostname is not None:
        clean_host = hostname.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
        if clean_host or mode == "quick":
            cfg["hostname"] = "" if mode == "quick" and not clean_host else clean_host

    notes: list[str] = []
    if mode == "token":
        dst_tok = Path(cfg.get("token_file") or CF_TOKEN_FILE).expanduser()
        raw_tok = ""
        if token_file:
            src = Path(token_file).expanduser()
            if not src.exists():
                raise FileNotFoundError(f"找不到 tunnel token 文件：{src}")
            raw_tok = src.read_text(encoding="utf-8").strip()
        elif os.environ.get("WX_CF_TUNNEL_TOKEN"):
            raw_tok = os.environ["WX_CF_TUNNEL_TOKEN"].strip()
        if raw_tok:
            dst_tok.parent.mkdir(parents=True, exist_ok=True)
            dst_tok.write_text(raw_tok + "\n", encoding="utf-8")
            os.chmod(dst_tok, 0o600)
            cfg["token_file"] = str(dst_tok)
            notes.append(f"已写入 Cloudflare Tunnel token（600）：{dst_tok}")
        elif not dst_tok.exists():
            raise ValueError(
                "mode=token 需要 Cloudflare Zero Trust Tunnel Token："
                "请传入 --tunnel-token-file <路径> 或设置环境变量 WX_CF_TUNNEL_TOKEN"
            )
    elif mode == "named":
        yml_path = Path(config_file or cfg.get("config_file") or CF_YML_FILE).expanduser()
        cfg["config_file"] = str(yml_path)
        if tunnel_id and cfg.get("hostname"):
            cred = Path(credentials_file or f"~/.cloudflared/{tunnel_id}.json").expanduser()
            yml_text = "\n".join([
                f"tunnel: {tunnel_id}",
                f"credentials-file: {cred}",
                f"protocol: {protocol if protocol != 'auto' else 'http2'}",
                "",
                "ingress:",
                f"  - hostname: {cfg['hostname']}",
                f"    service: http://127.0.0.1:{int(port)}",
                "  - service: http_status:404",
                "",
            ])
            yml_path.parent.mkdir(parents=True, exist_ok=True)
            yml_path.write_text(yml_text, encoding="utf-8")
            os.chmod(yml_path, 0o600)
            notes.append(f"已生成 Named Tunnel 配置（600）：{yml_path}")
        elif not yml_path.exists():
            notes.append(
                f"尚未找到 {yml_path}：请先运行 cloudflared tunnel login & create，"
                f"或带 --tunnel-id <UUID> --hostname <域名> 重新执行 --tunnel-init"
            )
    else:
        notes.append("Quick Tunnel 无需域名和 Cloudflare 账号，每次重启会分配新的 *.trycloudflare.com 地址")

    saved = save_cf_config(cfg)
    return {
        "config_file": str(saved),
        "config": cfg,
        "notes": notes,
        "next": "wx serve --install-tunnel",
    }


def _cloudflared_argv(cfg: dict, cf_bin: str) -> list[str]:
    mode = cfg.get("mode") or "quick"
    port = int(cfg.get("port") or 8765)
    proto = cfg.get("protocol") or "http2"
    if mode == "quick":
        argv = [cf_bin, "tunnel", "--url", f"http://127.0.0.1:{port}", "--no-autoupdate"]
        if proto != "auto":
            argv += ["--protocol", proto]
        return argv
    if mode == "token":
        tok_path = Path(cfg.get("token_file") or CF_TOKEN_FILE).expanduser()
        if not tok_path.exists():
            raise FileNotFoundError(f"找不到 Cloudflare Tunnel token 文件：{tok_path}")
        return [cf_bin, "tunnel", "--no-autoupdate", "run", "--token-file", str(tok_path)]
    if mode == "named":
        yml_path = Path(cfg.get("config_file") or CF_YML_FILE).expanduser()
        if not yml_path.exists():
            raise FileNotFoundError(f"找不到 Named Tunnel 配置文件：{yml_path}")
        return [cf_bin, "tunnel", "--config", str(yml_path), "--no-autoupdate", "run"]
    raise ValueError(f"未知隧道模式：{mode}")


def tunnel_service_state() -> dict:
    """查询 cloudflared 常驻服务、wx serve 状态、通用配置与当前公网地址。"""
    loaded = False
    detail = ""
    try:
        out = subprocess.run(["launchctl", "print", f"gui/{os.getuid()}/{TUNNEL_LABEL}"],
                             capture_output=True, text=True, timeout=10)
        loaded = out.returncode == 0
        if loaded:
            for line in (out.stdout or "").splitlines():
                if "state = " in line or "pid = " in line:
                    detail += line.strip() + " "
    except Exception as exc:  # noqa: BLE001
        detail = str(exc)

    cfg = load_cf_config()
    public_url = resolve_public_url(cfg) if (loaded or cfg.get("hostname")) else ""
    ks = get_keystore()
    return {
        "serve": service_state(),
        "tunnel": {
            "label": TUNNEL_LABEL,
            "plist": str(TUNNEL_PLIST),
            "installed": TUNNEL_PLIST.exists(),
            "loaded": loaded,
            "detail": detail.strip(),
            "logs": {"out": str(TUNNEL_OUT_LOG), "err": str(TUNNEL_ERR_LOG)},
        },
        "config_file": str(CF_CONFIG_FILE),
        "config_exists": CF_CONFIG_FILE.exists(),
        "config": cfg,
        "public_url": public_url or None,
        "e2ee_active_keys": ks.active_count(),
        "client_env_hint": (
            f"export WX_REMOTE={public_url}\nexport WX_KEY=<wx serve --keygen <device> 生成>"
            if public_url else None
        ),
    }


def install_tunnel_service(*, mode: str | None = None, protocol: str | None = None,
                           port: int | None = None, allow_write: bool = False,
                           max_limit: int = 2000, max_workers: int = 4,
                           timeout: int = 300, no_sandbox: bool = False) -> dict:
    """一键安装常驻回环 E2EE 服务（com.wxchatcli.serve）+ Cloudflare Tunnel（com.wxchatcli.cloudflared）。"""
    cf_bin = shutil.which("cloudflared")
    if not cf_bin:
        raise FileNotFoundError("找不到 cloudflared，请先安装：brew install cloudflared")

    cfg = load_cf_config()
    if mode:
        cfg["mode"] = mode
    if protocol:
        cfg["protocol"] = protocol
    if port:
        cfg["port"] = int(port)
    save_cf_config(cfg)

    cf_argv = _cloudflared_argv(cfg, cf_bin)
    target_port = int(cfg.get("port") or 8765)

    # 1. 确保 wx serve 仅监听 127.0.0.1 且强制 E2EE
    serve_res = install_service(
        target_port, allow_write, max_limit, max_workers,
        timeout, "127.0.0.1", no_sandbox, require_e2ee=True,
    )

    # 2. 确保至少有一个活跃 E2EE 设备密钥
    ks = get_keystore()
    created_key = ""
    if ks.active_count() == 0:
        created_key, _meta = ks.create_key("default")

    # 3. 写 cloudflared LaunchAgent
    env = {
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(Path("~").expanduser()),
    }
    proto = cfg.get("protocol") or "http2"
    if proto != "auto":
        env["TUNNEL_TRANSPORT_PROTOCOL"] = proto

    env_xml = "\n".join(
        "    <key>%s</key>\n    <string>%s</string>" % (k, v) for k, v in env.items()
    )
    args_xml = "\n".join("    <string>%s</string>" % a for a in cf_argv)
    plist = "\n".join([
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
        '<dict>',
        '  <key>Label</key>',
        '  <string>%s</string>' % TUNNEL_LABEL,
        '  <key>ProgramArguments</key>',
        '  <array>',
        args_xml,
        '  </array>',
        '  <key>EnvironmentVariables</key>',
        '  <dict>',
        env_xml,
        '  </dict>',
        '  <key>RunAtLoad</key>',
        '  <true/>',
        '  <key>KeepAlive</key>',
        '  <true/>',
        '  <key>ThrottleInterval</key>',
        '  <integer>10</integer>',
        '  <key>ProcessType</key>',
        '  <string>Background</string>',
        '  <key>StandardOutPath</key>',
        '  <string>%s</string>' % TUNNEL_OUT_LOG,
        '  <key>StandardErrorPath</key>',
        '  <string>%s</string>' % TUNNEL_ERR_LOG,
        '</dict>',
        '</plist>',
        '',
    ])
    TUNNEL_PLIST.parent.mkdir(parents=True, exist_ok=True)
    SERVICE_LOG_DIR.mkdir(parents=True, exist_ok=True)
    TUNNEL_PLIST.write_text(plist, encoding="utf-8")
    os.chmod(TUNNEL_PLIST, 0o600)

    log_offset = TUNNEL_ERR_LOG.stat().st_size if TUNNEL_ERR_LOG.exists() else 0
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{TUNNEL_LABEL}"],
                   capture_output=True, text=True)
    proc = subprocess.run(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(TUNNEL_PLIST)],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        proc = subprocess.run(["launchctl", "load", "-w", str(TUNNEL_PLIST)],
                              capture_output=True, text=True)

    public_url = resolve_public_url(cfg) if cfg.get("hostname") else ""
    if cfg.get("mode") == "quick" and proc.returncode == 0:
        deadline = time.time() + 20.0
        while time.time() < deadline:
            found = latest_quick_tunnel_url(TUNNEL_ERR_LOG, offset=log_offset)
            if found:
                public_url = found
                break
            time.sleep(0.5)

    # 校验 127.0.0.1:<port> 确实是新版强制 E2EE 服务（防止旧进程占端口被静默忽略）
    local_e2ee_ready = False
    local_health_note = ""
    import urllib.request
    for _ in range(10):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{target_port}/v1/health", timeout=2) as r:
                h = json.loads(r.read().decode("utf-8"))
                if (h.get("data") or {}).get("e2ee_required") is True:
                    local_e2ee_ready = True
                    break
                local_health_note = "端口返回了非强制 E2EE 响应，请检查是否有旧版 wx serve 占着该端口"
        except Exception as exc:
            local_health_note = str(exc)
        time.sleep(0.5)

    res: dict = {
        "serve": serve_res,
        "local_e2ee_ready": local_e2ee_ready,
        "tunnel": {
            "installed": TUNNEL_PLIST.exists(),
            "loaded": proc.returncode == 0,
            "plist": str(TUNNEL_PLIST),
            "program": cf_argv,
            "logs": {"out": str(TUNNEL_OUT_LOG), "err": str(TUNNEL_ERR_LOG)},
            "error": (proc.stderr or "").strip()[:300],
        },
        "config_file": str(CF_CONFIG_FILE),
        "config": cfg,
        "public_url": public_url or None,
        "e2ee_active_keys": ks.active_count(),
    }
    if not local_e2ee_ready:
        res["warning"] = (
            f"127.0.0.1:{target_port} 尚未确认进入强制 E2EE 状态（{local_health_note}）；"
            f"请跑 lsof -nP -iTCP:{target_port} -sTCP:LISTEN 检查是否有旧服务占端口"
        )
    if created_key:
        res["generated_default_key"] = created_key
        if public_url:
            res["client_env"] = f"export WX_REMOTE={public_url}\nexport WX_KEY={created_key}"
    elif public_url:
        res["client_env"] = f"export WX_REMOTE={public_url}\nexport WX_KEY=<wx serve --keygen <device> 生成>"
    return res


def uninstall_tunnel_service() -> dict:
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{TUNNEL_LABEL}"],
                   capture_output=True, text=True)
    subprocess.run(["launchctl", "unload", "-w", str(TUNNEL_PLIST)],
                   capture_output=True, text=True)
    removed = False
    if TUNNEL_PLIST.exists():
        TUNNEL_PLIST.unlink()
        removed = True
    return {"removed": removed, "plist": str(TUNNEL_PLIST),
            "note": "已卸载 cloudflared 常驻服务；cloudflare.json、e2ee 密钥与 wx serve 未受影响"}


def run_server(host: str | None, port: int, allow_write: bool, max_limit: int,
               token: str, max_workers: int = 4, timeout: int = 300,
               sandbox: bool = True, require_e2ee: bool = False,
               tunnel: str | None = None, tunnel_protocol: str = "http2") -> int:
    maybe_reexec_in_sandbox(sandbox)

    # 公网隧道强制只监听 127.0.0.1 且强制 E2EE，避免任何明文暴露
    if tunnel:
        target = "127.0.0.1"
        require_e2ee = True
    else:
        target = host or tailscale_ipv4() or "127.0.0.1"

    if target == "0.0.0.0" and not os.environ.get("WX_ALLOW_LAN"):
        print(json.dumps({
            "ok": False, "command": "serve",
            "error": {"code": "UNSAFE_BIND", "message": "拒绝绑定 0.0.0.0（会暴露到局域网）",
                      "hints": ["默认绑定 Tailscale IP 或 127.0.0.1", "确需如此请设 WX_ALLOW_LAN=1"]},
        }, ensure_ascii=False), file=sys.stderr)
        return 2

    keystore = get_keystore()
    created_key = ""
    if require_e2ee and keystore.active_count() == 0:
        created_key, _meta = keystore.create_key("default")

    httpd = ThreadingHTTPServer((target, port), Handler)
    httpd.daemon_threads = True
    httpd.token = token         # type: ignore[attr-defined]
    httpd.allow_write = allow_write  # type: ignore[attr-defined]
    httpd.max_limit = max_limit  # type: ignore[attr-defined]
    httpd.max_workers = max_workers  # type: ignore[attr-defined]
    httpd.timeout = timeout  # type: ignore[attr-defined]
    httpd.require_e2ee = require_e2ee  # type: ignore[attr-defined]
    httpd.keystore = keystore  # type: ignore[attr-defined]
    httpd.replay = wx_e2ee.ReplayCache()  # type: ignore[attr-defined]
    httpd.slots = threading.BoundedSemaphore(max_workers)  # type: ignore[attr-defined]

    tunnel_proc: subprocess.Popen | None = None
    public_url = ""
    if tunnel == "quick":
        try:
            tunnel_proc, public_url = start_quick_tunnel(port, protocol=tunnel_protocol)
        except Exception as exc:
            httpd.server_close()
            print(json.dumps({
                "ok": False, "command": "serve",
                "error": {"code": "TUNNEL_FAILED", "message": str(exc),
                          "hints": ["确认已安装 cloudflared：brew install cloudflared",
                                    "国内网络建议保持默认 --tunnel-protocol http2"]},
            }, ensure_ascii=False, indent=2), file=sys.stderr)
            return 6
    elif tunnel in ("token", "named"):
        cf_bin = shutil.which("cloudflared")
        if not cf_bin:
            httpd.server_close()
            print(json.dumps({
                "ok": False, "command": "serve",
                "error": {"code": "TUNNEL_FAILED", "message": "找不到 cloudflared，请先安装：brew install cloudflared"},
            }, ensure_ascii=False, indent=2), file=sys.stderr)
            return 6
        cfg = load_cf_config()
        cfg["mode"] = tunnel
        cfg["port"] = port
        if tunnel_protocol:
            cfg["protocol"] = tunnel_protocol
        try:
            cf_argv = _cloudflared_argv(cfg, cf_bin)
        except Exception as exc:
            httpd.server_close()
            print(json.dumps({
                "ok": False, "command": "serve",
                "error": {"code": "TUNNEL_FAILED", "message": str(exc),
                          "hints": [f"先跑 wx serve --tunnel-init --tunnel {tunnel} 生成配置"]},
            }, ensure_ascii=False, indent=2), file=sys.stderr)
            return 2
        cf_env = dict(os.environ)
        if cfg.get("protocol") and cfg["protocol"] != "auto":
            cf_env["TUNNEL_TRANSPORT_PROTOCOL"] = cfg["protocol"]
        tunnel_proc = subprocess.Popen(cf_argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=cf_env)
        public_url = resolve_public_url(cfg)

    base_url = public_url or f"http://{target}:{port}"
    info: dict = {
        "listen": f"http://{target}:{port}",
        "public_url": public_url or None,
        "read_only": not allow_write,
        "e2ee_required": require_e2ee,
        "e2ee_protocol": "e2ee-v1",
        "e2ee_crypto_backend": wx_e2ee.CRYPTO_BACKEND,
        "e2ee_active_keys": keystore.active_count(),
        "e2ee_keys_file": str(E2EE_KEYS_FILE),
        "max_limit": max_limit,
        "max_workers": max_workers,
        "timeout": timeout,
        "sandbox": bool(os.environ.get("WX_SANDBOXED")) or not sandbox,
        "audit_file": str(AUDIT_FILE),
        "endpoints": {
            "sealed": f"POST {base_url}/v1/sealed",
            "health": f"{base_url}/v1/health",
        } if require_e2ee else {
            "sealed": f"POST {base_url}/v1/sealed",
            "health": f"{base_url}/v1/health",
            "describe": f"{base_url}/v1/describe",
            "exec": f"POST {base_url}/v1/exec  {{\"argv\": [...]}}",
        },
        "hint": "Ctrl-C 停止；使用 wx serve --keygen <device> 为新设备生成独立 E2EE 密钥",
    }
    if created_key:
        info["generated_default_key"] = created_key
        info["client_env"] = f"export WX_REMOTE={base_url}\nexport WX_KEY={created_key}"
    elif require_e2ee:
        info["client_env"] = f"export WX_REMOTE={base_url}\nexport WX_KEY=<从 wx serve --keygen 获取>"
    else:
        info["token_file"] = str(TOKEN_FILE)
        info["client"] = f"WX_REMOTE={base_url} WX_TOKEN=<token> wxc history <chat>"

    print(json.dumps({"ok": True, "command": "serve", "data": info},
                     ensure_ascii=False, indent=2), flush=True)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止", file=sys.stderr)
    finally:
        if tunnel_proc is not None:
            tunnel_proc.terminate()
            try:
                tunnel_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                tunnel_proc.kill()
        httpd.server_close()
    return 0
