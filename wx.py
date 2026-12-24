#!/usr/bin/env python3
"""wx — 微信本地聊天记录 CLI（面向 Agent 的统一入口）

设计目标：让任何 Agent 在任意工作目录下，用一条命令拿到**机器可解析**的结果。

统一契约：
  - 成功：{"ok": true, "command": "...", "data": {...}, "meta": {...}}
  - 失败：{"ok": false, "command": "...", "error": {"code", "message", "hints", ...}}
  - 退出码：0 成功 / 2 参数错 / 3 找不到 / 4 有歧义 / 5 vault 不可用 / 6 依赖缺失 / 1 其他

所有命令都只读（refresh / export / digest / voice 会在仓库外写文件）。
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
TOOLS_DIR = SCRIPT_DIR / "tools"


def _discover_backend() -> Path:
    """定位已安装的 yichen-wechat-local-vault（提供 scripts/vault_cli.py）。

    环境变量 WX_SKILL_DIR 优先，其次在当前目录及常见位置里找。
    """
    env = os.environ.get("WX_SKILL_DIR")
    candidates: list[Path] = []
    if env:
        candidates.append(Path(env).expanduser())
    here = Path.cwd()
    candidates += [
        here / "yichen-wechat-local-vault",
        here.parent / "yichen-wechat-local-vault",
        here / "yichen-skills" / "yichen-wechat-local-vault",
        Path("~/yichen-wechat-local-vault").expanduser(),
        Path("~/code/yichen-skills/yichen-wechat-local-vault").expanduser(),
    ]
    for candidate in candidates:
        if (candidate / "scripts" / "vault_cli.py").exists():
            return candidate
    raise SystemExit(
        "找不到后端 vault_cli.py。请设置 WX_SKILL_DIR 指向 yichen-wechat-local-vault 目录。\n"
        "例如： export WX_SKILL_DIR=$HOME/code/yichen-skills/yichen-wechat-local-vault"
    )


SKILL_DIR = _discover_backend()
# 「本机解释器」：refresh 等后端脚本用它；默认沿用当前解释器，可用 WX_PYTHON 覆盖
VENV_PY = Path(os.environ.get("WX_PYTHON") or sys.executable)

sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(SKILL_DIR / "scripts"))

try:
    import vault_cli as vc  # noqa: E402
    import call_log as cl  # noqa: E402
    import latest_messages as lm  # noqa: E402
    import scan_types as st  # noqa: E402
    import search_index as si  # noqa: E402
except Exception as exc:  # pragma: no cover
    print(json.dumps({
        "ok": False,
        "command": "startup",
        "error": {"code": "IMPORT_FAILED", "message": str(exc),
                  "hints": [f"确认 SKILL_DIR 存在：{SKILL_DIR}", f"确认 venv：{VENV_PY}"]},
    }, ensure_ascii=False, indent=2))
    raise SystemExit(6)

VERSION = "1.2.0"
ALL_MESSAGE_TYPES = sorted(si.EXTENDED_TYPE_FILTERS)
BRIEF_FIELDS = ("time", "chat", "sender", "type", "content", "url", "anchor")

# ── reader 模式 ─────────────────────────────────────────────────────────
# WX_READER=1 时（由 `wx serve` 的沙箱进程设置），本进程**只读已解密的 vault**：
#   - 不碰 wechat-keys.json、不碰加密源库、不调用任何解密脚本
#   - 相关子命令在 argparse 之前就被拒绝，返回 READER_FORBIDDEN
# 这是沙箱之外的第二道防线（沙箱负责让它物理上读不到密钥）。
READER_MODE = os.environ.get("WX_READER") == "1"
# 只拦「解密域」：refresh 与 key。其余写盘命令交给服务端 --allow-write 决定，
# 这样 --allow-write 仍然有意义，而解密在任何配置下都不可远程触发。
READER_FORBIDDEN = {
    "refresh": "解密（decrypt_all_dbs.py）只允许在本地人工执行",
    "key": "密钥校验/抓取需要读 wechat-keys.json 与微信容器",
}
DEFAULT_EXPORTS = Path("~/Documents/wechat-local-vault/exports").expanduser()


# ---------------------------------------------------------------- 错误与信封

class WxError(Exception):
    codes = {
        "BAD_ARGUMENT": 2,
        "CHAT_NOT_FOUND": 3,
        "CHAT_AMBIGUOUS": 4,
        "VAULT_MISSING": 5,
        "KEY_MISSING": 5,
        "DEPENDENCY_MISSING": 6,
        "NO_RESULT": 3,
        "READER_FORBIDDEN": 9,
        "PERMISSION_DENIED": 9,
        "INTERNAL": 1,
    }

    def __init__(self, code: str, message: str, hints: list[str] | None = None, **extra):
        super().__init__(message)
        self.code = code
        self.message = message
        self.hints = hints or []
        self.extra = extra
        self.exit_code = self.codes.get(code, 1)

    def to_dict(self) -> dict:
        payload = {"code": self.code, "message": self.message}
        if self.hints:
            payload["hints"] = self.hints
        payload.update(self.extra)
        return payload


class Parser(argparse.ArgumentParser):
    """把 argparse 的 SystemExit 变成结构化错误，Agent 才能稳定解析。"""

    def error(self, message):  # type: ignore[override]
        raise WxError("BAD_ARGUMENT", message,
                      [f"看可用命令：wx describe", f"看某命令参数：wx {self.prog.split()[1] if ' ' in self.prog else ''} --help"])


# ---------------------------------------------------------------- 上下文

def vault_paths() -> tuple[Path, Path]:
    config = vc.load_config()
    decrypted = Path(config.get("decrypted_dir") or vc.DEFAULT_DECRYPTED_DIR).expanduser()
    vault = Path(config.get("vault_dir") or vc.DEFAULT_VAULT_DIR).expanduser()
    return decrypted, vault


def decrypted_at(vault: Path) -> str:
    manifests = sorted((vault / "manifests").glob("decrypt-*.json"))
    if not manifests:
        return ""
    try:
        return json.loads(manifests[-1].read_text()).get("created_at", "")
    except Exception:
        return ""


def wechat_running() -> bool:
    try:
        out = subprocess.run(["pgrep", "-f", "/Applications/WeChat.app/Contents/MacOS/WeChat$"],
                             capture_output=True, text=True, timeout=5)
        return out.returncode == 0 and bool(out.stdout.strip())
    except Exception:
        return False


def base_meta(started: float) -> dict:
    decrypted, vault = vault_paths()
    stamp = decrypted_at(vault)
    meta = {
        "vault": str(decrypted),
        "decrypted_at": stamp,
        "wechat_running": wechat_running(),
        "took_ms": int((time.time() - started) * 1000),
        "cli_version": VERSION,
    }
    if stamp:
        try:
            age = dt.datetime.now() - dt.datetime.fromisoformat(stamp)
            meta["vault_age_minutes"] = round(age.total_seconds() / 60, 1)
        except ValueError:
            pass
    return meta


def ensure_vault() -> Path:
    decrypted, vault = vault_paths()
    if not decrypted.exists():
        raise WxError("VAULT_MISSING", f"明文 vault 不存在：{decrypted}",
                      ["先跑：wx refresh --full", "检查解密清单：ls ~/Library/Application\\ Support/wechat-local-vault/manifests"],
                      decrypted_dir=str(decrypted))
    if not any((decrypted / "message").glob("message_*.db")):
        raise WxError("VAULT_MISSING", f"vault 里没有消息库：{decrypted}/message",
                      ["解密可能只完成了一部分；跑：wx refresh --full"])
    return decrypted


def resolve(query: str, decrypted: Path) -> dict:
    """解析会话名。候选唯一才返回；否则抛 CHAT_AMBIGUOUS（带候选）。"""
    contacts, _ = vc.load_contacts(decrypted)
    if query in contacts:
        return contacts[query]
    if query.startswith(("wxid_", "gh_")) or "@chatroom" in query:
        hit = contacts.get(query)
        if hit:
            return hit
        return {"username": query, "display_name": query, "is_group": "@chatroom" in query}
    q = query.lower()
    exact = [c for c in contacts.values() if q == c["display_name"].lower()]
    if len(exact) == 1:
        return exact[0]
    pool = exact or [
        c for c in contacts.values()
        if any(q in str(c.get(f) or "").lower() for f in ("display_name", "remark", "nick_name", "alias", "username"))
    ]
    if not pool:
        raise WxError("CHAT_NOT_FOUND", f"找不到会话：{query}",
                      ["用 wx find <关键词> 先看候选", "或用 username 精确定位"])
    if len(pool) > 1:
        raise WxError(
            "CHAT_AMBIGUOUS",
            f"「{query}」匹配到 {len(pool)} 个会话，请用 username 精确定位",
            ["把 candidates[].username 之一作为参数重试"],
            candidates=[{"display_name": c["display_name"], "username": c["username"],
                         "is_group": c["is_group"], "remark": c.get("remark", "")} for c in pool[:20]],
        )
    return pool[0]


def parse_time(value: str | None, *, end_of_day: bool = False) -> int | None:
    if not value:
        return None
    try:
        return vc.parse_time(value, end_of_day=end_of_day)
    except SystemExit as exc:
        raise WxError("BAD_ARGUMENT", str(exc),
                      ["时间格式只接受 YYYY-MM-DD / YYYY-MM-DD HH:MM / YYYY-MM-DD HH:MM:SS"]) from None


def normalize_system(messages: list[dict]) -> list[dict]:
    """把系统消息的原始 XML 压成人话，例如撤回、入群提示。"""
    for m in messages:
        content = m.get("content") or ""
        new_content, sys_type = si.normalize_system_text(content)
        if sys_type:
            m["content"] = new_content
            m.setdefault("system_type", sys_type)
    return messages


_APPMSG_TYPE = si.APPMSG_TYPE_LABELS


def parse_appmsg(content: str, local_type: int | None) -> dict | None:
    """委托给 search_index.parse_appmsg（HTML 解码 + URL 提取 + 引用/视频号解析）。"""
    return si.parse_appmsg(content, local_type)


def project_messages(messages: list[dict], *, brief: bool = False, fields: str | None = None) -> list[dict]:
    """按 --brief 或 --fields 裁剪消息字段，降低 Agent 上下文占用。"""
    if fields:
        wanted = [f.strip() for f in fields.split(",") if f.strip()]
        if not wanted:
            return messages
        return [{k: m[k] for k in wanted if k in m} for m in messages]
    if brief:
        out: list[dict] = []
        for m in messages:
            item: dict = {}
            for k in BRIEF_FIELDS:
                if k in m and m[k] not in ("", None, False):
                    item[k] = m[k]
                elif k in ("time", "sender", "content") and k in m:
                    item[k] = m[k]
            if "context" in m:
                item["context"] = {
                    "before": project_messages(m["context"].get("before", []), brief=True),
                    "after": project_messages(m["context"].get("after", []), brief=True),
                }
            out.append(item)
        return out
    return messages


def enrich_appmsg(messages: list[dict]) -> list[dict]:
    """就地补全 appmsg 正文；返回补全的条数由调用方统计。"""
    for m in messages:
        content = m.get("content") or ""
        if content.startswith(("[链接/文件]", "[链接]", "[文件]")):
            raw = m.get("_raw") or content
        else:
            raw = content
        parsed = parse_appmsg(raw, m.get("local_type"))
        if parsed:
            m.update(parsed)
    return messages


def load_raw_contents(decrypted: Path, messages: list[dict]) -> int:
    """给 appmsg 类消息补回原始 XML 并解析正文，返回补全条数。

    上游 vault_cli 的 row_to_message 只保留渲染后的 content，原始 XML 被丢弃，
    导致引用/聊天记录转发的正文不可见。这里按 (db, table) 批量回查一次，
    成本是每张表一条 SQL。
    """
    targets: dict[tuple[str, str], set[int]] = {}
    for m in messages:
        if (m.get("local_type") or 0) & 0xFFFFFFFF != 49:
            continue
        db, table = m.get("db"), m.get("table")
        if not db or not table or m.get("local_id") is None:
            continue
        targets.setdefault((db, table), set()).add(int(m["local_id"]))
    if not targets:
        return 0

    raw: dict[tuple[str, str, int], str] = {}
    for (db, table), ids in targets.items():
        path = decrypted / "message" / db
        if not path.exists():
            continue
        con = vc.connect(path)
        try:
            chunk = list(ids)
            for i in range(0, len(chunk), 500):
                part = chunk[i:i + 500]
                marks = ",".join("?" for _ in part)
                for row in con.execute(
                    f"SELECT local_id, message_content, compress_content FROM [{table}] WHERE local_id IN ({marks})",
                    part,
                ):
                    raw[(db, table, int(row["local_id"]))] = (
                        vc.decode_value(row["message_content"]) or vc.decode_value(row["compress_content"])
                    )
        except Exception:
            continue
        finally:
            con.close()

    filled = 0
    for m in messages:
        key = (m.get("db"), m.get("table"), int(m["local_id"]) if m.get("local_id") is not None else -1)
        xml = raw.get(key)
        if not xml:
            continue
        parsed = parse_appmsg(xml, m.get("local_type"))
        if parsed:
            m.update(parsed)
            m["type"] = parsed.get("appmsg_type") or m.get("type")
            filled += 1
    return filled


def window(start: str | None, until: str | None, hours: int | None) -> tuple[int | None, int | None]:
    end_ts = parse_time(until, end_of_day=True)
    if start:
        return parse_time(start), end_ts
    if hours:
        end = end_ts or int(time.time())
        return end - hours * 3600, end_ts
    return None, end_ts


def out_envelope(command: str, data, started: float, extra_meta: dict | None = None) -> dict:
    meta = base_meta(started)
    if extra_meta:
        meta.update(extra_meta)
    return {"ok": True, "command": command, "data": data, "meta": meta}


# ---------------------------------------------------------------- 文本渲染（给人看）

def render_text(command: str, data: dict) -> str:
    lines: list[str] = []
    if command == "doctor":
        lines.append(f"vault: {data['vault']}")
        lines.append(f"状态: {'可用' if data['vault_ok'] else '不可用'}")
        lines.append(f"解密于: {data['decrypted_at'] or '（无清单）'}"
                     f"{'  过期 %.0f 分钟' % data['vault_age_minutes'] if data.get('vault_age_minutes') else ''}")
        lines.append(f"微信运行: {'是' if data['wechat_running'] else '否'}")
        lines.append(f"密钥: {data['keys']['count']} 个")
        lines.append(f"消息库: {data['databases']['present']}/{data['databases']['expected']}")
        integ = data.get("integrity") or {}
        if integ:
            lines.append(f"完整性: {integ.get('verdict')}")
            for it in integ.get("issues", []):
                if it.get("severity") in ("high", "medium"):
                    detail = it.get("miss_count") or it.get("db") or it.get("kind")
                    lines.append(f"  [{it['severity']}] {it['kind']}: {detail}")
                    if it.get("hint"):
                        lines.append(f"        → {it['hint']}")
        idx = data.get("search_index") or {}
        if idx:
            if idx.get("exists"):
                state = "已同步" if idx.get("synced") else f"落后 ({len(idx.get('stale_shards') or [])} 分片)"
                lines.append(f"搜索索引: {state}，{idx.get('indexed_messages', 0)} 条，{idx.get('size_mb', 0)} MB")
            else:
                lines.append("搜索索引: 未建立（跑 wx index --build 可提速百倍）")
    elif command in ("chats",):
        for row in data["chats"]:
            tag = "群" if row["is_group"] else "私聊"
            unread = f" ({row['unread']}未读)" if row["unread"] else ""
            lines.append(f"[{row['time']}] [{tag}] {row['chat']}{unread}\n    {row['last_message'][:80]}")
    elif command == "find":
        for c in data["candidates"]:
            tag = "群" if c["is_group"] else "联系人"
            extra = []
            if c.get("msg_count"):
                extra.append(f"{c['msg_count']}条")
            if c.get("last_time"):
                extra.append(c["last_time"][:10])
            suffix = f"  ({' · '.join(extra)})" if extra else ""
            lines.append(f"[{tag}] {c['display_name']}{suffix}  →  {c['username']}")
    elif command == "context":
        for m in data["messages"]:
            mark = ">>> " if m.get("anchor") else "    "
            who = f"{m['sender']}: " if m.get("sender") else ""
            url = f" ({m['url']})" if m.get("url") else ""
            lines.append(f"{mark}[{m.get('time', '')}] {who}{m.get('content', '')}{url}")
    elif command in ("history", "search"):
        if "groups" in data:
            for g in data["groups"]:
                tag = "群" if g.get("is_group") else "私聊"
                lines.append(
                    f"[{tag}] {g['chat']}  命中 {g['count']} 条  ({g['first_time'][:10]} ~ {g['last_time'][:10]})\n"
                    f"    示例: {g['sample'][:100]}"
                )
        else:
            for m in data["messages"]:
                who = f"{m['sender']}: " if m.get("sender") else ""
                chat = f"[{m.get('chat','')}] " if m.get("chat") else ""
                url = f" ({m['url']})" if m.get("url") else ""
                lines.append(f"[{m.get('time', '')}] {chat}{who}{m.get('content', '')}{url}")
                ctx = m.get("context")
                if ctx:
                    for cm in ctx.get("before", []):
                        lines.append(f"    ↑ [{cm.get('time', '')}] {cm.get('sender', '')}: {cm.get('content', '')[:120]}")
                    for cm in ctx.get("after", []):
                        lines.append(f"    ↓ [{cm.get('time', '')}] {cm.get('sender', '')}: {cm.get('content', '')[:120]}")
    elif command == "index":
        if "mode" in data:
            lines.append(
                f"索引 {data['mode']} 完成：{data.get('indexed_messages', 0)} 条"
                f"（新增 {data.get('added_messages', 0)}，{data.get('size_mb', 0)} MB，{data.get('took_ms', 0)}ms）"
            )
            if data.get("updated_shards"):
                lines.append(f"  更新分片: {', '.join(data['updated_shards'])}")
        else:
            state = "已同步" if data.get("synced") else ("未建立" if not data.get("exists") else "需更新")
            lines.append(f"索引状态: {state}  ({data.get('path', '')})")
            if data.get("exists"):
                lines.append(f"  消息 {data.get('indexed_messages', 0)} 条 / 会话 {data.get('chats_indexed', 0)} / {data.get('size_mb', 0)} MB")
                if data.get("stale_shards"):
                    lines.append(f"  待同步分片: {', '.join(data['stale_shards'])}")
            if data.get("hint"):
                lines.append(f"  提示: {data['hint']}")
    elif command == "stats":
        lines.append(f"{data['chat']}  共 {data['total']} 条")
        for k, v in data["type_breakdown"].items():
            lines.append(f"  {k}: {v}")
    elif command == "calls":
        s = data["summary"]
        lines.append(f"{data['chat']}  通话 {s['count']} 条，已接通 {s['answered']}，累计 {s['total_hours']} 小时")
        for c in data["calls"]:
            lines.append(f"  {c['time']}  {c['duration_human'] or '-':>9}  {c['outcome']}  {c['initiator']}")
    elif command == "key":
        if data.get("captured"):
            lines.append("已抓取；下一步：wx refresh --full")
        else:
            lines.append(f"密钥 {data['total']} 个，可用 {data['usable']}，失效 {len(data['unusable'])}，"
                         f"源库缺失 {len(data['source_missing'])}")
            if data.get("advice"):
                lines.append(data["advice"])
    elif command == "serve":
        svc = data.get("service")
        if svc:
            if "loaded" in svc:
                lines.append(f"label: {svc.get('label', '')}")
                lines.append(f"installed: {svc.get('installed')}   loaded: {svc.get('loaded')}  {svc.get('detail','')}")
            else:
                lines.append(f"installed: {svc.get('installed')}   loaded: {svc.get('loaded')}")
            if svc.get("plist"):
                lines.append(f"plist: {svc['plist']}")
            if svc.get("next"):
                lines.append(f"验证: {svc['next']}")
        if data.get("client_env"):
            lines.append("")
            lines.append(data["client_env"])
    elif command == "security":
        lines.append(f"profile: {data['profile']}")
        for c in data["checks"]:
            lines.append(f"  {'✓' if c['ok'] else '✗'} {c['check']:<22} {c['detail'][:50]}")
        lines.append(f"{data['passed']}/{data['total']} — {data['verdict']}")
    elif command == "export":
        lines.append(f"已写出 {data['count']} 条 → {data['path']}（{data['bytes']} 字节）")
    elif command == "digest":
        lines.append(f"素材包: {data.get('folder', '')}")
        lines.append(f"消息数: {data.get('message_count', 0)}")
        lines.append(f"JSON: {data.get('source_json', '')}")
    elif command == "voice":
        lines.append(f"待导出 {data['pending']} 条")
        for c in data["by_chat"][:10]:
            lines.append(f"  {c['count']:6d}  {c['chat']}")
        if data.get("result"):
            r = data["result"]
            lines.append(f"完成 {r['exported']} 条，跳过 {r['skipped_existing']}，失败 {r['failed']}，"
                         f"音频 {r['total_minutes']} 分钟")
            lines.append(f"manifest: {r['manifest']}")
    elif command == "favorites":
        for f in data["favorites"]:
            lines.append(f"[{f['time']}] [{f['type']}] {f['summary']}")
    elif command == "moments":
        for m in data["moments"]:
            lines.append(f"[{m['time']}] {m.get('display_name') or m['username']}\n  {m['content']}")
    elif command == "refresh":
        lines.append(f"模式 {data['mode']}，退出码 {data['returncode']}")
        for line in data["tail"]:
            lines.append(f"  {line}")
    elif command == "pull":
        t = data["totals"]
        lines.append(f"窗口 {data['window']['start']} ~ {data['window']['end']}：{t['messages']} 条 / {t['chats']} 会话")
        for c in data["chats"][:15]:
            lines.append(f"  {c['count']:6d}  {c['chat']}")
    elif command == "scan":
        if "periods" in data:
            lines.append(f"{data['label']}  命中 {data['totals']['matched']} / 同期 {data['totals']['messages_in_scope']}")
            for p in data["periods"]:
                flag = "  ← 断档" if p["matched"] == 0 and p["messages"] > 0 else ""
                lines.append(f"  {p['period']:<10} {p['matched']:>7} / {p['messages']:>9}{flag}")
        else:
            for h in data["hits"]:
                lines.append(f"  {h['db']}::{h['table']} rows={h['rows']} ({h['matched_on']})")
    else:
        return json.dumps(data, ensure_ascii=False, indent=2)
    return "\n".join(lines)


# ---------------------------------------------------------------- 命令实现

def integrity_checks(decrypted: Path, vault: Path, sample_days: int = 3) -> dict:
    """数据完整性自检：找出「静默丢数据」的痕迹。

    检查项：
      1. 最近 N 份 manifest 里是否有 miss（解密失败却继续跑）
      2. appmsg 未解析占位符比例（引用/聊天记录转发是否丢失）
      3. 关键表是否存在（contact/session/sns/favorite/media_0）
      4. vault 库文件数与 manifest 记录是否对得上
    """
    issues: list[dict] = []

    # 1) manifest 的 miss
    manifests = sorted((vault / "manifests").glob("decrypt-*.json"))[-sample_days:]
    for path in manifests:
        try:
            data = json.loads(path.read_text())
        except Exception:
            continue
        misses = [r for r in data.get("records", []) if r.get("status") == "miss"]
        if misses:
            issues.append({
                "kind": "manifest_miss",
                "severity": "high",
                "manifest": path.name,
                "created_at": data.get("created_at"),
                "miss_count": len(misses),
                "sample": [f"{r.get('name')}: {str(r.get('reason'))[:60]}" for r in misses[:3]],
                "hint": "解密失败会删除已解密副本（上游行为）；用有完全磁盘访问权限的终端跑 wx refresh --full",
            })

    # 2) 关键表
    required = {
        "contact/contact.db": "contact",
        "session/session.db": "SessionTable",
        "sns/sns.db": "SnsTimeLine",
        "favorite/favorite.db": "fav_db_item",
        "message/media_0.db": "VoiceInfo",
    }
    for rel, table in required.items():
        path = decrypted / rel
        if not path.exists():
            issues.append({"kind": "missing_db", "severity": "high", "db": rel,
                           "hint": "库不存在，跑 wx refresh --full"})
            continue
        try:
            con = vc.connect(path)
            ok = vc.table_exists(con, table)
            con.close()
        except Exception as exc:
            issues.append({"kind": "db_unreadable", "severity": "high", "db": rel, "reason": str(exc)[:80]})
            continue
        if not ok:
            issues.append({"kind": "missing_table", "severity": "medium", "db": rel, "table": table,
                           "hint": "表名可能随微信版本变化，检查 wechat_schema 的映射"})

    # 3) appmsg 占位符比例（抽样最近有消息的会话）
    try:
        sessions = vc.session_rows(decrypted, False, 5)
    except (SystemExit, Exception):
        sessions = []
    sampled = total = placeholder = enriched = 0
    for session in sessions[:3]:
        chat = {"username": session["username"], "display_name": session["chat"],
                "is_group": session["is_group"]}
        try:
            rows = vc.collect_history(decrypted, chat, None, None, 300, 0, None, False)
        except Exception:
            continue
        normalize_system(rows)
        load_raw_contents(decrypted, rows)
        sampled += 1
        total += len(rows)
        for m in rows:
            if si.is_unparsed_placeholder(m):
                placeholder += 1
            if m.get("system_type") in ("quote", "chat_record", "attachment", "appmsg"):
                enriched += 1
    if total:
        ratio = placeholder / total
        issues.append({
            "kind": "appmsg_parse",
            "severity": "high" if ratio > 0.05 else ("medium" if ratio > 0.01 else "ok"),
            "sampled_chats": sampled, "sampled_messages": total,
            "unparsed_placeholders": placeholder, "ratio": round(ratio, 4),
            "enriched": enriched,
            "hint": "" if ratio <= 0.01 else "占位符比例偏高，检查 parse_appmsg 是否覆盖该子类型",
        })

    # 4) manifest 库文件落盘对账（按 records 中 ok/unchanged 逐一核对，不再拿全库数对比分片数）
    if manifests:
        try:
            last = json.loads(manifests[-1].read_text())
            records = last.get("records") or []
            expected_rels = [
                r.get("rel") or r.get("relative_path") or ""
                for r in records
                if r.get("status") in ("ok", "unchanged") and (r.get("rel") or r.get("relative_path"))
            ]
            missing_on_disk = [rel for rel in expected_rels if not (decrypted / rel).exists()]
            if missing_on_disk:
                issues.append({
                    "kind": "manifest_files_missing",
                    "severity": "high",
                    "missing_count": len(missing_on_disk),
                    "sample": missing_on_disk[:5],
                    "hint": "最新解密清单里的库在磁盘上缺失，跑 wx refresh --full 补齐",
                })
        except Exception:
            pass

    high = [i for i in issues if i.get("severity") == "high"]
    return {
        "checked_manifests": [p.name for p in manifests],
        "issues": issues,
        "high_severity": len(high),
        "verdict": "ok" if not high else f"{len(high)} 项需处理",
    }


def cmd_doctor(args) -> tuple[dict, dict]:
    decrypted, vault = vault_paths()
    started = time.time()
    expected = ["contact/contact.db", "session/session.db", "sns/sns.db",
                "favorite/favorite.db", "message/message_resource.db", "message/media_0.db"]
    present = [rel for rel in expected if (decrypted / rel).exists()]
    shards = si.message_shard_dbs(decrypted) if decrypted.exists() else []
    keys_file = Path("~/.config/wechat-keys.json").expanduser()
    keys: dict = {}
    keys_readable = True
    keys_exists = True
    try:
        keys_exists = keys_file.exists()
    except PermissionError:
        keys_exists = False
    if keys_exists:
        try:
            keys = json.loads(keys_file.read_text())
        except PermissionError:
            keys_readable = False
        except Exception:
            keys = {}
    else:
        keys_readable = False if READER_MODE else keys_exists
    contacts = 0
    try:
        contacts = len(vc.load_contacts(decrypted)[0])
    except Exception:
        pass
    stamp = decrypted_at(vault)
    age_minutes = None
    if stamp:
        try:
            age_minutes = round((dt.datetime.now() - dt.datetime.fromisoformat(stamp)).total_seconds() / 60, 1)
        except ValueError:
            pass
    data = {
        "vault": str(decrypted),
        "vault_ok": bool(shards),
        "decrypted_at": stamp,
        "vault_age_minutes": age_minutes,
        "stale": (age_minutes is not None and age_minutes > 30),
        "wechat_running": wechat_running(),
        "keys": {"file": str(keys_file), "exists": keys_exists,
                 "readable": keys_readable, "count": len(keys),
                 "note": "" if keys_readable else "reader 沙箱内不可读，属预期（解密由本地负责）"},
        "reader_mode": READER_MODE,
        "sandboxed": os.environ.get("WX_SANDBOXED") == "1",
        "databases": {"present": len(present) + len(shards), "expected": len(expected) + len(shards) or len(expected),
                      "missing": [rel for rel in expected if rel not in present]},
        "message_shards": [p.name for p in shards],
        "contacts_loaded": contacts,
        "integrity": integrity_checks(decrypted, vault),
        "search_index": si.index_status(decrypted, vault),
        "python": sys.executable,
        "skill_dir": str(SKILL_DIR),
    }
    return data, {}


def find_db_base(config: dict) -> Path:
    path = config.get("db_base_path")
    if path:
        return Path(path).expanduser()
    wxid = config.get("wxid")
    if not wxid:
        raise WxError("BAD_ARGUMENT", "配置里没有 db_base_path/wxid",
                      ["在 ~/.config/wechat-local-vault.json 里补上"])
    return (Path("~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files").expanduser()
            / wxid / "db_storage")


def try_key(db_path: Path, key_hex: str) -> bool:
    """用密钥解第 0 页，page size 正确即视为有效（SQLCipher 通用做法）。"""
    from Crypto.Cipher import AES  # 仅校验时需要

    with db_path.open("rb") as f:
        page = f.read(4096)
    if len(page) < 4096:
        return False
    iv = page[4096 - 80:4096 - 64]
    plain = AES.new(bytes.fromhex(key_hex[:64]), AES.MODE_CBC, iv).decrypt(page[16:4096 - 80])
    return plain[:2] == b"\x10\x00"


def key_missing_error() -> WxError:
    return WxError("KEY_MISSING", "没有可用密钥，无法解密",
                   ["跑 wx key（需要人工扫码登录）", "或先确认 ~/.config/wechat-keys.json 存在"])


def cmd_refresh(args) -> tuple[dict, dict]:
    decrypted, vault = vault_paths()
    mode = "full" if args.full else "incremental"
    script = SKILL_DIR / "scripts/decrypt_all_dbs.py"
    if not script.exists():
        raise WxError("DEPENDENCY_MISSING", f"找不到解密脚本：{script}")

    # 前置守卫：没有完全磁盘访问权限时**绝不能**跑解密。
    # 上游 decrypt_all_dbs.py 在单库失败时会删掉已解密的旧副本，
    # 权限不足会导致整库被清空（2026-12-03 01:01 已发生过一次）。
    config = vc.load_config()
    db_path = config.get("db_base_path")
    if not db_path:
        raise WxError("BAD_ARGUMENT", "配置里没有 db_base_path",
                      ["在 ~/.config/wechat-local-vault.json 里补上 db_base_path"])
    db_base = Path(db_path).expanduser()
    try:
        os.listdir(db_base)
    except PermissionError:
        raise WxError(
            "PERMISSION_DENIED",
            f"当前进程读不到微信容器：{db_base}",
            ["这需要「完全磁盘访问权限」（macOS TCC）",
             "不要在本进程里跑 refresh —— 上游脚本失败时会删除已解密副本",
             "改用获授权的终端执行，或让有权限的进程定时刷新"],
            db_base=str(db_base), pid=os.getpid(),
        ) from None
    except OSError as exc:
        raise WxError("INTERNAL", f"检查微信容器失败：{exc}") from None
    proc = subprocess.run([str(VENV_PY), str(script), "--mode", mode],
                          capture_output=True, text=True)
    tail = (proc.stdout or "").strip().splitlines()[-3:]
    data = {
        "mode": mode,
        "returncode": proc.returncode,
        "tail": tail,
        "decrypted_at": decrypted_at(vault),
        "vault": str(decrypted),
    }
    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip().splitlines()[-5:]
        raise WxError("INTERNAL", "解密失败", ["看 stderr_tail", "可能需要重新抓 key：wx key"],
                      stderr_tail=stderr, stdout_tail=tail)
    # 若本地搜索索引已存在，自动增量同步（失败不影响 refresh 退出码）
    if si.index_db_path(vault).exists():
        try:
            data["index"] = si.build_or_update_index(decrypted, vault, rebuild=False)
        except Exception as exc:
            data["index"] = {"error": str(exc), "hint": "可手动跑 wx index --build 补建"}
    return data, {}


def cmd_chats(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    rows = vc.session_rows(decrypted, args.unread, args.limit)
    start_ts, end_ts = window(args.since, args.until, args.hours)
    if start_ts is not None:
        rows = [r for r in rows if r["timestamp"] >= start_ts]
    if end_ts is not None:
        rows = [r for r in rows if r["timestamp"] <= end_ts]
    return {"count": len(rows), "chats": rows}, {}


def cmd_find(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    _, vault = vault_paths()
    contacts, _ = vc.load_contacts(decrypted)
    if getattr(args, "groups_only", False) and getattr(args, "contacts_only", False):
        raise WxError("BAD_ARGUMENT", "--groups-only 与 --contacts-only 不能同时使用")
    q = (args.query or "").strip().lower()
    pool = list(contacts.values())
    if q:
        pool = [
            c for c in pool
            if any(q in str(c.get(f) or "").lower() for f in ("display_name", "remark", "nick_name", "alias", "username"))
        ]
    if getattr(args, "groups_only", False):
        pool = [c for c in pool if c["is_group"]]
    elif getattr(args, "contacts_only", False):
        pool = [c for c in pool if not c["is_group"] and not c.get("is_subscription")]

    sort_by = getattr(args, "sort", "name")
    stats_map = si.load_chat_stats_map(decrypted, vault) if (sort_by in ("messages", "recent") or si.index_db_path(vault).exists()) else {}

    if sort_by == "messages":
        pool.sort(key=lambda c: (-stats_map.get(c["username"], {}).get("msg_count", 0),
                                 -stats_map.get(c["username"], {}).get("last_ts", 0),
                                 c["display_name"]))
    elif sort_by == "recent":
        pool.sort(key=lambda c: (-stats_map.get(c["username"], {}).get("last_ts", 0),
                                 -stats_map.get(c["username"], {}).get("msg_count", 0),
                                 c["display_name"]))
    else:
        pool.sort(key=lambda c: (not c["is_group"], c["display_name"]))

    items = []
    for c in pool[: args.limit]:
        item: dict = {
            "display_name": c["display_name"],
            "username": c["username"],
            "is_group": c["is_group"],
            "remark": c.get("remark", ""),
            "nick_name": c.get("nick_name", ""),
        }
        st_info = stats_map.get(c["username"])
        if st_info:
            if st_info.get("msg_count"):
                item["msg_count"] = st_info["msg_count"]
            if st_info.get("last_ts"):
                item["last_time"] = dt.datetime.fromtimestamp(st_info["last_ts"]).strftime("%Y-%m-%d %H:%M:%S")
        items.append(item)

    if not items:
        raise WxError("CHAT_NOT_FOUND", f"没有匹配「{args.query}」的会话",
                      ["换更短的关键词", "或 wx chats 看最近会话"])
    return {"query": args.query or "", "sort": sort_by, "count": len(items),
            "ambiguous": len(items) > 1, "candidates": items}, {}


def _safe_row_to_message(
    row,
    db_name: str,
    table: str,
    chat: dict,
    contacts: dict[str, dict],
    name2id: dict[int, str],
    resolve_media: bool = False,
    db_dir: Path | None = None,
) -> dict:
    """解码单行消息：保留上游结构与媒体路径，并用安全前缀解析防止 `:\\n` 正文被误截。"""
    msg = vc.row_to_message(row, db_name, table, chat, contacts, name2id, resolve_media, db_dir)
    base_type, _ = vc.split_msg_type(row["local_type"])
    if base_type in (1, 49, 10000, 10002):
        su, snd, text, url, parsed = si.decode_and_enrich_row(row, db_name, table, chat, contacts, name2id)
        msg["sender_username"] = su
        msg["sender"] = snd
        msg["content"] = text
        if url:
            msg["url"] = url
        if parsed:
            msg.update(parsed)
            if parsed.get("appmsg_type"):
                msg["type"] = parsed["appmsg_type"]
    return msg


def _collect_chat_rows(
    decrypted: Path,
    chat: dict,
    start_ts: int | None,
    end_ts: int | None,
    limit: int,
    offset: int,
    type_name: str | None,
    resolve_media: bool = False,
    *,
    from_start: bool = False,
    sender_query: str | None = None,
) -> list[dict]:
    """读取单会话消息：支持正向/逆向分页、扩展 appmsg 子类型与 --sender 过滤。"""
    contacts, _ = vc.load_contacts(decrypted)
    db_dir = vc.resolve_db_dir()
    table = vc.message_table(chat["username"])
    rows: list[dict] = []
    sender_spec = si.SearchSpec(sender_query=sender_query) if sender_query else None
    order_dir = "ASC" if from_start else "DESC"
    # 有 sender 过滤时不能提前 SQL LIMIT，否则会截掉该发送者的历史
    sql_limit = None if sender_spec else (limit + offset)

    for db_path in si.message_shard_dbs(decrypted):
        con = vc.connect(db_path)
        try:
            if not vc.table_exists(con, table):
                continue
            cols = vc.message_columns(con, table)
            ts_col = cols.get("create_time") or "create_time"
            lid_col = cols.get("local_id") or "local_id"
            lt_col = cols.get("local_type")
            select_parts = []
            for key in ("local_id", "server_id", "local_type", "create_time",
                        "real_sender_id", "message_content", "compress_content", "compression_flag"):
                c = cols.get(key)
                select_parts.append(f"{c} AS {key}" if c else f"NULL AS {key}")
            clauses: list[str] = []
            params: list = []
            if start_ts is not None and cols.get("create_time"):
                clauses.append(f"{ts_col} >= ?")
                params.append(start_ts)
            if end_ts is not None and cols.get("create_time"):
                clauses.append(f"{ts_col} <= ?")
                params.append(end_ts)
            if type_name and lt_col:
                tc, tp = si.sql_type_clause(lt_col, type_name)
                clauses.extend(tc)
                params.extend(tp)
            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            sql = f"SELECT {', '.join(select_parts)} FROM [{table}] {where_sql} ORDER BY {ts_col} {order_dir}, {lid_col} {order_dir}"
            if sql_limit is not None:
                sql += " LIMIT ?"
                params.append(sql_limit)
            name2id = vc.load_name2id(con)
            for row in con.execute(sql, params):
                msg = _safe_row_to_message(row, db_path.name, table, chat, contacts, name2id, resolve_media, db_dir)
                if not si.matches_extended_type(msg["local_type"], type_name):
                    continue
                if sender_spec and not sender_spec.matches_sender(msg.get("sender", ""), msg.get("sender_username", ""), contacts):
                    continue
                rows.append(msg)
        finally:
            con.close()

    rows.sort(key=lambda item: (item["timestamp"], int(item["local_id"] or 0)), reverse=not from_start)
    page = rows[offset : offset + limit]
    page.sort(key=lambda item: (item["timestamp"], int(item["local_id"] or 0)))
    return page


def cmd_history(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    chat = resolve(args.chat, decrypted)
    start_ts, end_ts = window(args.since, args.until, args.hours)
    media_disabled = READER_MODE and getattr(args, "media", False)
    from_start = bool(getattr(args, "from_start", False) or getattr(args, "order", "desc") == "asc")
    rows = _collect_chat_rows(
        decrypted, chat, start_ts, end_ts, args.limit, args.offset,
        args.type, args.media and not media_disabled,
        from_start=from_start, sender_query=getattr(args, "sender", None),
    )
    normalize_system(rows)
    filled = load_raw_contents(decrypted, rows)
    projected = project_messages(rows, brief=getattr(args, "brief", False), fields=getattr(args, "fields", None))
    data = {
        "chat": chat["display_name"],
        "username": chat["username"],
        "is_group": chat["is_group"],
        "order": "asc" if from_start else "desc",
        "count": len(projected),
        "messages": projected,
    }
    meta = {"window": {"start": args.since or "", "end": args.until or "", "hours": args.hours,
                       "from_start": from_start}}
    if filled:
        meta["appmsg_enriched"] = filled
    if media_disabled:
        meta["media_hints_disabled"] = "reader 沙箱不可读微信容器；附件路径提示已关闭"
    return data, meta


def _fetch_context_rows(
    decrypted: Path,
    chat: dict,
    *,
    around_id: int | None = None,
    db_name: str | None = None,
    around_ts: int | None = None,
    before: int = 15,
    after: int = 25,
) -> tuple[dict, list[dict], int]:
    """以某条消息或时间戳为锚点，按条数取前后邻近消息（支持跨分片）。"""
    contacts, _ = vc.load_contacts(decrypted)
    table = vc.message_table(chat["username"])
    shard_paths = []
    for p in si.message_shard_dbs(decrypted):
        con = vc.connect(p)
        try:
            if vc.table_exists(con, table):
                shard_paths.append(p)
        finally:
            con.close()
    if not shard_paths:
        raise WxError("NO_RESULT", f"会话「{chat['display_name']}」没有本地消息表")

    # 1) 定位锚点
    anchors: list[dict] = []
    for p in shard_paths:
        if db_name and p.name != db_name:
            continue
        con = vc.connect(p)
        try:
            cols = vc.message_columns(con, table)
            ts_col = cols.get("create_time") or "create_time"
            lid_col = cols.get("local_id") or "local_id"
            select_parts = [f"{cols[k]} AS {k}" if cols.get(k) else f"NULL AS {k}"
                            for k in ("local_id", "server_id", "local_type", "create_time",
                                      "real_sender_id", "message_content", "compress_content", "compression_flag")]
            name2id = vc.load_name2id(con)
            if around_id is not None:
                row = con.execute(f"SELECT {', '.join(select_parts)} FROM [{table}] WHERE {lid_col} = ?", (around_id,)).fetchone()
                if row:
                    anchors.append(_safe_row_to_message(row, p.name, table, chat, contacts, name2id))
            elif around_ts is not None:
                for op, direction in (("<=", "DESC"), (">=", "ASC")):
                    row = con.execute(
                        f"SELECT {', '.join(select_parts)} FROM [{table}] WHERE {ts_col} {op} ? "
                        f"ORDER BY {ts_col} {direction}, {lid_col} {direction} LIMIT 1",
                        (around_ts,),
                    ).fetchone()
                    if row:
                        anchors.append(_safe_row_to_message(row, p.name, table, chat, contacts, name2id))
        finally:
            con.close()

    if not anchors:
        raise WxError("NO_RESULT", "找不到匹配的锚点消息",
                      ["确认 --around-id / --around-time 与会话一致"])
    if around_id is not None and len(anchors) > 1:
        raise WxError(
            "BAD_ARGUMENT",
            f"local_id={around_id} 在多个分片中都存在，请加 --db 指定分片",
            [f"可选分片：{', '.join(a['db'] for a in anchors)}", "或改用 --around-time"],
            candidates=[{"db": a["db"], "time": a["time"], "content": a["content"][:80]} for a in anchors],
        )
    if around_ts is not None:
        anchor = min(anchors, key=lambda m: (abs(m["timestamp"] - around_ts), m["timestamp"], int(m["local_id"] or 0)))
    else:
        anchor = anchors[0]

    a_ts = anchor["timestamp"]
    a_key = (anchor["db"], int(anchor["local_id"] or 0))
    a_sort = (a_ts, anchor["db"], int(anchor["local_id"] or 0))

    # 2) 拉取锚点前 before 条、后 after 条（跨分片合并排序后截断）
    before_pool: list[dict] = []
    after_pool: list[dict] = []
    pad = 10
    for p in shard_paths:
        con = vc.connect(p)
        try:
            cols = vc.message_columns(con, table)
            ts_col = cols.get("create_time") or "create_time"
            lid_col = cols.get("local_id") or "local_id"
            select_parts = [f"{cols[k]} AS {k}" if cols.get(k) else f"NULL AS {k}"
                            for k in ("local_id", "server_id", "local_type", "create_time",
                                      "real_sender_id", "message_content", "compress_content", "compression_flag")]
            name2id = vc.load_name2id(con)
            if before > 0:
                for row in con.execute(
                    f"SELECT {', '.join(select_parts)} FROM [{table}] WHERE {ts_col} <= ? "
                    f"ORDER BY {ts_col} DESC, {lid_col} DESC LIMIT ?",
                    (a_ts, before + pad),
                ):
                    m = _safe_row_to_message(row, p.name, table, chat, contacts, name2id)
                    m_key = (m["db"], int(m["local_id"] or 0))
                    m_sort = (m["timestamp"], m["db"], int(m["local_id"] or 0))
                    if m_key != a_key and m_sort < a_sort:
                        before_pool.append(m)
            if after > 0:
                for row in con.execute(
                    f"SELECT {', '.join(select_parts)} FROM [{table}] WHERE {ts_col} >= ? "
                    f"ORDER BY {ts_col} ASC, {lid_col} ASC LIMIT ?",
                    (a_ts, after + pad),
                ):
                    m = _safe_row_to_message(row, p.name, table, chat, contacts, name2id)
                    m_key = (m["db"], int(m["local_id"] or 0))
                    m_sort = (m["timestamp"], m["db"], int(m["local_id"] or 0))
                    if m_key != a_key and m_sort > a_sort:
                        after_pool.append(m)
        finally:
            con.close()

    before_pool.sort(key=lambda m: (m["timestamp"], m["db"], int(m["local_id"] or 0)), reverse=True)
    before_msgs = list(reversed(before_pool[:before]))
    after_pool.sort(key=lambda m: (m["timestamp"], m["db"], int(m["local_id"] or 0)))
    after_msgs = after_pool[:after]

    anchor["anchor"] = True
    combined = before_msgs + [anchor] + after_msgs
    normalize_system(combined)
    load_raw_contents(decrypted, combined)
    return anchor, combined, len(before_msgs)


def cmd_context(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    if (args.around_id is None) == (not args.around_time):
        raise WxError("BAD_ARGUMENT", "必须在 --around-id 与 --around-time 之间二选一",
                      ["例：wx context <chat> --around-time '2026-05-15 17:17' --before 10 --after 25",
                       "或：wx context <chat> --around-id 12345 --db message_1.db"])
    chat = resolve(args.chat, decrypted)
    around_ts = parse_time(args.around_time) if args.around_time else None
    anchor, combined, anchor_idx = _fetch_context_rows(
        decrypted, chat,
        around_id=args.around_id, db_name=args.db, around_ts=around_ts,
        before=max(0, args.before), after=max(0, args.after),
    )
    projected = project_messages(combined, brief=getattr(args, "brief", False), fields=getattr(args, "fields", None))
    data = {
        "chat": chat["display_name"],
        "username": chat["username"],
        "is_group": chat["is_group"],
        "anchor": {"db": anchor["db"], "local_id": anchor["local_id"],
                   "time": anchor["time"], "timestamp": anchor["timestamp"]},
        "anchor_index": anchor_idx,
        "before": anchor_idx,
        "after": len(combined) - anchor_idx - 1,
        "count": len(projected),
        "messages": projected,
    }
    return data, {}


def cmd_index(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    _, vault = vault_paths()
    if args.build or args.rebuild:
        if READER_MODE:
            raise WxError("READER_FORBIDDEN", "reader 沙箱只读，不能构建或重建索引",
                          ["请在本机终端执行：wx index --build"])
        result = si.build_or_update_index(decrypted, vault, rebuild=bool(args.rebuild))
        return result, {}
    return si.index_status(decrypted, vault), {}


def cmd_search(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    _, vault = vault_paths()
    keyword = (args.keyword or "").strip()
    and_terms = getattr(args, "and_terms", None) or []
    any_terms = getattr(args, "any_terms", None) or []
    not_terms = getattr(args, "not_terms", None) or []
    regex_pat = getattr(args, "regex", None) or ""
    sender_q = getattr(args, "sender", None) or ""

    if not any((keyword, and_terms, any_terms, regex_pat, sender_q, args.type)):
        raise WxError("BAD_ARGUMENT", "至少提供一个检索条件（keyword / --and / --any / --regex / --sender / --type）",
                      ["例：wx search Gemini --and 插件 --since 2026-01-01",
                       "或：wx search --chat <群> --sender <人名> --since 2026-01-01"])
    if regex_pat:
        try:
            re.compile(regex_pat, re.I)
        except re.error as exc:
            raise WxError("BAD_ARGUMENT", f"正则表达式语法错误：{exc}") from None

    start_ts, end_ts = window(args.since, args.until, args.hours)
    if start_ts is None and end_ts is None:
        start_ts = int(time.time()) - 7 * 86400
        auto_window = True
    else:
        auto_window = False
    stop = end_ts or int(time.time())

    contacts, _ = vc.load_contacts(decrypted)
    targets = [resolve(q, decrypted) for q in args.chat] if args.chat else None
    chat_usernames = {c["username"] for c in targets} if targets else None

    spec = si.SearchSpec(
        keyword=keyword,
        and_terms=and_terms,
        any_terms=any_terms,
        not_terms=not_terms,
        regex_pattern=regex_pat,
        sender_query=sender_q,
        type_name=args.type,
        start_ts=start_ts,
        end_ts=end_ts,
        chat_usernames=chat_usernames,
    )

    can_use_index = (
        not getattr(args, "no_index", False)
        and (not args.type or si.EXTENDED_TYPE_FILTERS[args.type][0] in si.INDEXED_BASE_TYPES)
    )

    results: list[dict] = []
    engine_meta: dict = {}
    partial = False
    scanned = 0
    slice_count = 1
    slice_days = max(1, args.slice_days)
    used_index = False

    if can_use_index:
        try:
            results, engine_meta = si.search_via_index(
                decrypted, vault, spec, contacts, reader_mode=READER_MODE
            )
            used_index = True
            scanned = engine_meta.get("candidates_checked", 0)
        except FileNotFoundError:
            used_index = False

    if not used_index:
        # 直扫回退：单会话默认全扫不截断（除非显式传 --per-slice）；全库按切片扫描并严格上报 partial
        explicit_per_slice = getattr(args, "per_slice", None)
        if targets and explicit_per_slice is None:
            slices = None
            per_slice = None
            slice_count = 1
        else:
            slices_list: list[tuple[int | None, int | None]] = []
            cur = start_ts
            while cur < stop:
                nxt = min(cur + slice_days * 86400, stop)
                slices_list.append((cur, nxt))
                cur = nxt
            slices = slices_list or [(start_ts, stop)]
            slice_count = len(slices)
            per_slice = explicit_per_slice if explicit_per_slice is not None else 5000

        results, engine_meta = si.search_direct_scan(
            decrypted, spec, contacts,
            per_slice=per_slice,
            max_scan=args.max_scan,
            slices=slices,
        )
        partial = bool(engine_meta.get("partial", False))
        scanned = int(engine_meta.get("scanned_messages", 0))

    # 去重：同一消息按 (chat_username, db, local_id)
    seen: set[tuple] = set()
    deduped: list[dict] = []
    for m in results:
        key = (m.get("chat_username") or m.get("username"), m.get("db"), m.get("local_id"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(m)

    group_by = getattr(args, "group_by", None)
    meta: dict = {
        "window": {
            "start": dt.datetime.fromtimestamp(start_ts).isoformat(timespec="seconds"),
            "end": dt.datetime.fromtimestamp(stop).isoformat(timespec="seconds"),
            "slices": slice_count,
            "slice_days": slice_days,
            "auto_7d": auto_window,
        },
        "engine": engine_meta.get("engine", "direct_scan"),
        "scanned_messages": scanned,
        "note": "partial=true 表示触发扫描或切片上限，结果不完整",
    }
    if engine_meta.get("fts_query"):
        meta["fts_query"] = engine_meta["fts_query"]
    if engine_meta.get("truncated_reasons"):
        meta["truncated_reasons"] = engine_meta["truncated_reasons"]
    if engine_meta.get("truncated_slices"):
        meta["truncated_slices"] = engine_meta["truncated_slices"]
    if not used_index and not getattr(args, "no_index", False) and not si.index_db_path(vault).exists():
        meta["hint"] = "尚未建立本地 FTS5 索引，跑 wx index --build 可将全库检索提速百倍并避免扫描截断"

    if group_by == "chat":
        buckets: dict[str, dict] = {}
        for m in deduped:
            u = m.get("chat_username") or ""
            b = buckets.get(u)
            if b is None:
                buckets[u] = {
                    "chat": m.get("chat") or u,
                    "chat_username": u,
                    "is_group": "@chatroom" in u,
                    "count": 1,
                    "first_ts": m["timestamp"],
                    "last_ts": m["timestamp"],
                    "first_time": m["time"],
                    "last_time": m["time"],
                    "sample": (m.get("content") or "")[:140],
                }
            else:
                b["count"] += 1
                if m["timestamp"] < b["first_ts"]:
                    b["first_ts"] = m["timestamp"]
                    b["first_time"] = m["time"]
                if m["timestamp"] > b["last_ts"]:
                    b["last_ts"] = m["timestamp"]
                    b["last_time"] = m["time"]
                    b["sample"] = (m.get("content") or "")[:140]
        groups = sorted(buckets.values(), key=lambda g: (-g["count"], -g["last_ts"]))
        for g in groups:
            g.pop("first_ts", None)
            g.pop("last_ts", None)
        page_groups = groups[: args.limit]
        data = {
            "keyword": keyword,
            "group_by": "chat",
            "chat_count": len(groups),
            "count": len(page_groups),
            "total_matched": len(deduped),
            "partial": partial,
            "groups": page_groups,
        }
        return data, meta

    deduped.sort(key=lambda m: (m["timestamp"], int(m.get("local_id") or 0)), reverse=True)
    page = deduped[: args.limit]
    page.sort(key=lambda m: (m["timestamp"], int(m.get("local_id") or 0)))

    ctx_n = min(max(0, getattr(args, "context", 0)), 20)
    if ctx_n > 0:
        # 防止大结果集展开上下文撑爆输出：最多展开前 20 条命中
        for m in page[:20]:
            u = m.get("chat_username") or ""
            chat_obj = contacts.get(u) or {"username": u, "display_name": m.get("chat") or u, "is_group": "@chatroom" in u}
            try:
                _, ctx_rows, a_idx = _fetch_context_rows(
                    decrypted, chat_obj,
                    around_id=int(m["local_id"]), db_name=m.get("db"),
                    before=ctx_n, after=ctx_n,
                )
                m["context"] = {"before": ctx_rows[:a_idx], "after": ctx_rows[a_idx + 1 :]}
            except Exception:
                pass

    projected = project_messages(page, brief=getattr(args, "brief", False), fields=getattr(args, "fields", None))
    data = {
        "keyword": keyword,
        "count": len(projected),
        "total_matched": len(deduped),
        "partial": partial,
        "messages": projected,
    }
    return data, meta


def cmd_stats(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    chat = resolve(args.chat, decrypted)
    start_ts, end_ts = window(args.since, args.until, args.hours)
    stats = vc.collect_stats(decrypted, chat, start_ts, end_ts)
    data = {"chat": chat["display_name"], "username": chat["username"],
            "is_group": chat["is_group"], **stats}
    return data, {}


def cmd_export(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    chat = resolve(args.chat, decrypted)
    start_ts, end_ts = window(args.since, args.until, args.hours)
    rows = _collect_chat_rows(
        decrypted, chat, start_ts, end_ts, args.limit, 0, args.type,
        args.media and not READER_MODE,
    )
    normalize_system(rows)
    load_raw_contents(decrypted, rows)
    if args.doc_format == "markdown":
        body = vc.render_export_markdown(chat, rows, args.since, args.until)
        suffix = "md"
    else:
        body = vc.render_messages_text(rows)
        suffix = "txt"
    text = body.rstrip() + "\n"
    if args.inline:
        return {"chat": chat["display_name"], "count": len(rows),
                "doc_format": args.doc_format, "content": text}, {"truncated_by_limit": len(rows) >= args.limit}
    out = Path(args.out).expanduser() if args.out else (
        DEFAULT_EXPORTS / f"{dt.datetime.now():%Y%m%d-%H%M%S}-{vc.safe_name(chat['display_name'])}.{suffix}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    placeholders = sum(1 for m in rows if si.is_unparsed_placeholder(m))
    meta = {"truncated_by_limit": len(rows) >= args.limit}
    if placeholders:
        meta["unresolved_placeholders"] = placeholders
        meta["hint"] = "仍有 appmsg 未解析；若比例高，检查 parse_appmsg 是否覆盖该子类型"
    return {"chat": chat["display_name"], "count": len(rows), "path": str(out),
            "bytes": out.stat().st_size}, meta


def cmd_pull(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    _, vault = vault_paths()
    end_ts = parse_time(args.until, end_of_day=True) or int(time.time())
    start_ts = parse_time(args.since) or (end_ts - args.hours * 3600)
    payload = lm.collect_window(decrypted, vault, start_ts, end_ts, args.limit_per_chat, args.min_count)
    payload["window"]["label"] = (
        f"{dt.datetime.fromtimestamp(start_ts):%Y-%m-%d %H:%M} ~ "
        f"{dt.datetime.fromtimestamp(end_ts):%Y-%m-%d %H:%M}")
    if args.save:
        out_dir = Path(args.out).expanduser()
        out_dir.mkdir(parents=True, exist_ok=True)
        tag = f"{dt.datetime.fromtimestamp(start_ts):%m%d}-{dt.datetime.fromtimestamp(end_ts):%m%d}"
        json_path = out_dir / f"all-chats-{dt.datetime.now():%Y%m%d-%H%M}-{tag}.json"
        md_path = json_path.with_suffix(".md")
        json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        md_path.write_text(lm.render_markdown(payload, payload["window"]["label"]), encoding="utf-8")
        payload["saved"] = {"json": str(json_path), "markdown": str(md_path)}
    return payload, {}


def cmd_calls(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    config = vc.load_config()
    contacts, _ = vc.load_contacts(decrypted)
    chat = resolve(args.chat, decrypted)
    start_ts, end_ts = window(args.since, args.until, args.hours)
    records = cl.collect_calls(decrypted, config, contacts, chat, start_ts, end_ts,
                               args.duration_min, args.limit)
    data = {"chat": chat["display_name"], "username": chat["username"],
            "summary": cl.summarize(records), "calls": records}
    return data, {}


def cmd_voice(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    import export_voice as ev
    contacts, _ = vc.load_contacts(decrypted)
    chat = None
    if args.chat:
        chat = resolve(args.chat, decrypted)
    elif not args.all_chats:
        raise WxError("BAD_ARGUMENT", "需要 --chat 或 --all-chats")
    start_ts = ev.parse_day(args.since)
    end_ts = ev.parse_day(args.until)
    planned = ev.plan(decrypted, chat, start_ts, end_ts, args.limit)
    by_chat = [{"chat": contacts.get(u, {}).get("display_name") or u, "username": u, "count": n}
               for u, n in sorted(planned["by_chat"].items(), key=lambda x: -x[1])]
    data = {"pending": len(planned["rows"]), "by_chat": by_chat[:20], "dry_run": args.dry_run}
    if not args.dry_run:
        out_root = Path(args.out).expanduser()
        senders = ev.sender_index(decrypted, chat, start_ts, end_ts) if chat else {}
        summary = ev.export_records(planned, chat, contacts, out_root, args.audio_format, args.force, senders)
        data["result"] = summary
    return data, {"audio_dir": str(Path(args.out).expanduser())}


def cmd_digest(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    chat = resolve(args.chat, decrypted)
    if not chat["is_group"]:
        raise WxError("BAD_ARGUMENT", f"{chat['display_name']} 不是群聊，digest 只支持群",
                      ["用 wx find <关键词> 确认是群", "单人会话请用 wx history"])
    if not args.data_root:
        raise WxError("BAD_ARGUMENT", "必须显式传 --data-root（不允许落在项目目录内）",
                      ["例：--data-root ~/Documents/wechat-digests"])
    script = SKILL_DIR / "scripts/vault_cli.py"
    cmd = [str(VENV_PY), str(script), "digest-source", chat["username"],
           "--data-root", str(Path(args.data_root).expanduser()), "--format", "json"]
    if args.start:
        cmd += ["--start", args.start]
    if args.end:
        cmd += ["--end", args.end]
    if args.since_last:
        cmd += ["--since-last"]
    if args.limit:
        cmd += ["--limit", str(args.limit)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise WxError("INTERNAL", "digest-source 失败",
                      ["看 detail"], detail=(proc.stderr or proc.stdout or "")[-800:])
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise WxError("INTERNAL", "digest-source 输出不是 JSON", detail=proc.stdout[-500:]) from None
    return payload, {}


def cmd_moments(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    contacts, _ = vc.load_contacts(decrypted)
    usernames = set(args.username or [])
    if args.name:
        q = args.name.lower()
        for c in contacts.values():
            if any(q in str(c.get(f) or "").lower() for f in ("username", "display_name", "remark", "nick_name", "alias")):
                usernames.add(c["username"])
    if not usernames:
        raise WxError("BAD_ARGUMENT", "需要 --name 或 --username",
                      ["先 wx find <人名> 拿 username，避免同名误判"])
    sns_db = decrypted / "sns/sns.db"
    if not sns_db.exists():
        raise WxError("VAULT_MISSING", f"找不到 {sns_db}", ["wx refresh --full"])
    start_ts, end_ts = window(args.since, args.until, None)
    posts = []
    con = vc.connect(sns_db)
    try:
        placeholders = ",".join("?" for _ in usernames)
        for row in con.execute(f"SELECT tid, user_name, content FROM SnsTimeLine WHERE user_name IN ({placeholders})",
                               tuple(usernames)):
            if not row["content"]:
                continue
            try:
                post = vc.parse_moment(row["content"], str(row["tid"]), str(row["user_name"]))
            except Exception:
                continue
            if start_ts and (not post["timestamp"] or post["timestamp"] < start_ts):
                continue
            if end_ts and (not post["timestamp"] or post["timestamp"] > end_ts):
                continue
            if args.keyword and args.keyword.lower() not in json.dumps(post, ensure_ascii=False).lower():
                continue
            post["display_name"] = vc.display_name(post["username"], contacts)
            posts.append(post)
    finally:
        con.close()
    posts.sort(key=lambda p: p["timestamp"], reverse=True)
    return {"count": len(posts[: args.limit]), "moments": posts[: args.limit]}, {}


def cmd_favorites(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    fav_db = decrypted / "favorite/favorite.db"
    if not fav_db.exists():
        raise WxError("VAULT_MISSING", f"找不到 {fav_db}", ["wx refresh --full"])
    contacts, _ = vc.load_contacts(decrypted)
    where, params = [], []
    if args.type:
        where.append("type = ?")
        params.append(vc.FAVORITE_TYPE_FILTERS[args.type])
    if args.query:
        where.append("content LIKE ?")
        params.append(f"%{args.query}%")
    where_sql = f"WHERE {' AND '.join(where)}" if where else ""
    rows = []
    con = vc.connect(fav_db)
    try:
        if not vc.table_exists(con, "fav_db_item"):
            raise WxError("VAULT_MISSING", "favorite.db 没有 fav_db_item 表")
        for row in con.execute(
            f"SELECT local_id, type, update_time, content, fromusr, realchatname FROM fav_db_item "
            f"{where_sql} ORDER BY update_time DESC LIMIT ?", (*params, args.limit)
        ):
            ts = int(row["update_time"] or 0)
            fav_type = int(row["type"] or 0)
            rows.append({
                "id": row["local_id"],
                "type": vc.FAVORITE_TYPE_MAP.get(fav_type, f"type={fav_type}"),
                "time": dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else "",
                "summary": vc.parse_favorite(row["content"] or "", fav_type),
                "from": vc.display_name(str(row["fromusr"] or ""), contacts) if row["fromusr"] else "",
                "source_chat": vc.display_name(str(row["realchatname"] or ""), contacts) if row["realchatname"] else "",
            })
    finally:
        con.close()
    return {"count": len(rows), "favorites": rows}, {}


def cmd_scan(args) -> tuple[dict, dict]:
    decrypted = ensure_vault()
    if args.find_tables:
        hits = st.find_tables(decrypted, args.find_tables)
        return {"keyword": args.find_tables, "count": len(hits), "hits": hits}, {}
    if not args.type and args.local_type is None:
        raise WxError("BAD_ARGUMENT", "需要 --type / --local-type / --find-tables")
    base_type = args.local_type if args.local_type is not None else vc.MESSAGE_TYPE_FILTERS[args.type][0]
    chat = resolve(args.chat, decrypted) if args.chat else None
    start_ts, end_ts = window(args.since, args.until, None)
    result = st.scan(decrypted, base_type, args.by, chat, start_ts, end_ts)
    result["label"] = args.type or f"local_type={base_type}"
    return result, {}


def cmd_key(args) -> tuple[dict, dict]:
    """检查密钥有效性；--capture 时调用本机的 grab_keys.py（可选，需要人工扫码）。"""
    keys_file = Path("~/.config/wechat-keys.json").expanduser()
    keys = {}
    if keys_file.exists():
        try:
            keys = json.loads(keys_file.read_text())
        except Exception:
            raise WxError("INTERNAL", f"密钥文件不是合法 JSON：{keys_file}",
                          ["重新抓一次：wx key --capture"]) from None

    if args.capture:
        grab = SCRIPT_DIR / "grab_keys.py"
        if not grab.exists():
            raise WxError("DEPENDENCY_MISSING",
                          "本仓库不含抓密钥脚本（它依赖上游实现，不随本项目分发）",
                          ["用你信任的工具抓出 ~/.config/wechat-keys.json",
                           "或按 docs/BACKEND.md 修复上游 extract_keys.py 后直接用它"])
        if not args.yes:
            raise WxError("BAD_ARGUMENT",
                          "抓 key 需要人工扫码登录副本，不能自动执行",
                          ["确认微信已退出后重试并加 --yes",
                           "流程：killall WeChat → 准备副本 → wx key --capture --yes",
                           "看到副本窗口后扫码登录，并在登录后点开朋友圈与收藏"])
        copy = Path("~/Desktop/WeChat.app").expanduser()
        steps = []
        if not copy.exists():
            prep = SCRIPT_DIR / "prepare-copy.sh"
            proc = subprocess.run(["bash", str(prep)], capture_output=True, text=True)
            steps.append({"step": "prepare-copy", "returncode": proc.returncode,
                          "tail": (proc.stdout or "").strip().splitlines()[-2:]})
            if proc.returncode != 0:
                raise WxError("INTERNAL", "复制/重签名副本失败", ["看 steps"], steps=steps)
        proc = subprocess.run([str(VENV_PY), str(grab),
                               "--duration", str(args.duration)],
                              capture_output=True, text=True)
        steps.append({"step": "capture", "returncode": proc.returncode,
                      "tail": (proc.stdout or "").strip().splitlines()[-6:]})
        if proc.returncode != 0:
            raise WxError("INTERNAL", "抓 key 失败", ["看 steps", "确认副本已扫码登录"],
                          steps=steps, stderr_tail=(proc.stderr or "").strip().splitlines()[-5:])
        return {"captured": True, "steps": steps,
                "next": "wx refresh --full"}, {}

    db_base = find_db_base(vc.load_config())
    alias = {
        "message_0": "message/message_0.db", "message_1": "message/message_1.db",
        "message_2": "message/message_2.db", "message_3": "message/message_3.db",
        "message_fts": "message/message_fts.db", "message_resource": "message/message_resource.db",
        "contact": "contact/contact.db", "session": "session/session.db",
        "sns": "sns/sns.db", "favorite": "favorite/favorite.db",
    }
    valid, invalid, missing = [], [], []
    for name, key_hex in keys.items():
        rel = alias.get(name) if name in alias else (name if name.endswith(".db") else None)
        if not rel:
            continue
        src = db_base / rel
        if not src.exists():
            missing.append(rel)
            continue
        try:
            (valid if try_key(src, key_hex) else invalid).append(rel)
        except Exception:
            invalid.append(rel)
    data = {
        "keys_file": str(keys_file),
        "total": len(keys),
        "usable": len(valid),
        "unusable": invalid,
        "source_missing": missing,
        "db_base": str(db_base),
    }
    if invalid:
        data["advice"] = "有密钥失效（常见于微信升级）；跑 wx key --capture --yes 重抓"
    return data, {}


def cmd_serve(args) -> tuple[dict, dict]:
    import wx_serve

    if args.tunnel_init:
        try:
            res = wx_serve.init_cf_config(
                mode=args.tunnel or "quick",
                protocol=args.tunnel_protocol,
                port=args.port,
                hostname=args.hostname or "",
                tunnel_name=args.tunnel_name or "wx-chat-cli",
                token_file=args.tunnel_token_file,
                config_file=args.tunnel_config,
                tunnel_id=args.tunnel_id or "",
                credentials_file=args.credentials_file or "",
            )
        except (ValueError, FileNotFoundError) as exc:
            raise WxError("BAD_ARGUMENT", str(exc)) from None
        return res, {}

    if args.tunnel_status:
        return wx_serve.tunnel_service_state(), {}

    if args.uninstall_tunnel:
        return {"tunnel": wx_serve.uninstall_tunnel_service()}, {}

    if args.install_tunnel:
        try:
            res = wx_serve.install_tunnel_service(
                mode=args.tunnel,
                protocol=args.tunnel_protocol if args.tunnel_protocol_set else None,
                port=args.port if args.port_set else None,
                allow_write=args.allow_write,
                max_limit=args.max_limit,
                max_workers=args.max_workers,
                timeout=args.timeout,
                no_sandbox=args.no_sandbox,
            )
        except FileNotFoundError as exc:
            raise WxError("DEPENDENCY_MISSING", str(exc),
                          ["安装 cloudflared：brew install cloudflared",
                           "或先跑 wx serve --tunnel-init 生成配置"]) from None
        except ValueError as exc:
            raise WxError("BAD_ARGUMENT", str(exc)) from None
        return res, {}

    if args.keygen:
        ks = wx_serve.get_keystore()
        try:
            key_str, meta = ks.create_key(args.keygen, overwrite=args.rotate)
        except ValueError as exc:
            raise WxError("BAD_ARGUMENT", str(exc)) from None
        except FileExistsError as exc:
            raise WxError("BAD_ARGUMENT", str(exc),
                          [f"如需覆盖轮换请加 --rotate：wx serve --keygen {args.keygen} --rotate",
                           f"或先吊销：wx serve --revoke-key {args.keygen}"]) from None
        remote_url = wx_serve.resolve_public_url() or "https://<your-wx-domain>"
        return {
            "key": key_str,
            "meta": meta,
            "keys_file": str(wx_serve.E2EE_KEYS_FILE),
            "remote": remote_url,
            "client_env": f"export WX_REMOTE={remote_url}\nexport WX_KEY={key_str}",
            "note": "密钥只在此次创建时显示一次，请安全保存到目标设备；运行中的服务会自动热加载",
        }, {}

    if args.list_keys:
        ks = wx_serve.get_keystore()
        items = ks.list_keys()
        return {
            "keys_file": str(wx_serve.E2EE_KEYS_FILE),
            "total": len(items),
            "active": sum(1 for k in items if not k["revoked"]),
            "keys": items,
        }, {}

    if args.revoke_key:
        ks = wx_serve.get_keystore()
        ok = ks.revoke_key(args.revoke_key)
        if not ok:
            raise WxError("NO_RESULT", f"找不到设备密钥：{args.revoke_key}",
                          ["先运行 wx serve --list-keys 查看已有设备"])
        return {
            "revoked": args.revoke_key,
            "keys_file": str(wx_serve.E2EE_KEYS_FILE),
            "note": "已标记吊销；运行中的 wx serve 会在下次请求时自动热加载并立即拒绝该设备",
        }, {}

    if args.token_show:
        token, _ = wx_serve.ensure_token()
        ip = wx_serve.tailscale_ipv4() or "127.0.0.1"
        return {
            "token": token,
            "token_file": str(wx_serve.TOKEN_FILE),
            "remote": f"http://{ip}:{args.port}",
            "client_env": f'export WX_REMOTE=http://{ip}:{args.port}\nexport WX_TOKEN={token}',
        }, {}
    token, created = wx_serve.ensure_token()

    if args.service_status:
        return {"service": wx_serve.service_state()}, {}
    if args.uninstall_service:
        return {"service": wx_serve.uninstall_service()}, {}
    if args.install_service:
        result = wx_serve.install_service(
            args.port, args.allow_write, args.max_limit, args.max_workers,
            args.timeout, args.host, args.no_sandbox, require_e2ee=args.require_e2ee)
        if args.require_e2ee:
            ks = wx_serve.get_keystore()
            out = {
                "service": result,
                "e2ee_required": True,
                "e2ee_active_keys": ks.active_count(),
                "hint": "已启用强制 E2EE；用 wx serve --keygen <device> 为每台客户端签发独立密钥",
            }
            return out, {}
        ip = args.host or wx_serve.tailscale_ipv4() or "127.0.0.1"
        return {
            "service": result,
            "token_available": True,
            "client_env": f'export WX_REMOTE=http://{ip}:{args.port}\nexport WX_TOKEN={token}',
            "hint": "服务已交给 launchd；改端口/策略后重跑 --install-service 即可",
        }, {}

    if created and not args.require_e2ee and not args.tunnel:
        print(f"[wx] 首次启动，已生成访问 token（600）：{wx_serve.TOKEN_FILE}", file=sys.stderr)
    code = wx_serve.run_server(args.host, args.port, args.allow_write, args.max_limit,
                               token, args.max_workers, args.timeout,
                               sandbox=not args.no_sandbox,
                               require_e2ee=args.require_e2ee,
                               tunnel=args.tunnel,
                               tunnel_protocol=args.tunnel_protocol)
    raise SystemExit(code)


def cmd_security(args) -> tuple[dict, dict]:
    """审计解密隔离是否真的成立（逐项可复验）。"""
    import wx_serve

    checks: list[dict] = []

    def run(cmd: list[str], expect_fail: bool) -> tuple[bool, str]:
        proc = subprocess.run([str(wx_serve.SANDBOX_EXEC), "-f", str(args.profile)] + cmd,
                              capture_output=True, text=True)
        blocked = proc.returncode != 0 or "Operation not permitted" in (proc.stderr or "")
        return (blocked if expect_fail else not blocked), (proc.stderr or proc.stdout or "").strip().splitlines()[-1:] and (proc.stderr or proc.stdout).strip().splitlines()[-1] or ""

    profile = Path(args.profile).expanduser()
    if not profile.exists():
        raise WxError("BAD_ARGUMENT", f"profile 不存在：{profile}",
                      ["先跑一次 wx serve 生成它，或用 --profile 指定"])

    keys_file = Path("~/.config/wechat-keys.json").expanduser()
    ok, detail = run(["/bin/ls", str(keys_file)], expect_fail=True)
    checks.append({"check": "密钥文件不可读", "ok": ok, "detail": detail,
                   "why": "无密钥即无法解出任何库"})

    config = {}
    try:
        config = json.loads(Path("~/.config/wechat-local-vault.json").expanduser().read_text())
    except Exception:
        pass
    db_base = Path(config.get("db_base_path") or "").expanduser()
    if db_base.parts:
        ok, detail = run(["/bin/ls", str(db_base)], expect_fail=True)
        checks.append({"check": "加密源库不可读", "ok": ok, "detail": detail,
                       "why": "拿不到加密 message_*.db 原文"})

    decrypted, _ = vault_paths()
    ok, detail = run(["/bin/ls", str(decrypted / "session")], expect_fail=False)
    checks.append({"check": "已解密 vault 可读", "ok": ok, "detail": detail,
                   "why": "读能力必需"})

    for path, label in ((Path("~/.config/wechat-local-vault/serve-token").expanduser(), "token 文件 600"),
                        (Path("~/.config/wechat-local-vault/e2ee-keys.json").expanduser(), "E2EE 密钥文件 600"),
                        (Path("~/.config/wechat-local-vault/cloudflare.json").expanduser(), "Cloudflare 配置 600"),
                        (Path("~/.config/wechat-local-vault/cloudflared-token").expanduser(), "Cloudflare 隧道 token 600"),
                        (Path("~/.config/wechat-local-vault/serve-audit.log").expanduser(), "审计日志 600")):
        if not path.exists():
            checks.append({"check": label, "ok": True, "detail": "尚未创建", "why": "-"})
            continue
        mode = oct(path.stat().st_mode & 0o777)
        checks.append({"check": label, "ok": mode == "0o600", "detail": mode, "why": "避免被同机其他用户读取"})

    passed = sum(1 for c in checks if c["ok"])
    return {
        "profile": str(profile),
        "profile_rules": [l for l in profile.read_text().splitlines() if "deny" in l or "subpath" in l][:12],
        "checks": checks,
        "passed": passed,
        "total": len(checks),
        "verdict": "解密隔离成立" if passed == len(checks) else "存在未通过项，见 checks",
    }, {}


def cmd_describe(args) -> tuple[dict, dict]:
    data = {
        "name": "wx",
        "version": VERSION,
        "envelope": {
            "ok": {"ok": True, "command": "<name>", "data": "...", "meta": "{vault, decrypted_at, wechat_running, took_ms, vault_age_minutes}"},
            "error": {"ok": False, "command": "<name>", "error": {"code": "<CODE>", "message": "...", "hints": ["..."]}},
        },
        "exit_codes": {"0": "ok", "2": "BAD_ARGUMENT", "3": "CHAT_NOT_FOUND / NO_RESULT",
                       "4": "CHAT_AMBIGUOUS", "5": "VAULT_MISSING / KEY_MISSING",
                       "6": "DEPENDENCY_MISSING", "1": "INTERNAL"},
        "error_codes": ["BAD_ARGUMENT", "CHAT_NOT_FOUND", "CHAT_AMBIGUOUS", "VAULT_MISSING",
                        "KEY_MISSING", "DEPENDENCY_MISSING", "NO_RESULT", "INTERNAL"],
        "message_types": ALL_MESSAGE_TYPES,
        "time_format": ["YYYY-MM-DD", "YYYY-MM-DD HH:MM", "YYYY-MM-DD HH:MM:SS"],
        "commands": COMMANDS,
        "recommended_flow": [
            "wx doctor",
            "wx index --build         # 首次建 FTS5 索引，之后全库检索亚秒级",
            "wx find <关键词>          # 拿 username；可加 --groups-only --sort messages",
            "wx search <词> --and <词> --group-by chat --brief",
            "wx context <username> --around-time '2026-11-01 10:00' --before 15 --after 25",
            "wx history <username> --since 2026-11-01 --from-start --limit 100",
        ],
        "guardrails": [
            "vault 是快照；meta.vault_age_minutes > 30 时先 wx refresh",
            "export / digest / voice 一律写到仓库外",
            "不要输出 key / salt / 完整 wxid",
        ],
    }
    if args.verify:
        parser_commands = set(SUBCOMMANDS.keys())
        documented = {c["name"] for c in COMMANDS}
        data["verify"] = {
            "missing_in_cli": sorted(documented - parser_commands),
            "undocumented": sorted(parser_commands - documented - {"describe"}),
        }
    return data, {}


# ---------------------------------------------------------------- 命令清单（describe 用）

COMMANDS = [
    {"name": "doctor", "summary": "自检：vault、密钥、分片、新鲜度、搜索索引",
     "args": [], "returns": "vault_ok, decrypted_at, vault_age_minutes, keys, databases, search_index"},
    {"name": "key", "summary": "校验密钥有效性；--capture 走抓取流程（需人工扫码）",
     "args": ["--capture", "--yes", "--duration"],
     "returns": "total, usable, unusable[], source_missing[] | captured, steps[]"},
    {"name": "refresh", "summary": "增量/全量解密（会写 vault；若已有索引自动增量同步）",
     "args": ["--full"], "returns": "mode, decrypted_at, tail, index?"},
    {"name": "index", "summary": "本地 FTS5 搜索索引状态查看 / 增量构建 / 全量重建",
     "args": ["--status", "--build", "--rebuild"],
     "returns": "exists, synced, indexed_messages, stale_shards, size_mb | mode, added_messages, took_ms"},
    {"name": "chats", "summary": "最近会话列表（等价 sessions/unread）",
     "args": ["--unread", "--limit", "--hours", "--since", "--until"],
     "returns": "chats[{chat,username,is_group,unread,last_message,msg_type,sender,time,timestamp}]"},
    {"name": "find", "summary": "按关键词/类型找会话并支持按消息量或活跃度排序",
     "args": ["[query]", "--groups-only", "--contacts-only", "--sort name|messages|recent", "--limit"],
     "returns": "candidates[{display_name,username,is_group,remark,msg_count?,last_time?}], ambiguous"},
    {"name": "history", "summary": "单会话消息，按时间窗/类型/发送者过滤，支持正向分页",
     "args": ["<chat>", "--since", "--until", "--hours", "--type", "--sender", "--from-start",
              "--order asc|desc", "--limit", "--offset", "--media", "--brief", "--fields"],
     "returns": "messages[{db,table,local_id,type,sender,timestamp,time,content,url?}]"},
    {"name": "context", "summary": "按消息 ID 或时间戳展开前后 N 条上下文",
     "args": ["<chat>", "--around-id", "--db", "--around-time", "--before", "--after", "--brief", "--fields"],
     "returns": "anchor, anchor_index, messages[]（含 anchor: true 标记）"},
    {"name": "search", "summary": "全文检索：自动走 FTS5 索引（亚秒级），支持多词/正则/发送者/按群聚合/上下文",
     "args": ["[keyword]", "--chat(可重复)", "--type", "--sender", "--and(可重复)", "--any(可重复)",
              "--not(可重复)", "--regex", "--since", "--until", "--hours", "--group-by chat",
              "--context N", "--limit", "--slice-days", "--per-slice", "--max-scan",
              "--no-index", "--brief", "--fields"],
     "returns": "messages[]（或 groups[]）, total_matched, partial"},
    {"name": "stats", "summary": "会话统计：总量/类型/发言排行/24 小时分布",
     "args": ["<chat>", "--since", "--until", "--hours"],
     "returns": "total, type_breakdown, top_senders, hourly"},
    {"name": "export", "summary": "导出会话为 markdown/txt（写文件）",
     "args": ["<chat>", "--doc-format markdown|txt", "--out", "--inline", "--since", "--until", "--type", "--limit"],
     "returns": "path, count, bytes"},
    {"name": "pull", "summary": "所有会话在时间窗内的消息（一次拿全网）",
     "args": ["--hours", "--since", "--until", "--limit-per-chat", "--min-count", "--save", "--out"],
     "returns": "window, totals, chats[{chat,count,messages[]}]"},
    {"name": "calls", "summary": "通话记录：时间/时长/结果/发起方",
     "args": ["<chat>", "--since", "--until", "--hours", "--duration-min", "--limit"],
     "returns": "summary{count,answered,total_hours,outcomes,initiators}, calls[]"},
    {"name": "voice", "summary": "语音导出为 MP3/WAV + manifest（写文件，供外部 ASR）",
     "args": ["<chat> | --all-chats", "--since", "--until", "--limit", "--out", "--audio-format mp3|wav", "--dry-run", "--force"],
     "returns": "pending, by_chat[], result{exported,skipped_existing,failed,manifest}"},
    {"name": "digest", "summary": "群聊摘要素材包（必须 --data-root）",
     "args": ["<chat>", "--start", "--end", "--since-last", "--data-root", "--limit"],
     "returns": "folder, source_json, source_markdown, message_count"},
    {"name": "moments", "summary": "朋友圈",
     "args": ["--name", "--username", "--since", "--until", "--keyword", "--limit"],
     "returns": "moments[{time,content,media[],links[]}]"},
    {"name": "favorites", "summary": "收藏夹",
     "args": ["--type text|image|article|card|video", "--query", "--limit"],
     "returns": "favorites[{id,type,time,summary,from,source_chat}]"},
    {"name": "scan", "summary": "跨会话扫某类消息 + 同期总量对照；或扫表名/列名",
     "args": ["--type", "--local-type", "--chat", "--by year|month|day", "--find-tables"],
     "returns": "periods[{period,matched,messages}], totals, top_chats"},
    {"name": "serve", "summary": "通过 Cloudflare Tunnel 或 Tailscale 暴露接口给其他设备（支持端到端加密、通用配置与常驻）",
     "args": ["--host", "--port", "--require-e2ee", "--keygen", "--rotate", "--list-keys", "--revoke-key",
              "--tunnel quick|token|named", "--tunnel-protocol http2|quic|auto",
              "--tunnel-init", "--hostname", "--tunnel-name", "--tunnel-id", "--credentials-file",
              "--tunnel-token-file", "--tunnel-config",
              "--install-tunnel", "--uninstall-tunnel", "--tunnel-status",
              "--allow-write", "--max-limit", "--token-show",
              "--install-service", "--uninstall-service", "--service-status"],
     "returns": "listen, public_url, e2ee_required, endpoints | key, meta | service & tunnel status"},
    {"name": "security", "summary": "审计解密隔离是否成立（沙箱逐项验证）",
     "args": ["--profile"], "returns": "checks[{check,ok,detail}], passed, total, verdict"},
    {"name": "describe", "summary": "机器可读的能力清单（Agent 自发现入口）",
     "args": ["--verify"], "returns": "commands[], envelope, exit_codes, guardrails"},
]

SUBCOMMANDS: dict[str, object] = {}


# ---------------------------------------------------------------- 参数解析

def build_parser() -> Parser:
    p = Parser(prog="wx", description="微信本地聊天记录 CLI（Agent 优先，默认 JSON）",
               epilog="先跑 wx describe 获取机器可读的能力清单。")
    p.add_argument("--format", choices=["json", "text"], default="json", help="默认 json")
    p.add_argument("--compact", action="store_true", help="JSON 不缩进")
    p.add_argument("--version", action="version", version=f"wx {VERSION}")
    sub = p.add_subparsers(dest="command", required=True, parser_class=Parser)

    def add(name: str, func):
        sp = sub.add_parser(name)
        # 与全局 --format 同 dest：写在子命令后面也生效；默认 SUPPRESS 以保留全局值
        sp.add_argument("--format", choices=["json", "text"], default=argparse.SUPPRESS,
                        help="输出格式（同全局 --format）")
        sp.set_defaults(func=func, command=name)
        SUBCOMMANDS[name] = sp
        return sp

    add("doctor", cmd_doctor)

    sp = add("key", cmd_key)
    sp.add_argument("--capture", action="store_true", help="抓 key（需人工扫码）")
    sp.add_argument("--yes", action="store_true", help="确认已退出微信，允许复制并重签名副本")
    sp.add_argument("--duration", type=int, default=900, help="抓取秒数")

    sp = add("refresh", cmd_refresh)
    sp.add_argument("--full", action="store_true", help="全量解密（默认增量）")

    sp = add("index", cmd_index)
    sp.add_argument("--status", action="store_true", help="查看本地搜索索引状态（默认）")
    sp.add_argument("--build", action="store_true", help="增量构建/更新 FTS5 搜索索引")
    sp.add_argument("--rebuild", action="store_true", help="强制全量重建 FTS5 搜索索引")

    sp = add("chats", cmd_chats)
    sp.add_argument("--unread", action="store_true")
    sp.add_argument("--limit", type=int, default=30)
    sp.add_argument("--hours", type=int)
    sp.add_argument("--since")
    sp.add_argument("--until")

    sp = add("find", cmd_find)
    sp.add_argument("query", nargs="?", default="", help="关键词（可省略，配合 --groups-only / --sort 列出候选）")
    sp.add_argument("--groups-only", action="store_true", help="只列群聊")
    sp.add_argument("--contacts-only", action="store_true", help="只列联系人（排除群与公众号）")
    sp.add_argument("--sort", choices=["name", "messages", "recent"], default="name",
                    help="排序：name（默认）| messages（按消息总量）| recent（按最近活跃）")
    sp.add_argument("--limit", type=int, default=20)

    sp = add("history", cmd_history)
    sp.add_argument("chat")
    sp.add_argument("--since")
    sp.add_argument("--until")
    sp.add_argument("--hours", type=int)
    sp.add_argument("--type", choices=ALL_MESSAGE_TYPES)
    sp.add_argument("--sender", help="按发送者显示名/备注/昵称/username 过滤")
    sp.add_argument("--from-start", action="store_true", help="从 --since 正向截取前 limit 条（默认从末尾倒取）")
    sp.add_argument("--order", choices=["asc", "desc"], default="desc", help="截取方向：asc 等价 --from-start")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--offset", type=int, default=0)
    sp.add_argument("--media", action="store_true", help="附带本地文件路径提示")
    sp.add_argument("--brief", action="store_true", help="精简字段（time/chat/sender/type/content/url）")
    sp.add_argument("--fields", help="自定义逗号分隔返回字段")

    sp = add("context", cmd_context)
    sp.add_argument("chat")
    sp.add_argument("--around-id", type=int, help="锚点消息 local_id")
    sp.add_argument("--db", help="锚点所在分片名（如 message_1.db，多片重 ID 时消歧）")
    sp.add_argument("--around-time", help="锚点时间（YYYY-MM-DD HH:MM[:SS]）")
    sp.add_argument("--before", type=int, default=15, help="锚点之前条数，默认 15")
    sp.add_argument("--after", type=int, default=25, help="锚点之后条数，默认 25")
    sp.add_argument("--brief", action="store_true", help="精简字段")
    sp.add_argument("--fields", help="自定义逗号分隔返回字段")

    sp = add("search", cmd_search)
    sp.add_argument("keyword", nargs="?", default="", help="主关键词（可省略，配合 --and/--any/--regex/--sender）")
    sp.add_argument("--chat", action="append", help="限定会话，可重复")
    sp.add_argument("--type", choices=ALL_MESSAGE_TYPES)
    sp.add_argument("--sender", help="按发送者显示名/备注/昵称/username 过滤")
    sp.add_argument("--and", dest="and_terms", action="append", help="额外必中关键词，可重复")
    sp.add_argument("--any", dest="any_terms", action="append", help="任一命中即可的关键词组，可重复")
    sp.add_argument("--not", dest="not_terms", action="append", help="排除关键词，可重复")
    sp.add_argument("--regex", help="Python 正则表达式（忽略大小写）")
    sp.add_argument("--since")
    sp.add_argument("--until")
    sp.add_argument("--hours", type=int)
    sp.add_argument("--group-by", choices=["chat"], help="按会话聚合命中统计（不吐全量正文）")
    sp.add_argument("--context", type=int, default=0, help="给每条命中附带前后 N 条上下文（上限 20）")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--slice-days", type=int, default=7, help="无索引直扫时的切片天数，默认 7")
    sp.add_argument("--per-slice", type=int, default=None, help="无索引直扫时每切片每会话上限（触发会标记 partial=true）")
    sp.add_argument("--max-scan", type=int, default=300000, help="无索引直扫扫描上限（触发则 partial=true）")
    sp.add_argument("--no-index", action="store_true", help="跳过 FTS5 索引，强制直扫原始分片")
    sp.add_argument("--brief", action="store_true", help="精简字段（time/chat/sender/type/content/url）")
    sp.add_argument("--fields", help="自定义逗号分隔返回字段")

    sp = add("stats", cmd_stats)
    sp.add_argument("chat")
    sp.add_argument("--since")
    sp.add_argument("--until")
    sp.add_argument("--hours", type=int)

    sp = add("export", cmd_export)
    sp.add_argument("chat")
    sp.add_argument("--doc-format", choices=["markdown", "txt"], default="markdown",
                    help="导出文件格式（全局 --format 控制 JSON/text 输出）")
    sp.add_argument("--out")
    sp.add_argument("--since")
    sp.add_argument("--until")
    sp.add_argument("--hours", type=int)
    sp.add_argument("--type", choices=ALL_MESSAGE_TYPES)
    sp.add_argument("--limit", type=int, default=5000)
    sp.add_argument("--media", action="store_true")
    sp.add_argument("--inline", action="store_true",
                    help="不写文件，直接把正文放进 data.content（远程场景用）")

    sp = add("pull", cmd_pull)
    sp.add_argument("--hours", type=int, default=24)
    sp.add_argument("--since")
    sp.add_argument("--until")
    sp.add_argument("--limit-per-chat", type=int, default=200)
    sp.add_argument("--min-count", type=int, default=1)
    sp.add_argument("--save", action="store_true", help="额外落盘 json+md")
    sp.add_argument("--out", default=str(DEFAULT_EXPORTS))

    sp = add("calls", cmd_calls)
    sp.add_argument("chat")
    sp.add_argument("--since")
    sp.add_argument("--until")
    sp.add_argument("--hours", type=int)
    sp.add_argument("--duration-min", type=int, default=0)
    sp.add_argument("--limit", type=int, default=0)

    sp = add("voice", cmd_voice)
    sp.add_argument("chat", nargs="?")
    sp.add_argument("--all-chats", action="store_true")
    sp.add_argument("--since")
    sp.add_argument("--until")
    sp.add_argument("--limit", type=int, default=0)
    sp.add_argument("--out", default=str(Path("~/Documents/wechat-local-vault/voice").expanduser()))
    sp.add_argument("--audio-format", choices=["mp3", "wav"], default="mp3",
                    help="音频格式（全局 --format 控制 JSON/text 输出）")
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--force", action="store_true")

    sp = add("digest", cmd_digest)
    sp.add_argument("chat")
    sp.add_argument("--start")
    sp.add_argument("--end")
    sp.add_argument("--since-last", action="store_true")
    sp.add_argument("--data-root")
    sp.add_argument("--limit", type=int, default=5000)

    sp = add("moments", cmd_moments)
    sp.add_argument("--name")
    sp.add_argument("--username", action="append")
    sp.add_argument("--since")
    sp.add_argument("--until")
    sp.add_argument("--keyword")
    sp.add_argument("--limit", type=int, default=50)

    sp = add("favorites", cmd_favorites)
    sp.add_argument("--type", choices=sorted(vc.FAVORITE_TYPE_FILTERS))
    sp.add_argument("--query")
    sp.add_argument("--limit", type=int, default=20)

    sp = add("scan", cmd_scan)
    sp.add_argument("--type", choices=sorted(vc.MESSAGE_TYPE_FILTERS))
    sp.add_argument("--local-type", type=int)
    sp.add_argument("--chat")
    sp.add_argument("--by", choices=["year", "month", "day"], default="year")
    sp.add_argument("--find-tables", metavar="KEYWORD")
    sp.add_argument("--since")
    sp.add_argument("--until")

    class _TrackPort(argparse.Action):
        def __call__(self, parser, namespace, values, option_string=None):
            setattr(namespace, self.dest, values)
            setattr(namespace, "port_set", True)

    class _TrackProto(argparse.Action):
        def __call__(self, parser, namespace, values, option_string=None):
            setattr(namespace, self.dest, values)
            setattr(namespace, "tunnel_protocol_set", True)

    sp = add("serve", cmd_serve)
    sp.set_defaults(port_set=False, tunnel_protocol_set=False)
    sp.add_argument("--host", help="绑定地址；默认自动用 Tailscale IPv4，取不到则 127.0.0.1")
    sp.add_argument("--port", type=int, default=8765, action=_TrackPort)
    sp.add_argument("--allow-write", action="store_true", help="允许 export 落盘 / digest / voice")
    sp.add_argument("--max-limit", type=int, default=2000, help="--limit 类参数的服务端上限")
    sp.add_argument("--require-e2ee", action="store_true",
                    help="强制端到端加密（只开放 POST /v1/sealed，拒绝明文 /v1/exec 与 /v1/describe）")
    sp.add_argument("--keygen", metavar="DEVICE", help="为指定设备生成独立 E2EE 密钥（wxk1.<kid>.<secret>）后退出")
    sp.add_argument("--rotate", action="store_true", help="配合 --keygen 覆盖已有设备密钥")
    sp.add_argument("--list-keys", action="store_true", help="列出已签发的 E2EE 设备密钥（不打印明文）")
    sp.add_argument("--revoke-key", metavar="KID", help="立即吊销指定设备的 E2EE 密钥（热加载生效）")
    sp.add_argument("--tunnel", choices=["quick", "token", "named"],
                    help="Cloudflare 隧道模式：quick（免域名临时地址）/ token（Zero Trust 控制台 token）/ named（本地 YAML）")
    sp.add_argument("--tunnel-protocol", choices=["http2", "quic", "auto"], default="http2",
                    action=_TrackProto, help="cloudflared 传输协议，默认 http2（对国内网络更稳）")
    sp.add_argument("--tunnel-init", action="store_true",
                    help="初始化/更新本机通用 Cloudflare 配置（~/.config/wechat-local-vault/cloudflare.json）")
    sp.add_argument("--hostname", help="配合 --tunnel-init 指定自定义域名（如 wx.example.com）")
    sp.add_argument("--tunnel-name", default="wx-chat-cli", help="配合 --tunnel-init 指定隧道名")
    sp.add_argument("--tunnel-id", help="配合 --tunnel-init --tunnel named 生成 cloudflared.yml")
    sp.add_argument("--credentials-file", help="配合 --tunnel-init --tunnel named 指定凭证 JSON 路径")
    sp.add_argument("--tunnel-token-file", help="配合 --tunnel-init --tunnel token 从文件导入控制台 token")
    sp.add_argument("--tunnel-config", help="配合 --tunnel-init --tunnel named 指定自定义 cloudflared.yml 路径")
    sp.add_argument("--install-tunnel", action="store_true",
                    help="一键安装常驻回环 E2EE 服务 + cloudflared 常驻隧道（按 cloudflare.json）")
    sp.add_argument("--uninstall-tunnel", action="store_true", help="移除 cloudflared 常驻隧道")
    sp.add_argument("--tunnel-status", action="store_true", help="查看常驻服务、隧道配置与当前公网地址")
    sp.add_argument("--token-show", action="store_true", help="打印当前明文 Bearer token 后退出")
    sp.add_argument("--max-workers", type=int, default=4, help="并发上限（子进程数）")
    sp.add_argument("--no-sandbox", action="store_true",
                    help="关闭 reader 沙箱（不推荐：会让服务进程可读密钥）")
    sp.add_argument("--timeout", type=int, default=300, help="单请求超时秒数")
    sp.add_argument("--install-service", action="store_true",
                    help="写成 LaunchAgent 常驻（开机自启 + 崩溃重启），不阻塞")
    sp.add_argument("--uninstall-service", action="store_true", help="移除常驻服务")
    sp.add_argument("--service-status", action="store_true", help="只看常驻服务状态")

    sp = add("security", cmd_security)
    sp.add_argument("--profile",
                    default=str(Path("~/.config/wechat-local-vault/reader.sb").expanduser()))

    sp = add("describe", cmd_describe)
    sp.add_argument("--verify", action="store_true", help="检查文档与 CLI 是否一致")
    return p


def execute(argv: list[str]) -> tuple[int, dict, str]:
    """执行 argv，返回 (exit_code, envelope, format_hint)。不打印任何东西。"""
    started = time.time()
    parser = build_parser()
    command = next((a for a in argv if not a.startswith("-")), "argv")

    if READER_MODE:
        reason = READER_FORBIDDEN.get(command)
        if reason:
            return 9, {"ok": False, "command": command,
                       "error": {"code": "READER_FORBIDDEN", "message": reason,
                                 "hints": ["在本机终端执行该命令",
                                           "远程可用：history/search/stats/pull/calls/export --inline"]},
                       "meta": base_meta(started)}, "json"
    try:
        args = parser.parse_args(argv)
        command = args.command
        data, extra_meta = args.func(args)
        return 0, out_envelope(command, data, started, extra_meta), getattr(args, "format", "json")
    except WxError as err:
        return err.exit_code, {"ok": False, "command": command, "error": err.to_dict(),
                               "meta": base_meta(started)}, "json"
    except KeyboardInterrupt:
        return 130, {"ok": False, "command": command,
                     "error": {"code": "INTERRUPTED", "message": "用户中断"}}, "json"
    except SystemExit as exc:  # argparse --help/--version 或子命令里的 SystemExit
        code = exc.code if isinstance(exc.code, int) else 0
        if code == 0:
            return 0, {"ok": True, "command": command, "_silent": True,
                       "data": {"note": "help/version 只在本地终端输出"}}, "json"
        return code, {"ok": False, "command": command,
                      "error": {"code": "INTERNAL", "message": str(exc.code),
                                "hints": ["子命令以 SystemExit 退出，常见于依赖脚本找不到路径"]},
                      "meta": base_meta(started)}, "json"
    except Exception as exc:  # noqa: BLE001
        return 1, {"ok": False, "command": command,
                   "error": {"code": "INTERNAL", "message": str(exc),
                             "hints": ["加 --format text 看是否可读", "检查 vault 完整性：wx doctor"],
                             "traceback": traceback.format_exc().splitlines()[-6:]},
                   "meta": base_meta(started)}, "json"


def split_transport(argv: list[str]) -> tuple[str, str, str, list[str]]:
    """从 argv 里摘出 --remote / --key / --token，其余原样保留。

    `serve` 必须在本机运行：即使设置了 WX_REMOTE 也不能把自己转发给自己。
    """
    first = next((a for a in argv if not a.startswith("-")), "")
    remote = "" if first == "serve" else os.environ.get("WX_REMOTE", "").rstrip("/")
    key_str = os.environ.get("WX_KEY", "") if remote else ""
    token = os.environ.get("WX_TOKEN", "") if remote else ""
    rest: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--remote" and i + 1 < len(argv):
            remote = argv[i + 1].rstrip("/")
            i += 2
        elif a.startswith("--remote="):
            remote = a.split("=", 1)[1].rstrip("/")
            i += 1
        elif a == "--key" and i + 1 < len(argv):
            key_str = argv[i + 1]
            i += 2
        elif a.startswith("--key="):
            key_str = a.split("=", 1)[1]
            i += 1
        elif a == "--token" and i + 1 < len(argv):
            token = argv[i + 1]
            i += 2
        elif a.startswith("--token="):
            token = a.split("=", 1)[1]
            i += 1
        else:
            rest.append(a)
            i += 1
    return remote, key_str, token, rest


def print_envelope(envelope: dict, fmt: str, compact: bool) -> None:
    if envelope.get("_silent"):
        return
    stream = sys.stdout if envelope.get("ok") else sys.stderr
    if fmt == "text" and envelope.get("ok"):
        print(render_text(envelope["command"], envelope["data"]))
        meta = envelope["meta"]
        print(f"\n— vault 解密于 {meta.get('decrypted_at') or '未知'}；{meta['took_ms']}ms",
              file=sys.stderr)
    else:
        print(json.dumps(envelope, ensure_ascii=False, indent=None if compact else 2), file=stream)


def main(argv: list[str] | None = None) -> int:
    started = time.time()
    argv = list(sys.argv[1:] if argv is None else argv)
    remote, key_str, token, rest = split_transport(argv)
    compact = "--compact" in rest
    rest = [a for a in rest if a != "--compact"]

    command = next((a for a in rest if not a.startswith("-")), "")
    if command == "serve":
        rest = [a for a in rest if a not in ("--remote", "--token", "--key")]
        code, envelope, fmt = execute(rest)
        print_envelope(envelope, fmt, compact)
        return code

    if remote:
        import wxc
        fwd = ["--remote", remote]
        if key_str:
            fwd += ["--key", key_str]
        elif token:
            fwd += ["--token", token]
        return wxc.main(fwd + rest)

    code, envelope, fmt = execute(rest)
    print_envelope(envelope, fmt, compact)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
