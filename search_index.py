#!/usr/bin/env python3
"""search_index — 微信本地库 AppMsg 增强解析 + SQLite FTS5 搜索索引 + 快扫引擎。

职责：
  1. 统一增强版 parse_appmsg（HTML 实体解码、链接 <url> 提取、引用 <refermsg>、
     视频号 <finderFeed>、大表情/拍一拍识别），以及精确子类型过滤。
  2. 本地只读/增量 SQLite FTS5 (trigram) 索引：$VAULT/index/search.db
     - 冷分片（mtime_ns + size 不变）增量时 0ms 跳过
     - 热分片只补扫 local_id > watermark 的新增行
     - 沙箱 READER_MODE 下以只读模式打开，变更分片自动内存补扫 delta
  3. 无索引回退快扫：预建 md5→username 映射表、先过滤后构对象、严格 partial 检测。
"""
from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import html
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

import vault_cli as vc

INDEX_SCHEMA_VERSION = "1"

# ── 类型映射（兼容上游 vc.MESSAGE_TYPE_FILTERS 并细拆 appmsg 子类型） ──────────

# 值格式：(base_type,) 或 (base_type, tuple_of_sub_types)
EXTENDED_TYPE_FILTERS: dict[str, tuple[int, tuple[int, ...] | None]] = {
    "text": (1, None),
    "image": (3, None),
    "voice": (34, None),
    "video": (43, None),
    "sticker": (47, None),
    "location": (48, None),
    "link": (49, None),              # 向后兼容：所有 local_type=49
    "url": (49, (4, 5)),             # 精确：网页/公众号/视频分享链接卡片
    "file": (49, (6,)),              # 精确：文件
    "quote": (49, (57,)),            # 精确：引用回复
    "chat_record": (49, (19,)),      # 精确：聊天记录合并转发
    "miniapp": (49, (33, 36)),       # 精确：小程序
    "finder": (49, (51,)),           # 精确：视频号
    "pat": (49, (62,)),              # 精确：拍一拍
    "call": (50, None),
    "system": (10000, None),
}

# 索引里收录的基础类型（其余图片/语音/视频/表情/通话无正文文本，走原表查询）
INDEXED_BASE_TYPES = (1, 49, 10000, 10002)

APPMSG_TYPE_LABELS = {
    1: "文本",
    4: "链接",
    5: "链接",
    6: "文件",
    8: "表情",
    19: "聊天记录",
    33: "小程序",
    36: "小程序",
    51: "视频号",
    53: "接龙",
    57: "引用",
    62: "拍一拍",
    2001: "红包",
}

_SHARD_RE = re.compile(r"^message_(\d+)\.db$")
_SENDER_PREFIX_RE = re.compile(r"^([A-Za-z0-9_@.-]{2,64}):\n")
_SYSMSG_TEXT = re.compile(
    r"<(?:content|replacemsg|template)>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</(?:content|replacemsg|template)>",
    re.S,
)
_TAG_CACHE: dict[str, re.Pattern[str]] = {}


def message_shard_dbs(decrypted: Path) -> list[Path]:
    """只返回真正的消息分片 message_0.db .. message_N.db（按分片号排序）。"""
    msg_dir = decrypted / "message"
    if not msg_dir.exists():
        return []
    found: list[tuple[int, Path]] = []
    for p in msg_dir.iterdir():
        m = _SHARD_RE.match(p.name)
        if m and p.is_file():
            found.append((int(m.group(1)), p))
    found.sort(key=lambda item: item[0])
    return [p for _, p in found]


def matches_extended_type(local_type: int | None, filter_name: str | None) -> bool:
    if not filter_name:
        return True
    spec = EXTENDED_TYPE_FILTERS.get(filter_name)
    if not spec:
        return vc.matches_type(local_type, filter_name)
    base, subs = spec
    actual_base, actual_sub = vc.split_msg_type(local_type)
    if actual_base != base:
        return False
    return subs is None or actual_sub in subs


def sql_type_clause(col: str, filter_name: str | None) -> tuple[list[str], list[Any]]:
    if not filter_name:
        return [], []
    spec = EXTENDED_TYPE_FILTERS.get(filter_name)
    if not spec:
        expected = vc.MESSAGE_TYPE_FILTERS[filter_name]
        clauses = [f"({col} & 4294967295) = ?"]
        params: list[Any] = [expected[0]]
        if len(expected) > 1:
            clauses.append(f"(({col} >> 32) & 4294967295) = ?")
            params.append(expected[1])
        return clauses, params
    base, subs = spec
    clauses = [f"({col} & 4294967295) = ?"]
    params = [base]
    if subs is not None:
        if len(subs) == 1:
            clauses.append(f"(({col} >> 32) & 4294967295) = ?")
            params.append(subs[0])
        else:
            marks = ",".join("?" for _ in subs)
            clauses.append(f"(({col} >> 32) & 4294967295) IN ({marks})")
            params.extend(subs)
    return clauses, params


# ── AppMsg & 系统消息增强解析 ────────────────────────────────────────────────

def _xml_field(xml: str, tag: str) -> str:
    pat = _TAG_CACHE.get(tag)
    if pat is None:
        pat = re.compile(rf"<{tag}>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</{tag}>", re.S)
        _TAG_CACHE[tag] = pat
    m = pat.search(xml)
    if not m:
        return ""
    val = (m.group(1) or "").strip()
    return html.unescape(val) if ("&" in val) else val


def _xml_block(xml: str, tag: str) -> str:
    pat = _TAG_CACHE.get(f"__blk_{tag}")
    if pat is None:
        pat = re.compile(rf"<{tag}\b[^>]*>(.*?)</{tag}>", re.S)
        _TAG_CACHE[f"__blk_{tag}"] = pat
    m = pat.search(xml)
    return m.group(1) if m else ""


def _clean_inline(text: str, max_len: int = 120) -> str:
    s = re.sub(r"\s+", " ", text).strip()
    return s if len(s) <= max_len else s[: max_len - 1] + "…"


def safe_parse_sender_prefix(content: str) -> tuple[str, str]:
    """仅当开头确为单行微信号/wxid 前缀（如 `wxid_xxx:\\n`）时拆分，避免误切正文或 `<refermsg>` 里的 `:\\n`。"""
    if not content:
        return "", ""
    m = _SENDER_PREFIX_RE.match(content)
    if not m:
        return "", content
    sender = m.group(1)
    if "@chatroom" in sender:
        return "", content
    return sender, content[m.end():]


def _parse_refer_block(xml: str) -> dict[str, str] | None:
    block = _xml_block(xml, "refermsg")
    if not block:
        return None
    ref_sender = _xml_field(block, "displayname")
    ref_raw = _xml_field(block, "content")
    ref_type = _xml_field(block, "type")
    if not ref_raw and not ref_sender:
        return None
    # 群聊里 refermsg.content 常带 "wxid_xxx:\n" 前缀
    _, ref_body = safe_parse_sender_prefix(ref_raw)
    ref_text = ref_body.strip()
    if ref_text.lstrip().startswith(("<", "<?xml")):
        # 被引用消息本身可能是 XML（链接/图片/表情/引用等）
        inner_title = _xml_field(ref_text, "title")
        inner_url = _xml_field(ref_text, "url")
        if inner_title and inner_title != "当前版本不支持展示该内容，请升级至最新版本。":
            ref_text = inner_title
            if inner_url and inner_url.startswith(("http://", "https://")) and "support.weixin.qq.com" not in inner_url:
                ref_text = f"{inner_title} {inner_url}"
        elif "<img " in ref_text or "<img\n" in ref_text or ref_type == "3":
            ref_text = "[图片]"
        elif "<emoji" in ref_text or ref_type == "47":
            ref_text = "[表情]"
        elif "<finderFeed" in ref_text:
            nick = _xml_field(_xml_block(ref_text, "finderFeed"), "nickname")
            desc = _xml_field(_xml_block(ref_text, "finderFeed"), "desc")
            ref_text = f"[视频号] {nick} {desc}".strip()
        else:
            ref_text = ""
    elif not ref_text:
        if ref_type == "3":
            ref_text = "[图片]"
        elif ref_type == "34":
            ref_text = "[语音]"
        elif ref_type == "43":
            ref_text = "[视频]"
        elif ref_type == "47":
            ref_text = "[表情]"
    if not ref_text and not ref_sender:
        return None
    return {"sender": ref_sender, "content": _clean_inline(ref_text, 200)}


def normalize_system_text(content: str) -> tuple[str, str | None]:
    """把系统消息 XML 压成可读文本，返回 (new_content, system_type | None)。"""
    if not content or not content.lstrip().startswith(("<", "<?xml")):
        return content, None
    if "revokemsg" in content:
        m = _SYSMSG_TEXT.search(content)
        if m and m.group(1).strip():
            txt = html.unescape(m.group(1).strip()).replace('"', "「", 1).replace('"', "」", 1)
            return txt, "revoke"
    if "sysmsgtemplate" in content:
        body = content.split(":\n", 1)[1] if ":\n" in content else content
        m = _SYSMSG_TEXT.search(body)
        if m and m.group(1).strip():
            txt = re.sub(r"\$[a-zA-Z0-9_.]+\$", "", html.unescape(m.group(1))).strip()
            return txt, "template"
    if "".join(content.split()).startswith("<?xml"):
        return content, "raw_xml"
    return content, None


def parse_appmsg(content: str, local_type: int | None) -> dict[str, Any] | None:
    """把 local_type=49 的 appmsg XML 压成干净可读文本并保留结构化字段。

    改进：
      - 所有抽取字段自动 html.unescape()，消除 &#x20; / &#x0A; / &quot; / &amp;
      - sub_type 4/5 链接卡片补抽 <url> 存入 url 字段
      - sub_type 57 引用消息同时保留回复正文与 <refermsg> 被引用摘要
      - sub_type 51 视频号从 <finderFeed> 抽 nickname + desc（不抽 CDN 链接）
      - sub_type 8 大表情识别为 [表情]
      - sub_type 62 拍一拍正确标为「拍一拍」
    """
    base_type, sub_type = vc.split_msg_type(local_type)
    if base_type != 49:
        return None
    if "<appmsg" not in content:
        return None

    # 仅解析外层 <appmsg>（截掉 <refermsg> 避免误抽内层 <title>/<url>）
    refer_idx = content.find("<refermsg>")
    outer = content[:refer_idx] if refer_idx >= 0 else content

    if sub_type == 0:
        t_str = _xml_field(outer, "type")
        if t_str.isdigit():
            sub_type = int(t_str)

    title = _xml_field(outer, "title")
    des = _xml_field(outer, "des")
    url = _xml_field(outer, "url")
    if url and not url.startswith(("http://", "https://")):
        url = ""
    # 屏蔽微信升级提示假链接
    if "support.weixin.qq.com/security/readtemplate" in url:
        url = ""

    kind = APPMSG_TYPE_LABELS.get(sub_type, "附件")

    # 8: 大表情 / 动图表情
    if sub_type == 8:
        return {"system_type": "appmsg", "appmsg_type": "表情", "content": "[表情]"}

    # 57: 引用回复（<title> 是回复正文，<refermsg> 是被引用的原消息）
    if sub_type == 57:
        reply = title or des
        refer = _parse_refer_block(content)
        if not reply and not refer:
            return None
        display = f"[引用] {reply}" if reply else "[引用]"
        if refer and refer.get("content"):
            who = f"{refer['sender']}: " if refer.get("sender") else ""
            display = f"{display} ↩ {who}{_clean_inline(refer['content'], 100)}"
        res: dict[str, Any] = {
            "system_type": "quote",
            "appmsg_type": kind,
            "quoted": reply,
            "content": display,
        }
        if refer:
            res["refer"] = refer
        return res

    # 19: 聊天记录合并转发
    if sub_type == 19:
        body = des or title
        if not body:
            return None
        body_clean = " / ".join(line.strip() for line in body.splitlines() if line.strip())
        if title and des and title not in body_clean:
            body_clean = f"{title}：{body_clean}"
        return {
            "system_type": "chat_record",
            "appmsg_type": kind,
            "chat_record": body_clean,
            "content": f"[聊天记录] {body_clean}",
        }

    # 51: 视频号（不抽 CDN media URL，只抽作者昵称与文案）
    if sub_type == 51:
        feed = _xml_block(outer, "finderFeed")
        nick = _xml_field(feed, "nickname") if feed else ""
        desc = _xml_field(feed, "desc") if feed else ""
        parts = [p for p in (nick, desc) if p]
        if parts:
            return {
                "system_type": "appmsg",
                "appmsg_type": "视频号",
                "content": f"[视频号] {'：'.join(parts)}",
            }
        if title and "当前版本不支持展示该内容" not in title:
            return {"system_type": "appmsg", "appmsg_type": "视频号", "content": f"[视频号] {title}"}
        return {"system_type": "appmsg", "appmsg_type": "视频号", "content": "[视频号]"}

    # 62: 拍一拍
    if sub_type == 62 and title:
        return {"system_type": "appmsg", "appmsg_type": "拍一拍", "content": f"[拍一拍] {title}"}

    # 1: 带样式/链接的文本
    if sub_type == 1 and (title or des):
        text = title or des
        res = {"system_type": "appmsg", "appmsg_type": "文本", "content": text}
        if url:
            res["url"] = url
        return res

    # 4, 5, 6: 链接卡片 / 视频分享链接 / 文件
    if sub_type in (4, 5, 6):
        label = "文件" if sub_type == 6 else "链接"
        parts = [p for p in (title, des) if p and p != title] if title else [p for p in (des,) if p]
        body = " ".join(([title] if title else []) + parts)
        if not body and not url:
            return None
        res = {
            "system_type": "attachment",
            "appmsg_type": kind,
            "content": f"[{label}] {body}".strip() if body else f"[{label}] {url}",
        }
        if url:
            res["url"] = url
        return res

    # 其余类型：至少保留标题和描述（避免丢信息）
    if title or des:
        parts = [title] if title else []
        if des and des != title:
            parts.append(des)
        res = {
            "system_type": "appmsg",
            "appmsg_type": kind,
            "content": f"[{kind}] {' '.join(parts)}",
        }
        if url:
            res["url"] = url
        return res
    return None


def is_unparsed_placeholder(msg: dict[str, Any]) -> bool:
    """判断一条消息是否真的是未解析占位符（避免把已解析的 `[链接] 标题` 误算为占位符）。"""
    c = (msg.get("content") or "").strip()
    if c in ("[链接/文件]", "[链接]", "[文件]"):
        return True
    if c.startswith("[链接/文件]"):
        return True
    if "<appmsg" in c and msg.get("system_type") not in ("quote", "chat_record", "attachment", "appmsg"):
        return True
    return False


# ── 工具：预计算 md5 → username，避免 N×M 重复哈希 ──────────────────────────

def build_md5_map(contacts: dict[str, dict], con: sqlite3.Connection | None = None) -> dict[str, str]:
    """一次构建 md5(username) -> username 字典。"""
    mapping: dict[str, str] = {}
    for username in contacts:
        mapping[hashlib.md5(username.encode()).hexdigest()] = username
    if con is not None and vc.table_exists(con, "Name2Id"):
        try:
            for row in con.execute("SELECT user_name FROM Name2Id"):
                u = str(row["user_name"] or "")
                if u:
                    mapping[hashlib.md5(u.encode()).hexdigest()] = u
        except sqlite3.Error:
            pass
    return mapping


def decode_and_enrich_row(
    row: sqlite3.Row,
    db_name: str,
    table: str,
    chat: dict[str, Any],
    contacts: dict[str, dict],
    name2id: dict[int, str],
) -> tuple[str, str, str, str, dict[str, Any] | None]:
    """轻量解码一行原始消息，返回 (sender_username, sender, content, url, appmsg_parsed)。"""
    local_type = row["local_type"]
    base_type, _ = vc.split_msg_type(local_type)
    comp_flag = row["compression_flag"] if "compression_flag" in row.keys() else None
    raw = vc.decode_value(row["message_content"], comp_flag) or vc.decode_value(row["compress_content"], comp_flag)
    prefix_sender, body = safe_parse_sender_prefix(raw)

    sender_username = ""
    sender_id = row["real_sender_id"]
    if sender_id is not None:
        try:
            sender_username = name2id.get(int(sender_id), "")
        except (TypeError, ValueError):
            sender_username = ""
    if not sender_username:
        sender_username = prefix_sender

    if chat.get("is_group"):
        sender = vc.display_name(sender_username, contacts) if sender_username else ""
    elif sender_username and sender_username != chat["username"]:
        sender = vc.display_name(sender_username, contacts)
    elif str(sender_id) == "2":
        sender = "我"
    else:
        sender = chat["display_name"]

    url = ""
    parsed: dict[str, Any] | None = None
    if base_type == 1:
        text = body.strip()
    elif base_type == 49:
        parsed = parse_appmsg(body, local_type)
        if parsed:
            text = parsed["content"]
            url = parsed.get("url", "")
        else:
            text = vc.format_content(local_type, body, False, None, chat["username"], int(row["create_time"] or 0))
    elif base_type in (10000, 10002):
        text, _ = normalize_system_text(body.strip())
    else:
        text = vc.format_content(local_type, body, False, None, chat["username"], int(row["create_time"] or 0))

    return sender_username, sender, text, url, parsed


# ── 本地 FTS5 索引 ($VAULT/index/search.db) ───────────────────────────────────

def index_db_path(vault: Path) -> Path:
    return vault / "index" / "search.db"


def _lock_path(vault: Path) -> Path:
    return vault / "index" / "search.lock"


def _init_schema(con: sqlite3.Connection) -> None:
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        CREATE TABLE IF NOT EXISTS shards (
            db_name TEXT PRIMARY KEY,
            mtime_ns INTEGER NOT NULL,
            size INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS watermarks (
            db_name TEXT NOT NULL,
            table_name TEXT NOT NULL,
            max_local_id INTEGER NOT NULL,
            PRIMARY KEY (db_name, table_name)
        );
        CREATE TABLE IF NOT EXISTS chats (
            chat_id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_username TEXT UNIQUE NOT NULL,
            is_group INTEGER NOT NULL DEFAULT 0,
            msg_count INTEGER NOT NULL DEFAULT 0,
            first_ts INTEGER NOT NULL DEFAULT 0,
            last_ts INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS chat_shards (
            db_name TEXT NOT NULL,
            chat_username TEXT NOT NULL,
            is_group INTEGER NOT NULL DEFAULT 0,
            msg_count INTEGER NOT NULL DEFAULT 0,
            first_ts INTEGER NOT NULL DEFAULT 0,
            last_ts INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (db_name, chat_username)
        );
        CREATE TABLE IF NOT EXISTS msgs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id INTEGER NOT NULL,
            db_name TEXT NOT NULL,
            table_name TEXT NOT NULL,
            local_id INTEGER NOT NULL,
            server_id INTEGER,
            ts INTEGER NOT NULL,
            local_type INTEGER NOT NULL,
            base_type INTEGER NOT NULL,
            sub_type INTEGER NOT NULL,
            sender_username TEXT NOT NULL DEFAULT '',
            sender TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL DEFAULT '',
            url TEXT NOT NULL DEFAULT ''
        );
        """
    )


def _create_indexes_and_fts(con: sqlite3.Connection, *, rebuild_fts: bool = True) -> None:
    con.executescript(
        """
        CREATE INDEX IF NOT EXISTS idx_msgs_chat_ts ON msgs(chat_id, ts);
        CREATE INDEX IF NOT EXISTS idx_msgs_ts ON msgs(ts);
        CREATE INDEX IF NOT EXISTS idx_msgs_type_ts ON msgs(base_type, sub_type, ts);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_msgs_src ON msgs(db_name, table_name, local_id);
        CREATE VIRTUAL TABLE IF NOT EXISTS msgs_fts USING fts5(
            content,
            url,
            content='msgs',
            content_rowid='id',
            tokenize='trigram'
        );
        """
    )
    if rebuild_fts:
        con.execute("INSERT INTO msgs_fts(msgs_fts) VALUES('rebuild')")


def _shard_fingerprint(path: Path) -> tuple[int, int]:
    st = path.stat()
    return int(st.st_mtime_ns), int(st.st_size)


def index_status(decrypted: Path, vault: Path) -> dict[str, Any]:
    """检查索引状态（完全只读，不修改磁盘）。"""
    idx = index_db_path(vault)
    shards = message_shard_dbs(decrypted)
    if not idx.exists():
        return {
            "exists": False,
            "path": str(idx),
            "synced": False,
            "shard_count": len(shards),
            "stale_shards": [p.name for p in shards],
            "indexed_messages": 0,
            "chats_indexed": 0,
            "size_bytes": 0,
            "built_at": "",
            "hint": "运行 wx index --build 建立本地 FTS5 索引（全库检索可提速百倍）",
        }
    try:
        con = sqlite3.connect(f"file:{idx}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
    except sqlite3.Error as exc:
        return {
            "exists": True,
            "path": str(idx),
            "synced": False,
            "error": str(exc),
            "hint": "索引无法读取，运行 wx index --rebuild 重建",
        }
    try:
        meta = {r["key"]: r["value"] for r in con.execute("SELECT key, value FROM meta")}
        if meta.get("schema_version") != INDEX_SCHEMA_VERSION:
            return {
                "exists": True,
                "path": str(idx),
                "synced": False,
                "schema_version": meta.get("schema_version", ""),
                "expected_schema": INDEX_SCHEMA_VERSION,
                "hint": "索引版本过旧，运行 wx index --rebuild 重建",
            }
        recorded = {r["db_name"]: (int(r["mtime_ns"]), int(r["size"])) for r in con.execute("SELECT db_name, mtime_ns, size FROM shards")}
        stale: list[str] = []
        for p in shards:
            fp = _shard_fingerprint(p)
            if recorded.get(p.name) != fp:
                stale.append(p.name)
        removed = sorted(set(recorded.keys()) - {p.name for p in shards})
        msg_count = int(con.execute("SELECT COUNT(*) FROM msgs").fetchone()[0])
        chat_count = int(con.execute("SELECT COUNT(*) FROM chats").fetchone()[0])
        return {
            "exists": True,
            "path": str(idx),
            "schema_version": meta.get("schema_version", ""),
            "synced": not stale and not removed,
            "shard_count": len(shards),
            "stale_shards": stale,
            "removed_shards": removed,
            "indexed_messages": msg_count,
            "chats_indexed": chat_count,
            "size_bytes": idx.stat().st_size,
            "size_mb": round(idx.stat().st_size / (1024 * 1024), 1),
            "built_at": meta.get("built_at", ""),
            "updated_at": meta.get("updated_at", ""),
        }
    except sqlite3.Error as exc:
        return {
            "exists": True,
            "path": str(idx),
            "synced": False,
            "error": str(exc),
            "hint": "索引损坏，运行 wx index --rebuild 重建",
        }
    finally:
        con.close()


def _extract_shard_rows(
    db_path: Path,
    contacts: dict[str, dict],
    contact_md5: dict[str, str],
    watermarks: dict[str, int] | None = None,
) -> tuple[list[tuple], dict[str, tuple[int, int, int, bool]], dict[str, int]]:
    """从单个 message_N.db 抽取可索引消息，返回 (rows, chat_stats, new_watermarks)。

    rows 项: (chat_username, is_group, db_name, table_name, local_id, server_id,
              ts, local_type, base_type, sub_type, sender_username, sender, content, url)
    chat_stats[chat_username] = (msg_count, first_ts, last_ts, is_group)
    """
    rows_out: list[tuple] = []
    chat_stats: dict[str, tuple[int, int, int, bool]] = {}
    new_watermarks: dict[str, int] = {}

    con = vc.connect(db_path)
    try:
        tables = [r["name"] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
        )]
        name2id = vc.load_name2id(con)
        md5_map = dict(contact_md5)
        for u in name2id.values():
            if u:
                md5_map[hashlib.md5(u.encode()).hexdigest()] = u

        for table in tables:
            md5_hex = table[4:]
            username = md5_map.get(md5_hex, "") or table
            is_group = "@chatroom" in username
            chat = {
                "username": username,
                "display_name": vc.display_name(username, contacts) if username != table else table,
                "is_group": is_group,
            }
            cols = vc.message_columns(con, table)
            lid_col = cols.get("local_id")
            ts_col = cols.get("create_time")
            lt_col = cols.get("local_type")
            if not lid_col or not ts_col or not lt_col:
                continue

            wm = (watermarks or {}).get(table, -1)
            # 顺便拿全表统计（单条聚合极快）
            stat_row = con.execute(
                f"SELECT COUNT(*), MIN({ts_col}), MAX({ts_col}), MAX({lid_col}) FROM [{table}]"
            ).fetchone()
            t_cnt = int(stat_row[0] or 0)
            t_min = int(stat_row[1] or 0)
            t_max = int(stat_row[2] or 0)
            t_max_lid = int(stat_row[3] or 0) if stat_row[3] is not None else -1

            if t_cnt > 0:
                prev = chat_stats.get(username)
                if prev is None:
                    chat_stats[username] = (t_cnt, t_min, t_max, is_group)
                else:
                    chat_stats[username] = (
                        prev[0] + t_cnt,
                        min(prev[1], t_min) if (prev[1] and t_min) else (prev[1] or t_min),
                        max(prev[2], t_max),
                        is_group,
                    )

            if t_max_lid >= 0:
                new_watermarks[table] = t_max_lid

            if t_cnt == 0 or (wm >= 0 and t_max_lid <= wm):
                continue

            # 只读可索引基础类型（text / appmsg / system / revoke）且 local_id > wm
            select_parts = []
            for key in ("local_id", "server_id", "local_type", "create_time",
                        "real_sender_id", "message_content", "compress_content", "compression_flag"):
                c = cols.get(key)
                select_parts.append(f"{c} AS {key}" if c else f"NULL AS {key}")

            where_parts = [f"({lt_col} & 4294967295) IN (1, 49, 10000, 10002)"]
            params: list[Any] = []
            if wm >= 0:
                where_parts.append(f"{lid_col} > ?")
                params.append(wm)

            sql = f"SELECT {', '.join(select_parts)} FROM [{table}] WHERE {' AND '.join(where_parts)}"
            for row in con.execute(sql, params):
                local_type = int(row["local_type"] or 0)
                base_type, sub_type = vc.split_msg_type(local_type)
                sender_username, sender, text, url, _ = decode_and_enrich_row(
                    row, db_path.name, table, chat, contacts, name2id
                )
                if not text and not url:
                    continue
                rows_out.append((
                    username,
                    1 if is_group else 0,
                    db_path.name,
                    table,
                    int(row["local_id"]),
                    int(row["server_id"]) if row["server_id"] is not None else None,
                    int(row["create_time"] or 0),
                    local_type,
                    base_type,
                    sub_type,
                    sender_username,
                    sender,
                    text,
                    url,
                ))
    finally:
        con.close()
    return rows_out, chat_stats, new_watermarks


def _ensure_chat_id(con: sqlite3.Connection, cache: dict[str, int], username: str, is_group: int) -> int:
    cid = cache.get(username)
    if cid is not None:
        return cid
    con.execute(
        "INSERT OR IGNORE INTO chats(chat_username, is_group) VALUES(?, ?)",
        (username, is_group),
    )
    cid = int(con.execute("SELECT chat_id FROM chats WHERE chat_username = ?", (username,)).fetchone()[0])
    cache[username] = cid
    return cid


def build_or_update_index(
    decrypted: Path,
    vault: Path,
    *,
    rebuild: bool = False,
) -> dict[str, Any]:
    """构建（首次/rebuild）或增量更新本地 FTS5 索引。"""
    started = time.time()
    idx_path = index_db_path(vault)
    idx_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(idx_path.parent, 0o700)
    except OSError:
        pass

    lock_file = _lock_path(vault)
    with lock_file.open("w") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            shards = message_shard_dbs(decrypted)
            if not shards:
                raise RuntimeError(f"找不到消息分片库：{decrypted}/message")

            contacts, _ = vc.load_contacts(decrypted)
            contact_md5 = build_md5_map(contacts)

            need_full = rebuild or not idx_path.exists()
            if not need_full:
                st = index_status(decrypted, vault)
                if st.get("error") or st.get("schema_version") != INDEX_SCHEMA_VERSION or st.get("removed_shards"):
                    need_full = True
                elif st.get("synced"):
                    return {
                        "mode": "noop",
                        "path": str(idx_path),
                        "indexed_messages": st["indexed_messages"],
                        "added_messages": 0,
                        "updated_shards": [],
                        "skipped_shards": [p.name for p in shards],
                        "size_mb": st.get("size_mb", 0),
                        "took_ms": int((time.time() - started) * 1000),
                    }

            if need_full:
                return _build_full_locked(idx_path, shards, contacts, contact_md5, started)
            return _update_incremental_locked(idx_path, shards, contacts, contact_md5, started)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def _build_full_locked(
    idx_path: Path,
    shards: list[Path],
    contacts: dict[str, dict],
    contact_md5: dict[str, str],
    started: float,
) -> dict[str, Any]:
    tmp_path = idx_path.with_suffix(".db.tmp")
    if tmp_path.exists():
        tmp_path.unlink()

    con = sqlite3.connect(tmp_path)
    try:
        con.execute("PRAGMA synchronous = OFF")
        con.execute("PRAGMA journal_mode = OFF")
        con.execute("PRAGMA temp_store = MEMORY")
        con.execute("PRAGMA cache_size = -131072")
        _init_schema(con)

        chat_cache: dict[str, int] = {}
        global_chat_stats: dict[str, list[int]] = {}  # username -> [count, first_ts, last_ts, is_group]
        total_inserted = 0
        now_iso = dt.datetime.now().isoformat(timespec="seconds")

        for shard in shards:
            fp_mtime, fp_size = _shard_fingerprint(shard)
            rows, shard_stats, watermarks = _extract_shard_rows(shard, contacts, contact_md5, None)

            for u, (cnt, fts, lts, is_grp) in shard_stats.items():
                con.execute(
                    "INSERT OR REPLACE INTO chat_shards(db_name, chat_username, is_group, msg_count, first_ts, last_ts) "
                    "VALUES(?,?,?,?,?,?)",
                    (shard.name, u, 1 if is_grp else 0, cnt, fts, lts),
                )
                cur = global_chat_stats.get(u)
                if cur is None:
                    global_chat_stats[u] = [cnt, fts, lts, 1 if is_grp else 0]
                else:
                    cur[0] += cnt
                    cur[1] = min(cur[1], fts) if (cur[1] and fts) else (cur[1] or fts)
                    cur[2] = max(cur[2], lts)

            batch: list[tuple] = []
            for r in rows:
                cid = _ensure_chat_id(con, chat_cache, r[0], r[1])
                batch.append((cid, r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13]))
                if len(batch) >= 20000:
                    con.executemany(
                        "INSERT INTO msgs(chat_id, db_name, table_name, local_id, server_id, ts, "
                        "local_type, base_type, sub_type, sender_username, sender, content, url) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        batch,
                    )
                    total_inserted += len(batch)
                    batch.clear()
            if batch:
                con.executemany(
                    "INSERT INTO msgs(chat_id, db_name, table_name, local_id, server_id, ts, "
                    "local_type, base_type, sub_type, sender_username, sender, content, url) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    batch,
                )
                total_inserted += len(batch)

            con.executemany(
                "INSERT OR REPLACE INTO watermarks(db_name, table_name, max_local_id) VALUES(?,?,?)",
                [(shard.name, t, lid) for t, lid in watermarks.items()],
            )
            con.execute(
                "INSERT OR REPLACE INTO shards(db_name, mtime_ns, size, updated_at) VALUES(?,?,?,?)",
                (shard.name, fp_mtime, fp_size, now_iso),
            )
            con.commit()

        # 写入每个会话的聚合统计
        for u, (cnt, fts, lts, is_grp) in global_chat_stats.items():
            cid = _ensure_chat_id(con, chat_cache, u, is_grp)
            con.execute(
                "UPDATE chats SET msg_count=?, first_ts=?, last_ts=?, is_group=? WHERE chat_id=?",
                (cnt, fts, lts, is_grp, cid),
            )

        con.executemany(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)",
            [
                ("schema_version", INDEX_SCHEMA_VERSION),
                ("built_at", now_iso),
                ("updated_at", now_iso),
                ("total_indexed", str(total_inserted)),
            ],
        )
        con.commit()

        # 最后一次性建 B-Tree 索引和 FTS5 倒排索引（比逐行维护快 3-5 倍）
        _create_indexes_and_fts(con, rebuild_fts=True)
        con.commit()
    except Exception:
        con.close()
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    else:
        con.close()

    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, idx_path)
    size_bytes = idx_path.stat().st_size
    return {
        "mode": "full",
        "path": str(idx_path),
        "indexed_messages": total_inserted,
        "added_messages": total_inserted,
        "updated_shards": [p.name for p in shards],
        "skipped_shards": [],
        "chats_indexed": len(global_chat_stats),
        "size_bytes": size_bytes,
        "size_mb": round(size_bytes / (1024 * 1024), 1),
        "took_ms": int((time.time() - started) * 1000),
    }


def _update_incremental_locked(
    idx_path: Path,
    shards: list[Path],
    contacts: dict[str, dict],
    contact_md5: dict[str, str],
    started: float,
) -> dict[str, Any]:
    con = sqlite3.connect(idx_path)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA synchronous = NORMAL")
        con.execute("PRAGMA cache_size = -65536")
        recorded = {
            r["db_name"]: (int(r["mtime_ns"]), int(r["size"]))
            for r in con.execute("SELECT db_name, mtime_ns, size FROM shards")
        }
        chat_cache = {
            r["chat_username"]: int(r["chat_id"])
            for r in con.execute("SELECT chat_id, chat_username FROM chats")
        }

        updated_shards: list[str] = []
        skipped_shards: list[str] = []
        added_total = 0
        now_iso = dt.datetime.now().isoformat(timespec="seconds")

        for shard in shards:
            fp_mtime, fp_size = _shard_fingerprint(shard)
            prev_fp = recorded.get(shard.name)
            if prev_fp == (fp_mtime, fp_size):
                skipped_shards.append(shard.name)
                continue

            # 若文件变小（如微信分片重排/清空），安全起见转全量重建
            if prev_fp is not None and fp_size < prev_fp[1]:
                con.close()
                return _build_full_locked(idx_path, shards, contacts, contact_md5, started)

            wm_map = {
                r["table_name"]: int(r["max_local_id"])
                for r in con.execute(
                    "SELECT table_name, max_local_id FROM watermarks WHERE db_name = ?",
                    (shard.name,),
                )
            }
            rows, shard_stats, new_wms = _extract_shard_rows(shard, contacts, contact_md5, wm_map)

            # 检测是否有表 max_local_id 回退
            if any(new_wms.get(t, -1) < old_wm for t, old_wm in wm_map.items() if t in new_wms):
                con.close()
                return _build_full_locked(idx_path, shards, contacts, contact_md5, started)

            for r in rows:
                cid = _ensure_chat_id(con, chat_cache, r[0], r[1])
                cur = con.execute(
                    "INSERT OR IGNORE INTO msgs(chat_id, db_name, table_name, local_id, server_id, ts, "
                    "local_type, base_type, sub_type, sender_username, sender, content, url) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (cid, r[2], r[3], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13]),
                )
                if cur.rowcount > 0:
                    rowid = cur.lastrowid
                    con.execute(
                        "INSERT INTO msgs_fts(rowid, content, url) VALUES(?, ?, ?)",
                        (rowid, r[12], r[13]),
                    )
                    added_total += 1

            # 精确更新涉及会话的跨分片统计
            for u, (cnt, fts, lts, is_grp) in shard_stats.items():
                cid = _ensure_chat_id(con, chat_cache, u, is_grp)
                con.execute(
                    "INSERT OR REPLACE INTO chat_shards(db_name, chat_username, is_group, msg_count, first_ts, last_ts) "
                    "VALUES(?,?,?,?,?,?)",
                    (shard.name, u, 1 if is_grp else 0, cnt, fts, lts),
                )
                agg = con.execute(
                    "SELECT SUM(msg_count), MIN(CASE WHEN first_ts > 0 THEN first_ts END), MAX(last_ts) "
                    "FROM chat_shards WHERE chat_username = ?",
                    (u,),
                ).fetchone()
                con.execute(
                    "UPDATE chats SET msg_count=?, first_ts=?, last_ts=?, is_group=? WHERE chat_id=?",
                    (int(agg[0] or 0), int(agg[1] or 0), int(agg[2] or 0), 1 if is_grp else 0, cid),
                )

            con.executemany(
                "INSERT OR REPLACE INTO watermarks(db_name, table_name, max_local_id) VALUES(?,?,?)",
                [(shard.name, t, lid) for t, lid in new_wms.items()],
            )
            con.execute(
                "INSERT OR REPLACE INTO shards(db_name, mtime_ns, size, updated_at) VALUES(?,?,?,?)",
                (shard.name, fp_mtime, fp_size, now_iso),
            )
            updated_shards.append(shard.name)

        total_indexed = int(con.execute("SELECT COUNT(*) FROM msgs").fetchone()[0])
        con.executemany(
            "INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)",
            [("updated_at", now_iso), ("total_indexed", str(total_indexed))],
        )
        con.commit()
        size_bytes = idx_path.stat().st_size
        return {
            "mode": "incremental",
            "path": str(idx_path),
            "indexed_messages": total_indexed,
            "added_messages": added_total,
            "updated_shards": updated_shards,
            "skipped_shards": skipped_shards,
            "size_bytes": size_bytes,
            "size_mb": round(size_bytes / (1024 * 1024), 1),
            "took_ms": int((time.time() - started) * 1000),
        }
    finally:
        con.close()


# ── 搜索条件编译与 FTS5 锚点提取 ──────────────────────────────────────────────

class SearchSpec:
    """统一的搜索过滤条件（供 FTS5 索引与无索引快扫共用）。"""

    def __init__(
        self,
        keyword: str = "",
        *,
        and_terms: list[str] | None = None,
        any_terms: list[str] | None = None,
        not_terms: list[str] | None = None,
        regex_pattern: str | None = None,
        sender_query: str | None = None,
        type_name: str | None = None,
        start_ts: int | None = None,
        end_ts: int | None = None,
        chat_usernames: set[str] | None = None,
    ):
        self.keyword = (keyword or "").strip()
        self.and_terms = [t.strip() for t in (and_terms or []) if t and t.strip()]
        self.any_terms = [t.strip() for t in (any_terms or []) if t and t.strip()]
        self.not_terms = [t.strip() for t in (not_terms or []) if t and t.strip()]
        self.regex_pattern = regex_pattern or ""
        self.regex = re.compile(regex_pattern, re.I) if regex_pattern else None
        self.sender_query = (sender_query or "").strip()
        self.sender_lower = self.sender_query.lower()
        self.type_name = type_name
        self.start_ts = start_ts
        self.end_ts = end_ts
        self.chat_usernames = chat_usernames

        # 必中词列表（小写）
        self.must_terms_lower: list[str] = []
        if self.keyword:
            self.must_terms_lower.append(self.keyword.lower())
        for t in self.and_terms:
            tl = t.lower()
            if tl not in self.must_terms_lower:
                self.must_terms_lower.append(tl)
        self.any_terms_lower = [t.lower() for t in self.any_terms]
        self.not_terms_lower = [t.lower() for t in self.not_terms]

    def matches_sender(self, sender: str, sender_username: str, contacts: dict[str, dict] | None = None) -> bool:
        if not self.sender_lower:
            return True
        if self.sender_lower in (sender or "").lower() or self.sender_lower in (sender_username or "").lower():
            return True
        if contacts and sender_username and sender_username in contacts:
            c = contacts[sender_username]
            for f in ("display_name", "remark", "nick_name", "alias"):
                if self.sender_lower in str(c.get(f) or "").lower():
                    return True
        return False

    def matches_text(self, content: str, url: str = "") -> bool:
        haystack = f"{content}\n{url}" if url else content
        hl = haystack.lower()
        for t in self.must_terms_lower:
            if t not in hl:
                return False
        if self.any_terms_lower and not any(t in hl for t in self.any_terms_lower):
            return False
        for t in self.not_terms_lower:
            if t in hl:
                return False
        if self.regex is not None and not self.regex.search(haystack):
            return False
        return True

    def fts_match_expr(self) -> str | None:
        """构造 FTS5 trigram MATCH 表达式（仅返回可安全缩小候选集的必中/OR 锚点）。"""
        def _quote(term: str) -> str:
            return '"' + term.replace('"', '""') + '"'

        # 1) 必中词中所有长度 >= 3 的项（trigram 要求 >= 3 字符）
        trigram_must = [t for t in self.must_terms_lower if len(t) >= 3]
        parts: list[str] = [_quote(t) for t in trigram_must]

        # 2) 如果 any_terms 全部长度 >= 3，也能安全下推为 AND (a OR b OR c)
        if self.any_terms_lower and all(len(t) >= 3 for t in self.any_terms_lower):
            or_expr = " OR ".join(_quote(t) for t in self.any_terms_lower)
            parts.append(f"({or_expr})" if len(self.any_terms_lower) > 1 else or_expr)

        # 3) 如果前两项都没锚点，尝试从简单正则里提取安全字面量（仅当无顶层 | 时）
        if not parts and self.regex_pattern and "|" not in self.regex_pattern:
            # 找最长的纯字面量段（不含正则元字符）
            lit_chunks = re.findall(r"[^\.\*\+\?\^\$\(\)\[\]\{\}\\\|]+", self.regex_pattern)
            # 排除紧跟 ? 或 * 的可选尾部字符
            safe_lits = [c for c in lit_chunks if len(c) >= 3]
            if safe_lits:
                # 仅在正则没有 ? * 修饰该段尾部时保守取非尾部
                best = max(safe_lits, key=len)
                idx = self.regex_pattern.find(best)
                end = idx + len(best)
                if end < len(self.regex_pattern) and self.regex_pattern[end] in "?*{":
                    best = best[:-1]
                if len(best) >= 3:
                    parts.append(_quote(best))

        return " AND ".join(parts) if parts else None


# ── FTS5 索引查询 ─────────────────────────────────────────────────────────────

def _resolve_sender_usernames(sender_query: str, contacts: dict[str, dict]) -> set[str]:
    q = sender_query.lower()
    matched: set[str] = set()
    for u, c in contacts.items():
        if any(q in str(c.get(f) or "").lower() for f in ("username", "display_name", "remark", "nick_name", "alias")):
            matched.add(u)
    return matched


def search_via_index(
    decrypted: Path,
    vault: Path,
    spec: SearchSpec,
    contacts: dict[str, dict],
    *,
    reader_mode: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """使用 FTS5 索引检索；若发现有热分片更新：
    - 非 reader 模式：先做毫秒级增量同步再查
    - reader 模式（只读沙箱）：查索引 + 内存补扫热分片 delta 行
    """
    idx_path = index_db_path(vault)
    st = index_status(decrypted, vault)
    if not st.get("exists") or st.get("error") or st.get("schema_version") != INDEX_SCHEMA_VERSION:
        raise FileNotFoundError("index_unavailable")

    engine = "fts5"
    delta_rows: list[dict[str, Any]] = []
    stale_shards = st.get("stale_shards") or []

    if stale_shards:
        if not reader_mode and not st.get("removed_shards"):
            inc = build_or_update_index(decrypted, vault, rebuild=False)
            engine = f"fts5+auto_{inc['mode']}"
        else:
            engine = "fts5+delta"

    con = sqlite3.connect(f"file:{idx_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        # 若只读模式下存在变更分片，先在内存里补扫这些分片 local_id > watermark 的新增行
        if stale_shards and reader_mode:
            contact_md5 = build_md5_map(contacts)
            for name in stale_shards:
                shard_path = decrypted / "message" / name
                if not shard_path.exists():
                    continue
                wm_map = {
                    r["table_name"]: int(r["max_local_id"])
                    for r in con.execute("SELECT table_name, max_local_id FROM watermarks WHERE db_name=?", (name,))
                }
                extracted, _, _ = _extract_shard_rows(shard_path, contacts, contact_md5, wm_map)
                for r in extracted:
                    u, is_grp, dbn, tbl, lid, sid, ts, lt, bt, sbt, su, snd, txt, url = r
                    if spec.chat_usernames and u not in spec.chat_usernames:
                        continue
                    if spec.start_ts is not None and ts < spec.start_ts:
                        continue
                    if spec.end_ts is not None and ts > spec.end_ts:
                        continue
                    if not matches_extended_type(lt, spec.type_name):
                        continue
                    if not spec.matches_sender(snd, su, contacts):
                        continue
                    if not spec.matches_text(txt, url):
                        continue
                    delta_rows.append(_row_dict(
                        dbn, tbl, lid, sid, ts, lt, su, snd, txt, url, u, contacts
                    ))

        # 构造 SQL 查询
        fts_expr = spec.fts_match_expr()
        where: list[str] = []
        params: list[Any] = []

        if fts_expr:
            if spec.chat_usernames:
                # 指定会话时走 IN 子查询（单次 FTS5 + Bloom filter 与 chat_id/ts 范围交集），
                # 避免 SQLite JOIN 把 msgs_fts 放到内循环对 20 万行逐行探测（30s -> 6ms）
                from_sql = "FROM msgs m JOIN chats c ON m.chat_id = c.chat_id"
                where.append("m.id IN (SELECT rowid FROM msgs_fts WHERE msgs_fts MATCH ?)")
                params.append(fts_expr)
            else:
                # 全库检索用 CROSS JOIN 锁定 FTS5 为外层驱动表，避免按时间范围回扫 msgs_fts
                from_sql = "FROM msgs_fts CROSS JOIN msgs m ON msgs_fts.rowid = m.id JOIN chats c ON m.chat_id = c.chat_id"
                where.append("msgs_fts MATCH ?")
                params.append(fts_expr)
        else:
            from_sql = "FROM msgs m JOIN chats c ON m.chat_id = c.chat_id"
            engine = engine.replace("fts5", "index_scan")
            # 把短词（1~2 字）下推到 SQLite C 层 instr/lower 过滤
            for t in spec.must_terms_lower:
                where.append("(instr(lower(m.content), ?) > 0 OR instr(lower(m.url), ?) > 0)")
                params.extend([t, t])
            if spec.any_terms_lower:
                or_parts = []
                for t in spec.any_terms_lower:
                    or_parts.append("(instr(lower(m.content), ?) > 0 OR instr(lower(m.url), ?) > 0)")
                    params.extend([t, t])
                where.append(f"({' OR '.join(or_parts)})")

        if spec.chat_usernames:
            marks = ",".join("?" for _ in spec.chat_usernames)
            where.append(f"c.chat_username IN ({marks})")
            params.extend(sorted(spec.chat_usernames))

        if spec.start_ts is not None:
            where.append("m.ts >= ?")
            params.append(spec.start_ts)
        if spec.end_ts is not None:
            where.append("m.ts <= ?")
            params.append(spec.end_ts)

        if spec.type_name:
            t_spec = EXTENDED_TYPE_FILTERS.get(spec.type_name)
            if t_spec:
                base, subs = t_spec
                where.append("m.base_type = ?")
                params.append(base)
                if subs is not None:
                    marks = ",".join("?" for _ in subs)
                    where.append(f"m.sub_type IN ({marks})")
                    params.extend(subs)

        if spec.sender_query:
            matched_u = _resolve_sender_usernames(spec.sender_query, contacts)
            s_parts = ["instr(lower(m.sender), ?) > 0", "instr(lower(m.sender_username), ?) > 0"]
            params.extend([spec.sender_lower, spec.sender_lower])
            if matched_u and len(matched_u) <= 500:
                marks = ",".join("?" for _ in matched_u)
                s_parts.append(f"m.sender_username IN ({marks})")
                params.extend(sorted(matched_u))
            where.append(f"({' OR '.join(s_parts)})")

        where_sql = f"WHERE {' AND '.join(where)}" if where else ""
        sql = (
            "SELECT m.db_name, m.table_name, m.local_id, m.server_id, m.ts, m.local_type, "
            "m.sender_username, m.sender, m.content, m.url, c.chat_username "
            f"{from_sql} {where_sql}"
        )

        results: list[dict[str, Any]] = []
        scanned = 0
        for r in con.execute(sql, params):
            scanned += 1
            txt = r["content"] or ""
            url = r["url"] or ""
            if not spec.matches_text(txt, url):
                continue
            if not spec.matches_sender(r["sender"] or "", r["sender_username"] or "", contacts):
                continue
            results.append(_row_dict(
                r["db_name"], r["table_name"], int(r["local_id"]), r["server_id"],
                int(r["ts"]), int(r["local_type"]), r["sender_username"] or "",
                r["sender"] or "", txt, url, r["chat_username"], contacts,
            ))

        if delta_rows:
            results.extend(delta_rows)

        meta = {
            "engine": engine,
            "fts_query": fts_expr or "",
            "candidates_checked": scanned,
            "delta_matched": len(delta_rows),
        }
        return results, meta
    finally:
        con.close()


def _row_dict(
    db_name: str,
    table_name: str,
    local_id: int,
    server_id: Any,
    ts: int,
    local_type: int,
    sender_username: str,
    sender: str,
    content: str,
    url: str,
    chat_username: str,
    contacts: dict[str, dict],
) -> dict[str, Any]:
    base_type, sub_type = vc.split_msg_type(local_type)
    label = APPMSG_TYPE_LABELS.get(sub_type, "附件") if base_type == 49 else vc.type_label(local_type)
    d: dict[str, Any] = {
        "db": db_name,
        "table": table_name,
        "local_id": local_id,
        "server_id": server_id,
        "type": label,
        "local_type": local_type,
        "sender": sender or (vc.display_name(sender_username, contacts) if sender_username else ""),
        "sender_username": sender_username,
        "timestamp": ts,
        "time": dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "",
        "content": content,
        "chat": vc.display_name(chat_username, contacts) if chat_username in contacts else chat_username,
        "chat_username": chat_username,
    }
    if url:
        d["url"] = url
    return d


# ── 无索引回退快扫（严格 partial 检测 + 预建 md5 表） ─────────────────────────

def search_direct_scan(
    decrypted: Path,
    spec: SearchSpec,
    contacts: dict[str, dict],
    *,
    per_slice: int | None = None,
    max_scan: int = 300000,
    slices: list[tuple[int | None, int | None]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """不依赖 FTS5 索引的快速直扫：
    - 一次建好 md5_map，避免 1.28 亿次冗余哈希
    - 严格检测 per_slice 与 max_scan 截断，绝不静默丢数据却报 partial=false
    - 单会话模式默认 per_slice=None（不截断），确保零漏检
    """
    contact_md5 = build_md5_map(contacts)
    target_tables: set[str] | None = None
    if spec.chat_usernames:
        target_tables = {vc.message_table(u) for u in spec.chat_usernames}

    windows = slices if slices else [(spec.start_ts, spec.end_ts)]
    found: list[dict[str, Any]] = []
    scanned = 0
    partial = False
    truncated_reasons: set[str] = set()
    truncated_slices = 0

    for db_path in message_shard_dbs(decrypted):
        if max_scan > 0 and scanned >= max_scan:
            partial = True
            truncated_reasons.add("max_scan")
            break
        con = vc.connect(db_path)
        try:
            all_tables = [r["name"] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
            )]
            tables = [t for t in all_tables if t in target_tables] if target_tables is not None else all_tables
            if not tables:
                continue

            name2id = vc.load_name2id(con)
            md5_map = dict(contact_md5)
            for u in name2id.values():
                if u:
                    md5_map[hashlib.md5(u.encode()).hexdigest()] = u

            for table in tables:
                if max_scan > 0 and scanned >= max_scan:
                    partial = True
                    truncated_reasons.add("max_scan")
                    break
                username = md5_map.get(table[4:], "") or table
                chat = {
                    "username": username,
                    "display_name": vc.display_name(username, contacts) if username != table else table,
                    "is_group": "@chatroom" in username,
                }
                cols = vc.message_columns(con, table)
                ts_col = cols.get("create_time")
                lt_col = cols.get("local_type")
                select_parts = []
                for key in ("local_id", "server_id", "local_type", "create_time",
                            "real_sender_id", "message_content", "compress_content", "compression_flag"):
                    c = cols.get(key)
                    select_parts.append(f"{c} AS {key}" if c else f"NULL AS {key}")

                type_clauses, type_params = sql_type_clause(lt_col, spec.type_name) if lt_col else ([], [])

                for lo, hi in windows:
                    if max_scan > 0 and scanned >= max_scan:
                        partial = True
                        truncated_reasons.add("max_scan")
                        break
                    clauses = list(type_clauses)
                    params = list(type_params)
                    if lo is not None and ts_col:
                        clauses.append(f"{ts_col} >= ?")
                        params.append(lo)
                    if hi is not None and ts_col:
                        clauses.append(f"{ts_col} <= ?")
                        params.append(hi)
                    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                    sql = f"SELECT {', '.join(select_parts)} FROM [{table}] {where_sql} ORDER BY {ts_col or 'local_id'} DESC"
                    # 多取 1 条以精确判断是否触发 per_slice 截断
                    if per_slice is not None and per_slice > 0:
                        sql += " LIMIT ?"
                        params.append(per_slice + 1)

                    slice_count = 0
                    for row in con.execute(sql, params):
                        if per_slice is not None and per_slice > 0 and slice_count >= per_slice:
                            partial = True
                            truncated_reasons.add("per_slice")
                            truncated_slices += 1
                            break
                        if max_scan > 0 and scanned >= max_scan:
                            partial = True
                            truncated_reasons.add("max_scan")
                            break
                        slice_count += 1
                        scanned += 1

                        sender_username, sender, text, url, _ = decode_and_enrich_row(
                            row, db_path.name, table, chat, contacts, name2id
                        )
                        if not spec.matches_sender(sender, sender_username, contacts):
                            continue
                        if not spec.matches_text(text, url):
                            continue
                        found.append(_row_dict(
                            db_path.name, table, int(row["local_id"]), row["server_id"],
                            int(row["create_time"] or 0), int(row["local_type"] or 0),
                            sender_username, sender, text, url, username, contacts,
                        ))
        finally:
            con.close()

    meta: dict[str, Any] = {
        "engine": "direct_scan",
        "scanned_messages": scanned,
        "partial": partial,
    }
    if truncated_reasons:
        meta["truncated_reasons"] = sorted(truncated_reasons)
    if truncated_slices:
        meta["truncated_slices"] = truncated_slices
    return found, meta


# ── 会话统计查询（给 wx find --sort messages|recent 用） ─────────────────────

def load_chat_stats_map(decrypted: Path, vault: Path) -> dict[str, dict[str, int]]:
    """优先从索引读各会话 (msg_count, first_ts, last_ts)；无索引时回退到 session.db。"""
    idx = index_db_path(vault)
    if idx.exists():
        try:
            con = sqlite3.connect(f"file:{idx}?mode=ro", uri=True)
            con.row_factory = sqlite3.Row
            out = {
                r["chat_username"]: {
                    "msg_count": int(r["msg_count"] or 0),
                    "first_ts": int(r["first_ts"] or 0),
                    "last_ts": int(r["last_ts"] or 0),
                }
                for r in con.execute("SELECT chat_username, msg_count, first_ts, last_ts FROM chats")
            }
            con.close()
            if out:
                return out
        except sqlite3.Error:
            pass

    # 回退到 session.db（只拿到 last_ts）
    out: dict[str, dict[str, int]] = {}
    sess_db = decrypted / "session/session.db"
    if sess_db.exists():
        try:
            con = vc.connect(sess_db)
            if vc.table_exists(con, "SessionTable"):
                for r in con.execute("SELECT username, last_timestamp FROM SessionTable"):
                    u = str(r["username"] or "")
                    if u:
                        out[u] = {"msg_count": 0, "first_ts": 0, "last_ts": int(r["last_timestamp"] or 0)}
            con.close()
        except sqlite3.Error:
            pass
    return out
