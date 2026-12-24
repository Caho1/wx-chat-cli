"""Unit and integration tests for wx CLI and search_index (synthetic vault only)."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

import pytest

TOOL_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOL_DIR))

import wx  # noqa: E402  # adds tools/ and discovered backend scripts/ to sys.path
import search_index as si  # noqa: E402
import wx_serve  # noqa: E402

try:
    import zstandard as zstd
except ImportError:
    zstd = None


def _msg_table(username: str) -> str:
    return "Msg_" + hashlib.md5(username.encode()).hexdigest()


def _create_msg_table(con: sqlite3.Connection, username: str) -> str:
    tbl = _msg_table(username)
    con.execute(
        f"""
        CREATE TABLE IF NOT EXISTS [{tbl}] (
            local_id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id INTEGER,
            local_type INTEGER,
            sort_seq INTEGER,
            real_sender_id INTEGER,
            create_time INTEGER,
            message_content BLOB,
            compress_content BLOB,
            WCDB_CT_message_content INTEGER DEFAULT NULL
        )
        """
    )
    return tbl


def _make_appmsg(sub_type: int, title: str = "", des: str = "", url: str = "", extra: str = "") -> str:
    return (
        '<?xml version="1.0"?><msg><appmsg appid="" sdkver="0">'
        f"<title>{title}</title><des>{des}</des><type>{sub_type}</type>"
        f"<url>{url}</url>{extra}</appmsg></msg>"
    )


def _compress(text: str) -> bytes:
    assert zstd is not None
    return zstd.ZstdCompressor().compress(text.encode("utf-8"))


@pytest.fixture()
def synthetic_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Build a self-contained synthetic decrypted vault (2 shards, 2 groups, 1 DM)."""
    vault = tmp_path / "vault"
    dec = vault / "decrypted/current"
    for sub in ("contact", "session", "sns", "favorite", "message"):
        (dec / sub).mkdir(parents=True, exist_ok=True)
    (vault / "manifests").mkdir(parents=True, exist_ok=True)

    # Contacts
    c_con = sqlite3.connect(dec / "contact/contact.db")
    c_con.execute(
        "CREATE TABLE contact (id INTEGER PRIMARY KEY, username TEXT, nick_name TEXT, remark TEXT, alias TEXT, description TEXT)"
    )
    contacts = [
        (1, "group_ai@chatroom", "AI讨论群", "", "", ""),
        (2, "group_dev@chatroom", "开发交流群", "", "", ""),
        (3, "user_alice", "Alice", "爱丽丝", "alice_a", ""),
        (4, "user_bob", "Bob", "", "", ""),
        (5, "user_self", "Me", "", "", ""),
    ]
    c_con.executemany("INSERT INTO contact VALUES (?,?,?,?,?,?)", contacts)
    c_con.commit()
    c_con.close()

    # SessionTable
    s_con = sqlite3.connect(dec / "session/session.db")
    s_con.execute(
        "CREATE TABLE SessionTable (username TEXT, unread_count INTEGER, summary TEXT, "
        "last_timestamp INTEGER, last_msg_type INTEGER, last_msg_sender TEXT, last_sender_display_name TEXT)"
    )
    base_ts = int(dt.datetime(2026, 5, 1, 10, 0, 0).timestamp())
    s_con.executemany(
        "INSERT INTO SessionTable VALUES (?,?,?,?,?,?,?)",
        [
            ("group_ai@chatroom", 0, "latest", base_ts + 5000, 1, "user_alice", "Alice"),
            ("group_dev@chatroom", 0, "dev", base_ts + 2000, 1, "user_bob", "Bob"),
            ("user_alice", 0, "hi", base_ts + 1000, 1, "user_alice", "Alice"),
        ],
    )
    s_con.commit()
    s_con.close()

    # Required auxiliary DBs for doctor
    for rel, sql in (
        ("sns/sns.db", "CREATE TABLE SnsTimeLine (tid TEXT, user_name TEXT, content TEXT)"),
        ("favorite/favorite.db", "CREATE TABLE fav_db_item (local_id INTEGER, type INTEGER, update_time INTEGER, content TEXT, fromusr TEXT, realchatname TEXT)"),
        ("message/media_0.db", "CREATE TABLE VoiceInfo (id INTEGER)"),
        ("message/message_resource.db", "CREATE TABLE Res (id INTEGER)"),
    ):
        con = sqlite3.connect(dec / rel)
        con.execute(sql)
        con.commit()
        con.close()

    # Shard 1 (older messages)
    m1 = sqlite3.connect(dec / "message/message_1.db")
    m1.execute("CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT)")
    m1.executemany("INSERT INTO Name2Id VALUES (?,?)", [(1, "user_alice"), (2, "user_bob"), (3, "user_self")])
    t_ai = _create_msg_table(m1, "group_ai@chatroom")
    t_dev = _create_msg_table(m1, "group_dev@chatroom")
    t_dm = _create_msg_table(m1, "user_alice")

    link_xml = _make_appmsg(
        5,
        title="Claude&#x20;Code&#x20;与&#x20;Gemini&#x20;插件推荐",
        des="一款管理&amp;导出对话的浏览器工具",
        url="https://chromewebstore.google.com/detail/demo-ext/abcdefg?a=1&amp;b=2",
    )
    quote_xml = _make_appmsg(
        57,
        title="这个插件太好用了",
        extra=(
            "<refermsg><type>49</type><displayname>爱丽丝</displayname>"
            "<content>user_alice:\n&lt;?xml version=&quot;1.0&quot;?&gt;&lt;msg&gt;&lt;appmsg&gt;"
            "&lt;title&gt;Gemini 聊天记录管理&lt;/title&gt;&lt;/appmsg&gt;&lt;/msg&gt;</content></refermsg>"
        ),
    )
    finder_xml = _make_appmsg(
        51,
        title="当前版本不支持展示该内容，请升级至最新版本。",
        url="https://support.weixin.qq.com/security/readtemplate?t=w_security_center_website/upgrade",
        extra=(
            "<finderFeed><nickname>技术大叔</nickname><desc>五分钟看懂FTS5</desc>"
            "<mediaList><media><url>http://cdn.example.com/secret.mp4</url></media></mediaList></finderFeed>"
        ),
    )
    sticker_xml = _make_appmsg(8)
    pat_xml = _make_appmsg(62, title='"Bob" 拍了拍 "Alice"')
    file_xml = _make_appmsg(6, title="plugin-v1.zip")
    chatrec_xml = _make_appmsg(19, title="群聊记录", des="Alice:&#x20;第一条&#x0A;Bob:&#x20;第二条")

    lt_url = (5 << 32) | 49
    lt_quote = (57 << 32) | 49
    lt_finder = (51 << 32) | 49
    lt_sticker = (8 << 32) | 49
    lt_pat = (62 << 32) | 49
    lt_file = (6 << 32) | 49
    lt_chatrec = (19 << 32) | 49

    m1_rows = [
        (10, 1001, 1, 1, 1, base_ts + 10, "早安，今天聊聊 Gemini 网页版", None, None),
        (11, 1002, lt_url, 2, 1, base_ts + 20, _compress(link_xml) if zstd else link_xml, None, 4 if zstd else None),
        (12, 1003, lt_quote, 3, 2, base_ts + 30, quote_xml, None, None),
        (13, 1004, lt_finder, 4, 2, base_ts + 40, finder_xml, None, None),
        (14, 1005, lt_sticker, 5, 1, base_ts + 50, sticker_xml, None, None),
        (15, 1006, lt_pat, 6, 2, base_ts + 60, pat_xml, None, None),
        (16, 1007, lt_file, 7, 3, base_ts + 70, file_xml, None, None),
        (17, 1008, lt_chatrec, 8, 3, base_ts + 80, chatrec_xml, None, None),
        (18, 1009, 1, 9, 3, base_ts + 90, "我自己也在用浏览器扩展管理历史", None, None),
        (19, 1010, 3, 10, 1, base_ts + 100, "<img/>", None, None),
    ]
    m1.executemany(f"INSERT INTO [{t_ai}] VALUES (?,?,?,?,?,?,?,?,?)", m1_rows)
    m1.executemany(
        f"INSERT INTO [{t_dev}] VALUES (?,?,?,?,?,?,?,?,?)",
        [
            (1, 2001, 1, 1, 2, base_ts + 110, "开发群里提到一个插件", None, None),
            (2, 2002, 1, 2, 1, base_ts + 120, "提示:\n第一行保留\n第二行也保留", None, None),
        ],
    )
    m1.executemany(
        f"INSERT INTO [{t_dm}] VALUES (?,?,?,?,?,?,?,?,?)",
        [(1, 3001, 1, 1, 1, base_ts + 130, "私聊测试 Gemini", None, None)],
    )
    m1.commit()
    m1.close()

    # Shard 0 (newer messages, including a duplicate local_id=10 in group_ai for disambiguation test)
    m0 = sqlite3.connect(dec / "message/message_0.db")
    m0.execute("CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT)")
    m0.executemany("INSERT INTO Name2Id VALUES (?,?)", [(1, "user_alice"), (2, "user_bob"), (3, "user_self")])
    t_ai_0 = _create_msg_table(m0, "group_ai@chatroom")
    m0.executemany(
        f"INSERT INTO [{t_ai_0}] VALUES (?,?,?,?,?,?,?,?,?)",
        [
            (10, 4001, 1, 11, 2, base_ts + 1000, "几天后继续讨论插件和 Voyager", None, None),
            (11, 4002, 1, 12, 3, base_ts + 1010, "收到，我去试试看", None, None),
            (12, 4003, 1, 13, 1, base_ts + 1020, "顺便排除一下这条更新说明噪音", None, None),
        ],
    )
    m0.commit()
    m0.close()

    # Manifest with database_count=15 (deliberately > 2 message shards to test doctor fix!)
    manifest = {
        "created_at": dt.datetime.now().isoformat(timespec="seconds"),
        "decrypted_dir": str(dec),
        "database_count": 15,
        "records": [
            {"name": "contact", "rel": "contact/contact.db", "status": "ok"},
            {"name": "session", "rel": "session/session.db", "status": "ok"},
            {"name": "sns", "rel": "sns/sns.db", "status": "unchanged"},
            {"name": "favorite", "rel": "favorite/favorite.db", "status": "unchanged"},
            {"name": "media_0", "rel": "message/media_0.db", "status": "ok"},
            {"name": "message_resource", "rel": "message/message_resource.db", "status": "ok"},
            {"name": "message_0", "rel": "message/message_0.db", "status": "ok"},
            {"name": "message_1", "rel": "message/message_1.db", "status": "unchanged"},
        ],
    }
    (vault / "manifests/decrypt-20260501-120000.json").write_text(json.dumps(manifest), encoding="utf-8")

    # Point wx & vc to synthetic vault
    monkeypatch.setattr(wx, "vault_paths", lambda: (dec, vault))
    monkeypatch.setattr(wx, "READER_MODE", False)
    return {"vault": vault, "decrypted": dec, "base_ts": base_ts}


# ── P0: AppMsg parsing & placeholder accuracy ─────────────────────────────────

def test_parse_appmsg_entities_url_refer_finder():
    link_xml = _make_appmsg(
        5,
        title="Claude&#x20;Code&#x20;插件",
        des="管理&amp;同步",
        url="https://github.com/demo/ext?a=1&amp;b=2",
    )
    p = si.parse_appmsg(link_xml, (5 << 32) | 49)
    assert p is not None
    assert p["content"] == "[链接] Claude Code 插件 管理&同步"
    assert p["url"] == "https://github.com/demo/ext?a=1&b=2"
    assert not si.is_unparsed_placeholder(p)

    # Video finder should extract nickname + desc and NEVER leak CDN media URL
    finder_xml = _make_appmsg(
        51,
        title="当前版本不支持展示该内容，请升级至最新版本。",
        url="https://support.weixin.qq.com/security/readtemplate?t=w_security_center_website/upgrade",
        extra="<finderFeed><nickname>播主A</nickname><desc>视频简介</desc>"
              "<mediaList><media><url>http://cdn.example.com/x.mp4</url></media></mediaList></finderFeed>",
    )
    pf = si.parse_appmsg(finder_xml, (51 << 32) | 49)
    assert pf is not None
    assert pf["content"] == "[视频号] 播主A：视频简介"
    assert "url" not in pf
    assert "cdn.example.com" not in pf["content"]

    # Sticker & pat
    assert si.parse_appmsg(_make_appmsg(8), (8 << 32) | 49)["content"] == "[表情]"
    assert si.parse_appmsg(_make_appmsg(62, title="A 拍了拍 B"), (62 << 32) | 49)["appmsg_type"] == "拍一拍"

    # Placeholder classifier & safe_parse_sender_prefix
    assert si.is_unparsed_placeholder({"content": "[链接/文件]"})
    assert si.is_unparsed_placeholder({"content": "[链接]"})
    assert not si.is_unparsed_placeholder({"content": "[链接] 正常标题"})
    assert not si.is_unparsed_placeholder({"content": "[文件] demo.zip"})
    assert si.safe_parse_sender_prefix("wxid_abc123:\n你好") == ("wxid_abc123", "你好")
    assert si.safe_parse_sender_prefix("这里有两个插件:\n1. DemoExt") == ("", "这里有两个插件:\n1. DemoExt")


# ── P0: Direct scan truncation detection & zero-miss single-chat ──────────────

def test_direct_scan_zero_miss_and_strict_partial(synthetic_vault):
    # Single chat without --per-slice scans all rows with partial=False and accurate scanned_messages
    code, env, _ = wx.execute([
        "search", "插件", "--chat", "group_ai@chatroom",
        "--since", "2026-05-01", "--until", "2026-05-02", "--no-index",
    ])
    assert code == 0 and env["ok"]
    assert env["data"]["partial"] is False
    assert env["data"]["total_matched"] == 3  # link title + quote reply + shard0 msg
    assert env["meta"]["scanned_messages"] == 13

    # Explicit tiny --per-slice MUST flag partial=True and truncated_reasons=['per_slice']
    code, env2, _ = wx.execute([
        "search", "插件", "--chat", "group_ai@chatroom",
        "--since", "2026-05-01", "--until", "2026-05-02",
        "--per-slice", "2", "--no-index",
    ])
    assert code == 0 and env2["ok"]
    assert env2["data"]["partial"] is True
    assert "per_slice" in env2["meta"]["truncated_reasons"]
    assert env2["meta"]["truncated_slices"] >= 1

    # URL search inside link card + HTML-entity-decoded phrase search
    code, env_url, _ = wx.execute([
        "search", "chromewebstore.google.com",
        "--since", "2026-05-01", "--until", "2026-05-02", "--no-index",
    ])
    assert code == 0 and env_url["data"]["total_matched"] == 1
    assert env_url["data"]["messages"][0]["url"] == "https://chromewebstore.google.com/detail/demo-ext/abcdefg?a=1&b=2"

    code, env_sp, _ = wx.execute([
        "search", "Claude Code",
        "--since", "2026-05-01", "--until", "2026-05-02", "--no-index",
    ])
    assert code == 0 and env_sp["data"]["total_matched"] == 1


# ── P1: Filters, group-by, brief/fields, context, history --from-start ────────

def test_search_filters_group_by_and_brief(synthetic_vault):
    # --and + --any + --not + --sender + --brief
    code, env, _ = wx.execute([
        "search", "--chat", "group_ai@chatroom", "--sender", "Me",
        "--since", "2026-05-01", "--until", "2026-05-02", "--brief", "--no-index",
    ])
    assert code == 0 and env["data"]["total_matched"] == 4  # file, chatrec, text, shard0 reply
    for m in env["data"]["messages"]:
        assert "server_id" not in m and "table" not in m
        assert "time" in m and "content" in m

    # --group-by chat
    code, env_g, _ = wx.execute([
        "search", "插件", "--since", "2026-05-01", "--until", "2026-05-02",
        "--group-by", "chat", "--no-index",
    ])
    assert code == 0 and env_g["data"]["chat_count"] == 2
    assert env_g["data"]["groups"][0]["chat"] == "AI讨论群"
    assert env_g["data"]["groups"][0]["count"] == 3
    assert env_g["data"]["groups"][1]["chat"] == "开发交流群"
    assert env_g["data"]["groups"][1]["count"] == 1

    # --regex + --not
    code, env_r, _ = wx.execute([
        "search", "--regex", "插件|更新说明", "--not", "更新说明",
        "--chat", "group_ai@chatroom", "--since", "2026-05-01", "--until", "2026-05-02", "--no-index",
    ])
    assert code == 0 and env_r["data"]["total_matched"] == 3

    # Exact sub_type filtering: url vs quote vs file
    for tname, expected in (("url", 1), ("quote", 1), ("file", 1), ("chat_record", 1), ("finder", 1), ("pat", 1)):
        code, env_t, _ = wx.execute([
            "history", "group_ai@chatroom", "--type", tname, "--limit", "20",
        ])
        assert code == 0, f"type={tname} failed: {env_t}"
        assert env_t["data"]["count"] == expected, f"type={tname} expected {expected}, got {env_t['data']['count']}"


def test_history_from_start_and_context(synthetic_vault):
    # Default DESC takes newest 2; --from-start takes oldest 2
    _, env_desc, _ = wx.execute(["history", "group_ai@chatroom", "--limit", "2", "--brief"])
    _, env_asc, _ = wx.execute(["history", "group_ai@chatroom", "--from-start", "--limit", "2", "--brief"])
    assert "更新说明" in env_desc["data"]["messages"][-1]["content"]
    assert "早安" in env_asc["data"]["messages"][0]["content"]

    # context by timestamp (cross-shard boundary near shard0 msg 10!)
    anchor_t = dt.datetime.fromtimestamp(synthetic_vault["base_ts"] + 1000).strftime("%Y-%m-%d %H:%M:%S")
    code, env_ctx, _ = wx.execute([
        "context", "group_ai@chatroom", "--around-time", anchor_t, "--before", "2", "--after", "2", "--brief",
    ])
    assert code == 0 and env_ctx["ok"]
    msgs = env_ctx["data"]["messages"]
    assert len(msgs) == 5
    assert env_ctx["data"]["anchor_index"] == 2
    assert msgs[2].get("anchor") is True
    assert "Voyager" in msgs[2]["content"]
    assert "历史" in msgs[0]["content"]  # pulled seamlessly from shard 1!

    # Duplicate local_id=10 across shard 0 and shard 1 must prompt --db disambiguation
    code, env_amb, _ = wx.execute(["context", "group_ai@chatroom", "--around-id", "10"])
    assert code == 2 and env_amb["error"]["code"] == "BAD_ARGUMENT"

    code, env_ok, _ = wx.execute(["context", "group_ai@chatroom", "--around-id", "10", "--db", "message_0.db", "--before", "1", "--after", "1"])
    assert code == 0 and "Voyager" in env_ok["data"]["messages"][env_ok["data"]["anchor_index"]]["content"]

    # Plain-text message containing `:\n` must NOT lose its first line in history or context
    _, env_dev_h, _ = wx.execute(["history", "group_dev@chatroom", "--limit", "5"])
    assert any(m["content"].startswith("提示:\n第一行保留") for m in env_dev_h["data"]["messages"])
    _, env_dev_c, _ = wx.execute(["context", "group_dev@chatroom", "--around-id", "2", "--before", "1", "--after", "1"])
    assert env_dev_c["data"]["messages"][env_dev_c["data"]["anchor_index"]]["content"].startswith("提示:\n第一行保留")


# ── P2: FTS5 index build, parity, incremental update, READER_MODE delta ───────

def test_fts5_index_build_search_incremental_and_reader_mode(synthetic_vault, monkeypatch: pytest.MonkeyPatch):
    # 1) Build full index
    code, env_b, _ = wx.execute(["index", "--build"])
    assert code == 0 and env_b["ok"]
    assert env_b["data"]["mode"] == "full"
    idx_file = Path(env_b["data"]["path"])
    assert idx_file.exists()
    assert (idx_file.stat().st_mode & 0o777) == 0o600

    # 2) Parity: global CROSS JOIN, single-chat IN subquery, 2-char Chinese, URL, sender, group-by
    _, env_fts, _ = wx.execute([
        "search", "chromewebstore", "--since", "2026-05-01", "--until", "2026-05-02",
    ])
    assert env_fts["meta"]["engine"] == "fts5"
    assert env_fts["data"]["total_matched"] == 1
    assert env_fts["data"]["partial"] is False

    _, env_fts_chat, _ = wx.execute([
        "search", "--chat", "group_ai@chatroom", "--any", "chromewebstore", "--any", "Voyager",
        "--since", "2026-05-01", "--until", "2026-05-02",
    ])
    assert env_fts_chat["meta"]["engine"] == "fts5"
    assert env_fts_chat["data"]["total_matched"] == 2
    assert env_fts_chat["data"]["partial"] is False

    _, env_2ch, _ = wx.execute([
        "search", "插件", "--since", "2026-05-01", "--until", "2026-05-02", "--group-by", "chat",
    ])
    assert env_2ch["meta"]["engine"] == "index_scan"
    assert env_2ch["data"]["total_matched"] == 4

    # 3) find --groups-only --sort messages uses exact multi-shard msg_count
    _, env_find, _ = wx.execute(["find", "--groups-only", "--sort", "messages"])
    assert env_find["data"]["count"] == 2
    assert env_find["data"]["candidates"][0]["username"] == "group_ai@chatroom"
    assert env_find["data"]["candidates"][0]["msg_count"] == 13  # 10 in shard1 + 3 in shard0!

    # 4) Append new row to shard 0 → test READER_MODE delta (no write!) then incremental update
    m0_path = synthetic_vault["decrypted"] / "message/message_0.db"
    time.sleep(0.02)
    m0 = sqlite3.connect(m0_path)
    t_ai_0 = _msg_table("group_ai@chatroom")
    m0.execute(
        f"INSERT INTO [{t_ai_0}] VALUES (?,?,?,?,?,?,?,?,?)",
        (13, 4004, 1, 14, 1, synthetic_vault["base_ts"] + 2000, "刚刚新增的超级插件 SuperExt999", None, None),
    )
    m0.commit()
    m0.close()

    # In READER_MODE: index --build blocked, search still finds SuperExt999 via fts5+delta!
    monkeypatch.setattr(wx, "READER_MODE", True)
    code_ro, env_ro, _ = wx.execute(["index", "--build"])
    assert code_ro == 9 and env_ro["error"]["code"] == "READER_FORBIDDEN"

    code_s, env_delta, _ = wx.execute([
        "search", "SuperExt999", "--since", "2026-05-01", "--until", "2026-05-02",
    ])
    assert code_s == 0 and env_delta["data"]["total_matched"] == 1
    assert env_delta["meta"]["engine"] == "fts5+delta"

    # Back to local write mode: incremental index skips shard 1 and updates only shard 0
    monkeypatch.setattr(wx, "READER_MODE", False)
    code_inc, env_inc, _ = wx.execute(["index", "--build"])
    assert code_inc == 0 and env_inc["data"]["mode"] == "incremental"
    assert env_inc["data"]["added_messages"] == 1
    assert env_inc["data"]["updated_shards"] == ["message_0.db"]
    assert env_inc["data"]["skipped_shards"] == ["message_1.db"]

    # Multi-shard msg_count is now 14!
    _, env_find2, _ = wx.execute(["find", "AI讨论群", "--sort", "messages"])
    assert env_find2["data"]["candidates"][0]["msg_count"] == 14


# ── Doctor, describe --verify, --help silence, wx_serve rules ─────────────────

def test_doctor_describe_help_and_serve(synthetic_vault):
    # Doctor integrity verdict MUST be ok (no false shard_mismatch or appmsg_parse!)
    code, env_doc, _ = wx.execute(["doctor"])
    assert code == 0 and env_doc["ok"]
    assert env_doc["data"]["integrity"]["verdict"] == "ok"
    assert len(env_doc["data"]["message_shards"]) == 2
    appmsg_issue = [i for i in env_doc["data"]["integrity"]["issues"] if i["kind"] == "appmsg_parse"]
    assert appmsg_issue and appmsg_issue[0]["unparsed_placeholders"] == 0

    # describe --verify
    code, env_desc, _ = wx.execute(["describe", "--verify"])
    assert code == 0
    assert env_desc["data"]["verify"] == {"missing_in_cli": [], "undocumented": []}

    # --help marks _silent=True so main() does not print extra JSON
    code, env_help, _ = wx.execute(["search", "--help"])
    assert code == 0 and env_help.get("_silent") is True

    # wx_serve permissions & clamp
    assert "context" in wx_serve.READ_ONLY
    assert "index" in wx_serve.WRITE
    dummy = type("S", (), {"server": type("Srv", (), {"max_limit": 2000})()})()
    clamped = wx_serve.Handler._clamp(
        dummy,
        ["search", "abc", "--limit", "9999", "--max-scan", "500000", "--before", "5000"],
    )
    assert clamped[clamped.index("--limit") + 1] == "2000"
    assert clamped[clamped.index("--before") + 1] == "2000"
    assert clamped[clamped.index("--max-scan") + 1] == "300000"


# ── E2EE: RFC 8439 vector, cross-backend interop, replay, hot-reload, HTTP ──

def test_e2ee_rfc8439_vector_and_interop(tmp_path: Path):
    import wx_e2ee
    import wxc

    # RFC 8439 Section 2.8.2 official AEAD test vector
    key = bytes.fromhex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    )
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (
        b"Ladies and Gentlemen of the class of '99: "
        b"If I could offer you only one tip for the future, sunscreen would be it."
    )
    expected_ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
    )
    expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

    # Verify pure-python implementation matches RFC 8439 byte-for-byte
    out = wx_e2ee.py_aead_encrypt(key, nonce, pt, aad)
    assert out == expected_ct + expected_tag
    assert wx_e2ee.py_aead_decrypt(key, nonce, out, aad) == pt

    # Verify active backend (pycryptodome / cryptography / pure-python) matches identically
    out_active = wx_e2ee.aead_encrypt(key, nonce, pt, aad)
    assert out_active == expected_ct + expected_tag
    assert wx_e2ee.aead_decrypt(key, nonce, out_active, aad) == pt

    # Cross-interop: wxc._seal_request -> wx_e2ee.open_request -> wx_e2ee.seal_response -> wxc._open_response
    ks = wx_e2ee.KeyStore(tmp_path / "e2ee-keys.json")
    key_str, meta = ks.create_key("laptop-01")
    assert (tmp_path / "e2ee-keys.json").stat().st_mode & 0o777 == 0o600
    assert "secret" not in meta
    assert all("secret" not in k for k in ks.list_keys())

    kid, psk = wxc._parse_key(key_str)
    req_env, salt, req_id = wxc._seal_request(kid, psk, ["search", "秘密关键词"])
    # Outer wire envelope must NOT contain plaintext keywords or command names
    wire_str = json.dumps(req_env, ensure_ascii=False)
    assert "秘密关键词" not in wire_str and "search" not in wire_str

    opened_req, srv_salt, srv_rid, srv_kid = wx_e2ee.open_request(req_env, psk)
    assert opened_req == {"argv": ["search", "秘密关键词"]}
    assert srv_salt == salt and srv_rid == req_id and srv_kid == kid

    # Tampering 1 byte in ct or ts must fail authentication
    bad_ts = dict(req_env, ts=req_env["ts"] + 1)
    with pytest.raises(wx_e2ee.E2EEError):
        wx_e2ee.open_request(bad_ts, psk)
    raw_ct = bytearray(wx_e2ee.b64u_decode(req_env["ct"]))
    raw_ct[0] ^= 0x01
    bad_ct = dict(req_env, ct=wx_e2ee.b64u_encode(bytes(raw_ct)))
    with pytest.raises(wx_e2ee.E2EEError):
        wx_e2ee.open_request(bad_ct, psk)

    # Response sealing & opening
    resp_env = wx_e2ee.seal_response(kid, psk, srv_salt, srv_rid, {"exit_code": 0, "payload": {"ok": True, "msg": "私密回复"}})
    assert "私密回复" not in json.dumps(resp_env, ensure_ascii=False)
    opened_resp = wxc._open_response(resp_env, kid, psk, salt, req_id)
    assert opened_resp["payload"]["msg"] == "私密回复"

    # Anti-replay & hot-reload revocation
    rc = wx_e2ee.ReplayCache(ttl=60)
    assert rc.check_and_record(kid, req_id) is True
    assert rc.check_and_record(kid, req_id) is False
    assert ks.revoke_key("laptop-01") is True
    assert ks.get_active_key("laptop-01") is None


def test_e2ee_http_server_and_wxc_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer
    import wx_e2ee
    import wxc

    ks = wx_e2ee.KeyStore(tmp_path / "e2ee-keys.json")
    key_str, _ = ks.create_key("ci-agent")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), wx_serve.Handler)
    httpd.daemon_threads = True
    httpd.token = "legacy-token-should-be-blocked"
    httpd.allow_write = False
    httpd.max_limit = 2000
    httpd.max_workers = 2
    httpd.timeout = 30
    httpd.require_e2ee = True
    httpd.keystore = ks
    httpd.replay = wx_e2ee.ReplayCache()
    httpd.slots = threading.BoundedSemaphore(2)
    port = httpd.server_address[1]
    base_url = f"http://127.0.0.1:{port}"

    # Mock subprocess execution so the HTTP test stays fast and hermetic
    monkeypatch.setattr(
        wx_serve.Handler, "_run_subprocess",
        lambda self, argv, started: (0, {"ok": True, "command": argv[0], "data": {"echo": argv}}),
    )

    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        # 1) Plaintext /v1/exec MUST be rejected with 403 E2EE_REQUIRED and Connection: close
        #    (regression test for HTTP/1.1 keep-alive proxies like cloudflared)
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/v1/exec", json.dumps({"argv": ["doctor"]}).encode(),
                     {"Content-Type": "application/json", "Authorization": "Bearer legacy-token-should-be-blocked"})
        resp = conn.getresponse()
        assert resp.status == 403
        assert resp.getheader("Connection", "").lower() == "close"
        err_body = json.loads(resp.read().decode())
        assert err_body["error"]["code"] == "E2EE_REQUIRED"
        conn.close()

        # 2) /v1/health exposes ONLY minimal protocol metadata
        with urllib.request.urlopen(f"{base_url}/v1/health", timeout=5) as r:
            health = json.loads(r.read().decode())
        assert health["data"] == {"protocol": "e2ee-v1", "e2ee_required": True}

        # 3) wxc over /v1/sealed succeeds end-to-end
        code = wxc.main(["--remote", base_url, "--key", key_str, "search", "端到端测试"])
        captured = capsys.readouterr()
        assert code == 0
        out = json.loads(captured.out)
        assert out["ok"] is True and out["data"]["echo"] == ["search", "端到端测试"]

        # 4) Write command is denied inside encrypted response (exit 9, WRITE_FORBIDDEN)
        code_w = wxc.main(["--remote", base_url, "--key", key_str, "refresh"])
        captured_w = capsys.readouterr()
        assert code_w == 9
        err_w = json.loads(captured_w.err)
        assert err_w["error"]["code"] == "WRITE_FORBIDDEN"

        # 5) Revoke key -> hot-reload rejects immediately with exit 8 (UNAUTHORIZED)
        assert ks.revoke_key("ci-agent") is True
        code_rev = wxc.main(["--remote", base_url, "--key", key_str, "doctor"])
        captured_rev = capsys.readouterr()
        assert code_rev == 8
        err_rev = json.loads(captured_rev.err)
        assert err_rev["error"]["code"] == "UNAUTHORIZED"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_cloudflare_universal_config_and_argv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(wx_serve, "CF_CONFIG_FILE", tmp_path / "cloudflare.json")
    monkeypatch.setattr(wx_serve, "CF_TOKEN_FILE", tmp_path / "cloudflared-token")
    monkeypatch.setattr(wx_serve, "CF_YML_FILE", tmp_path / "cloudflared.yml")
    err_log = tmp_path / "wx-cloudflared.err.log"
    monkeypatch.setattr(wx_serve, "TUNNEL_ERR_LOG", err_log)
    monkeypatch.setattr(wx_serve, "TUNNEL_OUT_LOG", tmp_path / "wx-cloudflared.out.log")

    # 1) Quick mode (zero domain) + log URL extraction
    res_q = wx_serve.init_cf_config(mode="quick", protocol="http2", port=8765)
    assert (tmp_path / "cloudflare.json").stat().st_mode & 0o777 == 0o600
    assert res_q["config"]["mode"] == "quick"
    argv_q = wx_serve._cloudflared_argv(res_q["config"], "/opt/homebrew/bin/cloudflared")
    assert "--url" in argv_q and "http://127.0.0.1:8765" in argv_q and "--protocol" in argv_q

    err_log.write_text("INF |  https://demo-one-two-three.trycloudflare.com  |\n", encoding="utf-8")
    assert wx_serve.resolve_public_url(res_q["config"]) == "https://demo-one-two-three.trycloudflare.com"

    # 2) Token mode (Zero Trust Dashboard token) — stores token 0o600 and builds --token-file argv
    src_tok = tmp_path / "raw-tok.txt"
    src_tok.write_text("eyJhIjoiZGVtbyJ9\n", encoding="utf-8")
    res_t = wx_serve.init_cf_config(
        mode="token", protocol="http2", port=8765,
        hostname="https://wx.example.com/", token_file=str(src_tok),
    )
    assert res_t["config"]["hostname"] == "wx.example.com"
    assert (tmp_path / "cloudflared-token").stat().st_mode & 0o777 == 0o600
    assert wx_serve.resolve_public_url(res_t["config"]) == "https://wx.example.com"
    argv_t = wx_serve._cloudflared_argv(res_t["config"], "/opt/homebrew/bin/cloudflared")
    assert "--token-file" in argv_t and str(tmp_path / "cloudflared-token") in argv_t

    # 3) Named mode (local YAML) — generates 0o600 cloudflared.yml with loopback ingress
    res_n = wx_serve.init_cf_config(
        mode="named", protocol="http2", port=9000,
        hostname="wx2.example.com", tunnel_id="11111111-2222-3333-4444-555555555555",
        credentials_file=str(tmp_path / "cred.json"),
    )
    yml = (tmp_path / "cloudflared.yml")
    assert yml.stat().st_mode & 0o777 == 0o600
    yml_text = yml.read_text(encoding="utf-8")
    assert "hostname: wx2.example.com" in yml_text and "http://127.0.0.1:9000" in yml_text
    argv_n = wx_serve._cloudflared_argv(res_n["config"], "/opt/homebrew/bin/cloudflared")
    assert "--config" in argv_n and str(yml) in argv_n
