#!/usr/bin/env python3
"""对已导出的语音跑本地 ASR（whisper.cpp），结果写成 <同名>.asr.json。

前置：
  1. `export_voice.py` 已导出 wav/mp3（本脚本读同目录的 manifest.jsonl）
  2. `whisper-cli` 可用，且已有 ggml 模型

用法：
  python3 tools/asr_voice.py --dir ~/Documents/wechat-voice/<chat> \
      --model /tmp/ggml-small.bin [--force]

产物：每个音频旁生成 `<stem>.asr.json`
  { "text": "...", "model": "ggml-small.bin", "lang": "zh",
    "duration": 12.6, "sha1": "...", "created_at": "..." }
幂等：已有 .asr.json 默认跳过，--force 覆盖。
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

AUDIO_EXT = {".wav", ".mp3", ".m4a", ".flac", ".ogg"}


def find_whisper() -> str:
    for name in ("whisper-cli", "whisper"):
        path = shutil.which(name)
        if path:
            return path
    raise SystemExit("找不到 whisper-cli，先 brew install whisper-cpp")


def transcribe(whisper: str, model: Path, audio: Path, lang: str) -> str:
    proc = subprocess.run(
        [whisper, "-m", str(model), "-l", lang, "-nt", "--no-prints", "-f", str(audio)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "").strip().splitlines()[-1:])
    return " ".join(line.strip() for line in proc.stdout.splitlines() if line.strip())


def main() -> None:
    ap = argparse.ArgumentParser(description="本地 ASR：whisper.cpp 转写已导出的语音")
    ap.add_argument("--dir", required=True, help="导出目录（含 manifest.jsonl 与音频）")
    ap.add_argument("--model", required=True, help="ggml 模型路径")
    ap.add_argument("--lang", default="zh")
    ap.add_argument("--force", action="store_true", help="覆盖已有 .asr.json")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    root = Path(args.dir).expanduser()
    model = Path(args.model).expanduser()
    if not root.is_dir():
        raise SystemExit(f"目录不存在：{root}")
    if not model.exists():
        raise SystemExit(f"模型不存在：{model}")
    whisper = find_whisper()

    # 从 manifest 里取 sha1 / duration，按路径索引
    meta: dict[str, dict] = {}
    manifest = root / "manifest.jsonl"
    if manifest.exists():
        for line in manifest.open():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            p = item.get("path")
            if p:
                meta[os.path.abspath(p)] = item

    audios = sorted(p for p in root.rglob("*") if p.suffix.lower() in AUDIO_EXT)
    if args.limit:
        audios = audios[: args.limit]
    print(f"待处理 {len(audios)} 个音频，模型 {model.name}，语言 {args.lang}")

    done = skipped = failed = 0
    for audio in audios:
        out = audio.with_suffix(audio.suffix + ".asr.json")
        if out.exists() and not args.force:
            skipped += 1
            continue
        try:
            text = transcribe(whisper, model, audio, args.lang)
        except Exception as exc:  # noqa: BLE001
            print(f"  ! 失败 {audio.name}: {exc}", file=sys.stderr)
            failed += 1
            continue
        item = meta.get(os.path.abspath(audio), {})
        payload = {
            "text": text,
            "model": model.name,
            "lang": args.lang,
            "duration": item.get("duration"),
            "sha1": item.get("sha1"),
            "time": item.get("time"),
            "sender": item.get("sender"),
            "local_id": item.get("local_id"),
            "created_at": dt.datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
        }
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        done += 1
        preview = text[:60].replace("\n", " ")
        print(f"  ✓ {audio.name}: {preview}")

    print(f"完成：转写 {done}，跳过 {skipped}，失败 {failed}")


if __name__ == "__main__":
    main()
