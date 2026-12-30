#!/usr/bin/env python3
"""下载 / 安装 MoRen 知识包（命令行入口，与 Web API 共用同一套导入器）。

用法示例：
  # 查看远端有哪些包
  python3 scripts/install_knowledge_packs.py --manifest-url https://.../index.json --list

  # 安装全部包（保存默认清单地址，后续可直接 --all 更新）
  python3 scripts/install_knowledge_packs.py --manifest-url https://.../index.json --all --save

  # 从本地导出目录离线安装
  python3 scripts/install_knowledge_packs.py --local-dir /path/to/packs --all

  # 安装指定包（可重复）
  python3 scripts/install_knowledge_packs.py --local-dir /path/to/packs --pack fingerprint-pack
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.db import initialize_database  # noqa: E402
from app.knowledge_packs import (  # noqa: E402
    default_manifest_url,
    download_pack,
    fetch_manifest,
    import_pack_file,
    list_packs,
    load_local_manifest,
    pack_status,
    save_default_manifest_url,
)


def _progress_printer(pack: dict):
    last_percent = -1

    def _callback(info: dict) -> None:
        nonlocal last_percent
        total = int(info.get("item_count") or pack["item_count"] or 0)
        done = int(info.get("processed") or 0)
        percent = int(done * 100 / total) if total else 0
        if percent != last_percent and percent % 10 == 0:
            last_percent = percent
            print(
                f"    导入中 {percent}%（{done}/{total}，新增 {info.get('inserted', 0)}）",
                flush=True,
            )

    return _callback


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--manifest-url", default="", help="知识包 index.json 的 URL")
    parser.add_argument("--local-dir", default="", help="本地包含 index.json 的目录（离线安装）")
    parser.add_argument("--pack", action="append", default=[], help="只安装指定 pack id（可重复）")
    parser.add_argument("--all", action="store_true", help="安装/更新清单中的全部知识包")
    parser.add_argument("--list", action="store_true", help="仅列出知识包与当前安装状态")
    parser.add_argument("--status", action="store_true", help="显示本地已安装包记录")
    parser.add_argument("--save", action="store_true", help="把本次使用的远端 manifest-url 保存为默认地址")
    args = parser.parse_args()

    if not (args.list or args.status or args.all or args.pack):
        parser.error("请指定 --list、--status、--all 或 --pack <id> 之一")

    initialize_database()
    manifest = None
    if args.local_dir:
        manifest = load_local_manifest(Path(args.local_dir) / "index.json")
    else:
        url = args.manifest_url.strip() or default_manifest_url()
        if not url:
            print("错误：未指定 --manifest-url，也未保存默认地址", file=sys.stderr)
            return 2
        manifest = asyncio.run(fetch_manifest(url))
        if args.save:
            save_default_manifest_url(url)
            print(f"已保存默认清单地址：{url}")

    packs = manifest["packs"]
    if args.status or args.list:
        for p in list_packs(manifest):
            print(
                f"{p['id']:<22} {p['status']:<18} "
                f"远端 v{p['version']} ({p['item_count']} 条)  已装 v{p['installed_version'] or '-'}"
            )
    if args.status and not (args.all or args.pack):
        return 0

    selected_ids = set(args.pack)
    selected = [p for p in packs if args.all or p["id"] in selected_ids]
    missing_ids = selected_ids - {p["id"] for p in selected}
    if missing_ids:
        print(f"错误：清单中找不到知识包 {sorted(missing_ids)}", file=sys.stderr)
        return 2

    for pack in selected:
        print(f"准备安装 {pack['name']} v{pack['version']}（{pack['item_count']} 条）...", flush=True)
        path = asyncio.run(download_pack(pack))
        result = import_pack_file(pack, path, progress=_progress_printer(pack))
        print(
            f"  完成：处理 {result['processed']} 条，新增 {result['inserted']}，"
            f"更新 {result['updated']}，跳过 {result['skipped']}，"
            f"指纹匹配器 +{result['matchers']}，耗时 {result['duration_ms']} ms",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
