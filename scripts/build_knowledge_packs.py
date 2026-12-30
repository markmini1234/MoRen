#!/usr/bin/env python3
"""从当前 MoRen 数据库导出可下载的知识包与 index.json 清单。

示例：
  # 导出两个默认包（全量指纹 + 核心非指纹知识）到 data/knowledge_packs/out
  python3 scripts/build_knowledge_packs.py \
    --output /path/to/dist/packs \
    --base-url https://github.com/<owner>/<repo>/releases/download/knowledge-packs-v1

  # 只导出指定 kind 或指定来源
  python3 scripts/build_knowledge_packs.py --kinds payload,playbook --output /tmp/packs
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.config import config  # noqa: E402
from app.db import fetch_all  # noqa: E402


KIND_ORDER = ("vulnerability", "rule", "playbook", "payload", "validator", "cwe", "fingerprint")
SUPPORTED_KINDS = frozenset(KIND_ORDER)
ITEM_COLUMNS = (
    "i.kind, i.external_id, i.title, i.summary, i.severity, i.cwe, i.product, i.version_range, "
    "i.status, i.version, i.confidence, i.source_url, i.license_note, i.payload_json, "
    "s.name AS _source_name, s.kind AS _source_kind, s.url AS _source_url, "
    "s.trust_level AS _source_trust_level, s.license_note AS _source_license_note"
)


def _row_to_record(row: dict) -> dict:
    record = {key: row[key] for key in (
        "kind", "external_id", "title", "summary", "severity", "cwe", "product",
        "version_range", "status", "version", "confidence", "source_url", "license_note",
    )}
    try:
        record["payload"] = json.loads(row["payload_json"] or "{}")
    except json.JSONDecodeError:
        record["payload"] = {}
    if row.get("_source_name"):
        record["_source"] = {
            "name": row["_source_name"],
            "kind": row["_source_kind"] or "knowledge_pack",
            "url": row["_source_url"] or "",
            "trust_level": int(row["_source_trust_level"] or 3),
            "license_note": row["_source_license_note"] or "",
        }
    return record


def _export_query(
    out_dir: Path,
    *,
    pack_id: str,
    name: str,
    version: str,
    kind: str,
    where_sql: str,
    params: tuple,
    source_name: str,
    source_kind: str,
    source_url: str,
    trust_level: int,
    license_note: str,
    description: str,
    base_url: str,
    url_template: str,
) -> dict | None:
    file_name = f"{pack_id}-{version}.jsonl.gz"
    destination = out_dir / file_name
    count = 0
    with gzip.open(destination, "wt", encoding="utf-8", compresslevel=6) as gz:
        for row in sqlite3_iter(out_dir, where_sql, params):
            record = _row_to_record(row)
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
            gz.write(line)
            count += 1
    if count == 0:
        destination.unlink()
        return None
    data = destination.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    relative = file_name
    download_url = url_template.format(base_url=base_url.rstrip("/"), file=relative) if url_template else ""
    if not download_url and base_url:
        download_url = f"{base_url.rstrip('/')}/{relative}"
    return {
        "id": pack_id,
        "name": name,
        "version": version,
        "kind": kind,
        "file": file_name,
        "url": download_url,
        "mirrors": [],
        "sha256": sha256,
        "size": len(data),
        "item_count": count,
        "source_name": source_name,
        "source_kind": source_kind,
        "source_url": source_url,
        "trust_level": trust_level,
        "license_note": license_note,
        "description": description,
    }


def sqlite3_iter(_out_dir: Path, where_sql: str, params: tuple):
    db_path = config.db_path
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cursor = conn.execute(
            f"""
            SELECT {ITEM_COLUMNS}
            FROM knowledge_items i
            LEFT JOIN knowledge_sources s ON s.id = i.source_id
            WHERE {where_sql}
            ORDER BY i.external_id ASC
            """,
            params,
        )
        while True:
            rows = cursor.fetchmany(1000)
            if not rows:
                break
            for row in rows:
                yield dict(row)
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", required=True, help="输出目录（生成 *.jsonl.gz 与 index.json）")
    parser.add_argument("--base-url", default="", help="发布后的下载基地址，如 GitHub Release download URL")
    parser.add_argument("--version", default=datetime.now(UTC).strftime("%Y.%m.%d"), help="知识包版本号")
    parser.add_argument("--kinds", default="", help="逗号分隔的知识类型（vulnerability/rule/playbook/payload/validator/cwe/fingerprint）；为空则导出核心包 + 指纹包")
    parser.add_argument("--sources", default="", help="只导出指定 knowledge_sources.name（逗号分隔），用于子集包")
    parser.add_argument("--url-template", default="", help="可选自定义 URL 模板，含 {base_url} 与 {file}")
    args = parser.parse_args()

    out_dir = Path(args.output).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    packs: list[dict] = []
    version = args.version.strip()

    sources_filter = [s.strip() for s in args.sources.split(",") if s.strip()]
    kinds_filter = [k.strip() for k in args.kinds.split(",") if k.strip()]
    invalid_kinds = [kind for kind in kinds_filter if kind not in SUPPORTED_KINDS]
    if invalid_kinds:
        parser.error(f"不支持的知识类型：{', '.join(invalid_kinds)}")

    if kinds_filter:
        for kind in kinds_filter:
            entry = _export_query(
                out_dir,
                pack_id=f"{kind}-pack",
                name=f"{kind} 知识包",
                version=version,
                kind=kind,
                where_sql="i.kind = ? AND i.status = 'active'",
                params=(kind,),
                source_name=f"{kind} 知识包",
                source_kind=f"pack:{kind}",
                source_url="",
                trust_level=3,
                license_note="各原始来源许可证见各条目 source_url / license_note",
                description=f"MoRen 导出的 {kind} 知识包（{version}）",
                base_url=args.base_url,
                url_template=args.url_template,
            )
            if entry:
                packs.append(entry)
    elif sources_filter:
        sids = tuple(r["id"] for r in fetch_all("SELECT id FROM knowledge_sources WHERE name IN (%s)" % ",".join("?" for _ in sources_filter), tuple(sources_filter)))
        if not sids:
            print("错误：未找到匹配的知识来源", file=sys.stderr)
            return 2
        placeholders = ",".join("?" for _ in sids)
        for kind in KIND_ORDER:
            entry = _export_query(
                out_dir,
                pack_id=f"{kind}-pack",
                name=f"{kind} 知识包",
                version=version,
                kind=kind,
                where_sql=f"i.kind = ? AND i.status = 'active' AND i.source_id IN ({placeholders})",
                params=(kind, *sids),
                source_name=f"{kind} 知识包",
                source_kind=f"pack:{kind}",
                source_url="",
                trust_level=3,
                license_note="各原始来源许可证见各条目 source_url / license_note",
                description=f"MoRen 导出的 {kind} 知识包（{version}）",
                base_url=args.base_url,
                url_template=args.url_template,
            )
            if entry:
                packs.append(entry)
    else:
        # 默认：非指纹核心包 + 指纹全量包
        non_fp_entry = _export_query(
            out_dir,
            pack_id="essentials-pack",
            name="核心知识包（漏洞/规则/Playbook/Payload/验证器）",
            version=version,
            kind="mixed",
            where_sql="i.kind != ? AND i.status = 'active'",
            params=("fingerprint",),
            source_name="MoRen 核心知识包",
            source_kind="knowledge_pack",
            source_url=args.base_url or "",
            trust_level=3,
            license_note="各原始来源许可证见条目 source_url / license_note（OWASP WSTG CC-BY-SA-4.0 等）",
            description="覆盖漏洞知识、规则、Playbook、Payload、验证器与 CWE，不含大体量指纹库",
            base_url=args.base_url,
            url_template=args.url_template,
        )
        if non_fp_entry:
            packs.append(non_fp_entry)
        fp_entry = _export_query(
            out_dir,
            pack_id="fingerprint-pack",
            name="全量指纹库（组件/服务/Web 指纹识别）",
            version=version,
            kind="fingerprint",
            where_sql="i.kind = ? AND i.status = 'active'",
            params=("fingerprint",),
            source_name="MoRen 指纹库包",
            source_kind="fingerprint_pack",
            source_url=args.base_url or "",
            trust_level=3,
            license_note="指纹条目继承上游来源（fingerprinthub / wappalyzer / fofa 等）各自许可，请在启用前核对",
            description="全量组件/服务/Web/硬件指纹与可执行匹配器来源",
            base_url=args.base_url,
            url_template=args.url_template,
        )
        if fp_entry:
            packs.append(fp_entry)

    manifest = {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "app_version": "0.1.0",
        "packs": packs,
    }
    manifest_path = out_dir / "index.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"清单已生成：{manifest_path}")
    for pack in packs:
        print(f"  - {pack['id']} v{pack['version']}: {pack['item_count']} 条, {pack['size'] / 1024 / 1024:.2f} MB, sha256={pack['sha256'][:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
