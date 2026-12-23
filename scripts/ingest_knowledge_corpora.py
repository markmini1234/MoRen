#!/usr/bin/env python3
"""把外部安全语料（PAT/WSTG/NeuroSploit/CAI/Decepticon/...）解析入库到 knowledge_items。

- 按标题切分 markdown → 每节一条 knowledge_item（status=active）
- 提取 CWE、代码块(payloads)、步骤；按语料映射 kind/domain
- 幂等：external_id 稳定哈希，已存在则跳过
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import sys
from pathlib import Path

DB = Path(__file__).resolve().parents[1] / "data" / "aipentest.db"
NOW = "2026-12-23T00:00:00.000+00:00"
HEADING = re.compile(r"^#{1,4}\s+(.+)$", re.MULTILINE)
CWE_RE = re.compile(r"CWE-\d{1,5}", re.I)


def chunk_markdown(text: str, max_chars: int = 1800):
    lines = text.splitlines()
    sections = []
    title = ""
    buf = []
    for line in lines:
        m = re.match(r"^#{1,4}\s+(.+)$", line)
        if m:
            if title or buf:
                sections.append((title, "\n".join(buf).strip()))
            title = m.group(1).strip()
            buf = []
        else:
            buf.append(line)
    if title or buf:
        sections.append((title, "\n".join(buf).strip()))
    out = []
    for t, body in sections:
        if not body:
            continue
        for i in range(0, len(body), max_chars):
            piece = body[i : i + max_chars].strip()
            if piece:
                out.append((t or "section", piece))
    return out


def ensure_source(conn, sid, name, url, license_note, trust=4):
    conn.execute(
        """INSERT OR IGNORE INTO knowledge_sources
           (id,name,kind,url,trust_level,license_note,enabled,created_at,updated_at)
           VALUES (?,?, 'external', ?, ?, ?, 1, ?, ?)""",
        (sid, name, url, trust, license_note, NOW, NOW),
    )


def insert_item(conn, *, sid, doc_id, kind, external_id, title, body, cwe, domain, source_url, license_note, conf=0.6):
    ext = hashlib.sha256(f"{sid}:{external_id}".encode()).hexdigest()[:32]
    exists = conn.execute(
        "SELECT 1 FROM knowledge_items WHERE kind=? AND external_id=? AND version='1.0.0'",
        (kind, ext),
    ).fetchone()
    if exists:
        return False
    code_blocks = re.findall(r"```[^\n]*\n(.*?)```", body, re.S)
    steps = [ln.strip("-* ").strip() for ln in body.splitlines() if ln.strip().startswith(("-", "*", "1.", "2.", "3."))][:12]
    payload = {
        "domain": domain,
        "steps": steps,
        "payloads": [b.strip()[:400] for b in code_blocks[:8]],
        "source_url": source_url,
    }
    snap = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    chash = hashlib.sha256(snap.encode()).hexdigest()
    iid = f"knowledge_{ext}"
    conn.execute(
        """INSERT INTO knowledge_items
           (id,kind,external_id,title,summary,severity,cwe,product,version_range,status,version,
            confidence,source_id,source_url,document_id,content_hash,license_note,payload_json,
            created_at,updated_at,reviewed_at,reviewed_by)
           VALUES (?,?,?,?,?,?,?, '', '', 'active','1.0.0',?,?,?,?,?,?,?,?,?,?, '语料入库')""",
        (iid, kind, ext, title[:200], body[:800], "", cwe, conf, sid, source_url, doc_id, chash,
         license_note, snap, NOW, NOW, NOW),
    )
    return True


def ingest_dir(conn, *, root: Path, sid, name, url, license_note, kind, domain, include, exclude=()):
    ensure_source(conn, sid, name, url, license_note)
    added = 0
    files = [p for p in root.rglob("*.md") if include(p) and not any(x in p.parts for x in exclude)]
    for p in files:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = p.relative_to(root).as_posix()
        for idx, (title, body) in enumerate(chunk_markdown(text)):
            cwe = (CWE_RE.search(body) or CWE_RE.search(title))
            cwe = cwe.group(0).upper() if cwe else ""
            if insert_item(conn, sid=sid, doc_id=f"doc_{sid}", kind=kind,
                           external_id=f"{rel}#{idx}#{title}", title=title or p.stem,
                           body=body, cwe=cwe, domain=domain,
                           source_url=f"{url}/{rel}", license_note=license_note):
                added += 1
    conn.commit()
    return added, len(files)


def main():
    conn = sqlite3.connect(DB)
    conn.execute("PRAGMA busy_timeout=8000")
    base = Path("/tmp/kb_ingest")
    tasks = []
    # 1. PayloadsAllTheThings
    tasks.append(dict(root=base / "PayloadsAllTheThings", sid="source_pat",
                      name="PayloadsAllTheThings", url="https://github.com/swisskyrepo/PayloadsAllTheThings",
                      license_note="MIT", kind="payload", domain="payload",
                      include=lambda p: p.suffix == ".md",
                      exclude=(".github",)))
    # 2. OWASP WSTG
    tasks.append(dict(root=base / "wstg", sid="source_wstg",
                      name="OWASP WSTG", url="https://github.com/OWASP/wstg",
                      license_note="CC-BY-SA-4.0", kind="playbook", domain="technique",
                      include=lambda p: "/document/" in p.as_posix() and any(f"/document/{n:02d}-" in p.as_posix() for n in range(5, 18)) and p.suffix == ".md"))
    # 3. NeuroSploit: only ai/ chains/ code/ infra/ (skip vulns classic-web overlap)
    tasks.append(dict(root=base / "NeuroSploit" / "agents_md", sid="source_neurosploit",
                      name="NeuroSploit agents_md", url="https://github.com/JoasASantos/NeuroSploit",
                      license_note="MIT", kind="playbook", domain="technique",
                      include=lambda p: any(seg in p.parts for seg in ("ai", "chains", "code", "infra")) and p.suffix == ".md"))
    for t in tasks:
        if not t["root"].is_dir():
            print("SKIP (missing):", t["root"]); continue
        added, nfiles = ingest_dir(conn, **t)
        print(f"[{t['sid']}] files={nfiles} added_items={added}")
    total = conn.execute("select count(*) from knowledge_items where status='active'").fetchone()[0]
    print("active knowledge_items now:", total)
    conn.close()


if __name__ == "__main__":
    main()
