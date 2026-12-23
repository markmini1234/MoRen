from __future__ import annotations

import hashlib
import json
import sqlite3


BUILTIN_ITEMS = [
    {
        "kind": "cwe",
        "external_id": "CWE-538",
        "title": "文件与目录信息暴露",
        "summary": "环境配置、仓库元数据和备份文件可能从 Web 根目录直接下载，必须结合真实响应内容判断。",
        "cwe": "CWE-538",
        "severity": "MEDIUM",
        "payload": {
            "check_steps": [".env", ".git/config", "备份归档", "调试文件"],
            "false_positive_notes": ["仅返回统一错误页或 200 空页面不能确认暴露"],
        },
    },
    {
        "kind": "cwe",
        "external_id": "CWE-200",
        "title": "敏感信息暴露",
        "summary": "调试接口、版本横幅和接口文档可能泄露实现细节，需要区分公开设计与越界信息泄露。",
        "cwe": "CWE-200",
        "severity": "MEDIUM",
        "payload": {
            "check_steps": ["公开接口文档", "调试 JSON", "错误堆栈", "版本信息"],
            "false_positive_notes": ["公开 API 文档本身不等于漏洞"],
        },
    },
    {
        "kind": "cwe",
        "external_id": "CWE-693",
        "title": "保护机制不完整",
        "summary": "安全响应头缺失属于纵深防御缺口，通常作为低危候选而非直接利用结论。",
        "cwe": "CWE-693",
        "severity": "LOW",
        "payload": {
            "check_steps": ["CSP", "HSTS", "X-Content-Type-Options", "Referrer-Policy"],
            "false_positive_notes": ["反向代理可能统一添加响应头"],
        },
    },
    {
        "kind": "cwe",
        "external_id": "CWE-614",
        "title": "Cookie 缺少保护属性",
        "summary": "检查 HttpOnly、Secure 和 SameSite 时只记录属性与 Cookie 名称，不保存真实会话值。",
        "cwe": "CWE-614",
        "severity": "LOW",
        "payload": {
            "check_steps": ["Set-Cookie 属性", "HTTPS 场景", "跨站请求场景"],
            "false_positive_notes": ["非会话 Cookie 可能不需要全部保护属性"],
        },
    },
    {
        "kind": "cwe",
        "external_id": "CWE-89",
        "title": "SQL 注入",
        "summary": "外部输入进入动态 SQL 且缺少参数化或有效净化时形成候选，需要源码数据流或受控运行时证据确认。",
        "cwe": "CWE-89",
        "severity": "HIGH",
        "payload": {
            "check_steps": ["定位 source", "追踪跨文件调用", "检查参数化", "核实可达性"],
            "false_positive_notes": ["ORM 参数绑定或上游严格白名单可能阻断"],
        },
    },
    {
        "kind": "cwe",
        "external_id": "CWE-79",
        "title": "跨站脚本",
        "summary": "用户输入进入 HTML/JS 输出上下文且未按上下文编码时形成候选。",
        "cwe": "CWE-79",
        "severity": "MEDIUM",
        "payload": {
            "check_steps": ["确认输出上下文", "检查自动转义", "核实 CSP 是否仅作缓解"],
            "false_positive_notes": ["框架默认转义且未使用危险原始输出可能为误报"],
        },
    },
    {
        "kind": "cwe",
        "external_id": "CWE-918",
        "title": "服务端请求伪造",
        "summary": "用户可控 URL 进入服务端请求且缺少主机白名单、协议限制和内网阻断时形成候选。",
        "cwe": "CWE-918",
        "severity": "HIGH",
        "payload": {
            "check_steps": ["追踪 URL 来源", "检查协议/主机校验", "检查重定向", "核实 DNS 边界"],
            "false_positive_notes": ["固定主机和协议且不允许用户控制路径时通常不可利用"],
        },
    },
    {
        "kind": "cwe",
        "external_id": "CWE-639",
        "title": "对象级授权缺失（IDOR）",
        "summary": "对象标识来自外部输入而服务端未按当前身份校验对象归属时形成候选。",
        "cwe": "CWE-639",
        "severity": "HIGH",
        "payload": {
            "check_steps": ["对象标识来源", "权限查询条件", "双身份访问对比", "正常对照"],
            "false_positive_notes": ["全局中间件可能统一完成对象授权"],
        },
    },
    {
        "kind": "playbook",
        "external_id": "PLAYBOOK-WEB-RECON",
        "title": "Web 攻击面与 API 侦察",
        "summary": "从入口页面、静态资源和同源引用中建立接口、路由和资产清单。",
        "payload": {
            "preconditions": ["目标位于授权范围"],
            "steps": ["入口抓取", "同源脚本采集", "静态路径提取", "去重", "在预算内验证"],
            "expected_evidence": ["URL", "方法推断", "来源脚本", "响应状态"],
            "stop_conditions": ["超出请求预算", "发现跨站资源"],
            "risk": "low",
        },
    },
    {
        "kind": "playbook",
        "external_id": "PLAYBOOK-SENSITIVE-EXPOSURE",
        "title": "敏感文件暴露检查",
        "summary": "检查常见配置文件、仓库元数据和备份文件，但只有真实内容证据才能确认。",
        "payload": {
            "steps": ["获取候选路径", "验证内容签名", "脱敏证据", "绑定原始流量"],
            "expected_evidence": ["响应状态", "内容结构", "敏感字段类型"],
            "stop_conditions": ["不得下载大体积归档", "不得保存完整密钥值"],
            "risk": "low",
        },
    },
    {
        "kind": "playbook",
        "external_id": "PLAYBOOK-AUTHZ-IDOR",
        "title": "对象级授权与 IDOR 检查",
        "summary": "围绕对象标识、身份和响应差异进行最小化越权验证。",
        "payload": {
            "preconditions": ["具备明确授权的双身份"],
            "steps": ["锁定单一路径", "获取正常高权限对照", "执行低权限请求", "比较业务响应"],
            "expected_evidence": ["双身份请求", "响应差异", "业务数据边界"],
            "stop_conditions": ["禁止枚举和批量导出", "禁止修改真实业务对象"],
            "risk": "medium",
        },
    },
    {
        "kind": "playbook",
        "external_id": "PLAYBOOK-SOURCE-DATAFLOW",
        "title": "源码调用链与污点调查",
        "summary": "从路由入口追踪外部输入到危险操作，并检查授权与净化。",
        "payload": {
            "steps": ["识别路由", "定位 source", "解析跨文件调用", "查找 sink", "检查 guard 和净化"],
            "expected_evidence": ["文件", "行号", "调用链", "guard 位置"],
            "stop_conditions": ["不执行仓库代码", "不虚构不可见路径"],
            "risk": "low",
        },
    },
    {
        "kind": "rule",
        "external_id": "RULE-NATIVE-HTTP-PROBE",
        "title": "Native HTTP Evidence Probe",
        "summary": "低影响同源 GET 证据检查，覆盖敏感文件、调试信息和基础安全配置。",
        "payload": {"rule_type": "native", "target": "web", "action_level": 1},
    },
    {
        "kind": "rule",
        "external_id": "RULE-NATIVE-SOURCE",
        "title": "Native Source Rules",
        "summary": "内置高信号源码规则，覆盖硬编码凭证、危险执行、动态 SQL 和调试配置。",
        "payload": {"rule_type": "native", "target": "source", "action_level": 0},
    },
    {
        "kind": "rule",
        "external_id": "RULE-SEMGREP-LOCAL",
        "title": "Semgrep 本地规则适配器",
        "summary": "只加载项目内置规则文件，结果进入 Shannon 风格源码对账。",
        "payload": {"rule_type": "semgrep", "target": "source", "action_level": 1},
    },
    {
        "kind": "rule",
        "external_id": "RULE-SHANNON-RECONCILIATION",
        "title": "Shannon 风格源码对账",
        "summary": "合并跨工具同位置候选，统一 CWE 分类、优先级、producer 和证据字段。",
        "payload": {"rule_type": "reconciliation", "target": "source", "action_level": 0},
    },
    {
        "kind": "rule",
        "external_id": "RULE-NUCLEI-LOCAL",
        "title": "Nuclei 本地模板适配器",
        "summary": "只加载平台内置本地模板，禁止重定向、交互回连和模板更新。",
        "payload": {"rule_type": "nuclei", "target": "web", "action_level": 1},
    },
    {
        "kind": "rule",
        "external_id": "RULE-NMAP-LOCAL",
        "title": "Nmap Top 50 与轻量服务识别适配器",
        "summary": "受限端口与服务版本识别，仅扫描 Top 50 TCP 端口。",
        "payload": {"rule_type": "nmap", "target": "web", "action_level": 1},
    },
    {
        "kind": "rule",
        "external_id": "RULE-CODEQL-LOCAL",
        "title": "CodeQL 本地查询适配器",
        "summary": "本地构建数据库并执行安全查询，不上传源码。",
        "payload": {"rule_type": "codeql", "target": "source", "action_level": 1},
    },
    {
        "kind": "rule",
        "external_id": "RULE-ZAP-BASELINE",
        "title": "ZAP Baseline 适配器",
        "summary": "L2 被动与受控爬虫检查，需要明确授权和范围复核。",
        "payload": {"rule_type": "zap", "target": "web", "action_level": 2},
    },
    {
        "kind": "validator",
        "external_id": "VALIDATOR-HTTP-EVIDENCE",
        "title": "HTTP 证据完整性验证器",
        "summary": "检查方法、URL、状态、响应头签名和验证说明，不让模型直接确认漏洞。",
        "payload": {
            "risk_level": "low",
            "safe": True,
            "required_fields": ["method", "url", "status", "headers", "verification"],
        },
    },
    {
        "kind": "validator",
        "external_id": "VALIDATOR-SOURCE-EVIDENCE",
        "title": "源码证据完整性验证器",
        "summary": "检查文件、行号、片段和验证说明；前端和跨文件证据必须保留可追溯位置。",
        "payload": {
            "risk_level": "low",
            "safe": True,
            "required_fields": ["file", "line", "snippet", "verification"],
        },
    },
]


def seed_builtin_knowledge(connection: sqlite3.Connection) -> None:
    timestamp = "2026-12-18T00:00:00.000+00:00"
    source_id = "source_builtin_baseline"
    connection.execute(
        """
        INSERT OR IGNORE INTO knowledge_sources
          (id, name, kind, url, trust_level, license_note, enabled, created_at, updated_at)
        VALUES (?, '内置安全基线', 'internal', '', 5, '随 AGPL-3.0 项目分发', 1, ?, ?)
        """,
        (source_id, timestamp, timestamp),
    )
    document_payload = json.dumps(
        BUILTIN_ITEMS,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    document_hash = hashlib.sha256(document_payload.encode()).hexdigest()
    document_id = "document_builtin_baseline_v1"
    connection.execute(
        """
        INSERT OR IGNORE INTO knowledge_documents
          (id, source_id, title, content_hash, content_text, status,
           parser_version, imported_at)
        VALUES (?, ?, '内置安全基线与 Playbook', ?, ?, 'parsed', 'seed-v1', ?)
        """,
        (
            document_id,
            source_id,
            document_hash,
            document_payload,
            timestamp,
        ),
    )
    for item in BUILTIN_ITEMS:
        snapshot = json.dumps(item["payload"], ensure_ascii=False, sort_keys=True)
        content_hash = hashlib.sha256(
            f"{item['kind']}|{item['external_id']}|{item['title']}|{snapshot}".encode()
        ).hexdigest()
        existing = connection.execute(
            """
            SELECT id FROM knowledge_items
            WHERE kind = ? AND external_id = ? AND version = '1.0.0'
            """,
            (item["kind"], item["external_id"]),
        ).fetchone()
        if existing:
            continue
        item_id = f"knowledge_{item['kind']}_{item['external_id'].replace('-', '_').lower()}"
        connection.execute(
            """
            INSERT INTO knowledge_items
              (id, kind, external_id, title, summary, severity, cwe, product,
               version_range, status, version, confidence, source_id, source_url,
               document_id, content_hash, license_note, payload_json, created_at,
               updated_at, reviewed_at, reviewed_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, '', '', 'active', '1.0.0', 1.0, ?, '',
                    ?, ?, 'AGPL-3.0-only', ?, ?, ?, ?, '内置基线')
            """,
            (
                item_id,
                item["kind"],
                item["external_id"],
                item["title"],
                item["summary"],
                item.get("severity", ""),
                item.get("cwe", ""),
                source_id,
                document_id,
                content_hash,
                snapshot,
                timestamp,
                timestamp,
                timestamp,
            ),
        )
        connection.execute(
            """
            INSERT INTO knowledge_item_versions
              (id, item_id, version, content_hash, snapshot_json, change_reason,
               created_by, created_at)
            VALUES (?, ?, '1.0.0', ?, ?, 'builtin_seed', '内置基线', ?)
            """,
            (
                f"{item_id}_v1",
                item_id,
                content_hash,
                snapshot,
                timestamp,
            ),
        )
    relations = (
        (
            "knowledge_playbook_playbook_web_recon",
            "SUGGESTS_TEST",
            "knowledge_rule_rule_native_http_probe",
        ),
        (
            "knowledge_playbook_playbook_sensitive_exposure",
            "SUGGESTS_TEST",
            "knowledge_rule_rule_native_http_probe",
        ),
        (
            "knowledge_playbook_playbook_authz_idor",
            "SUGGESTS_TEST",
            "knowledge_rule_rule_native_http_probe",
        ),
        (
            "knowledge_playbook_playbook_source_dataflow",
            "SUGGESTS_TEST",
            "knowledge_rule_rule_native_source",
        ),
        (
            "knowledge_playbook_playbook_source_dataflow",
            "SUGGESTS_TEST",
            "knowledge_rule_rule_semgrep_local",
        ),
    )
    for source_id, relation, target_id in relations:
        connection.execute(
            """
            INSERT OR IGNORE INTO knowledge_relations
              (id, source_type, source_id, relation, target_type, target_id,
               evidence_json, created_at)
            VALUES (?, 'knowledge_item', ?, ?, 'knowledge_item', ?, '{}', ?)
            """,
            (
                f"krel_seed_{source_id}_{target_id}",
                source_id,
                relation,
                target_id,
                timestamp,
            ),
        )
