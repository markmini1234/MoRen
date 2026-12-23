"""攻击技能路由边界范式（借鉴 RedAmon community-skills）。

每个漏洞类一个技能：触发语 / 互斥关键词 / 边界(不属于我→转给谁) / 步骤 / 载荷 /
期望证据 / 停止条件 / 误报提示。route_attack_skill(text) 做确定性路由，选唯一最贴切的
技能并解释理由，避免多技能重叠导致"选错方法"。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class AttackSkill:
    id: str
    title: str
    cwe: str
    triggers: tuple[str, ...]
    keywords: tuple[str, ...]
    boundaries: tuple[str, ...]
    steps: tuple[str, ...]
    payloads: tuple[str, ...] = ()
    expected_evidence: tuple[str, ...] = ()
    stop_conditions: tuple[str, ...] = ()
    false_positive_notes: tuple[str, ...] = ()


def _s(**kw: Any) -> AttackSkill:
    return AttackSkill(**kw)


ATTACK_SKILLS: tuple[AttackSkill, ...] = (
    _s(id="jwt", title="JWT 实现缺陷", cwe="CWE-347",
       triggers=("JWT 弱实现", "alg 混淆", "伪造令牌"),
       keywords=("jwt", "alg=none", "alg none", "jku", "x5u", "kid", "令牌篡改", "token tamper"),
       boundaries=("普通 API 越权（非令牌）→ idor_bola/api_testing", "会话固定/登出失效 → auth_session"),
       steps=("解码 JWT 看 alg/claims", "测 alg=none 是否被接受", "改 role/user 用原签名或空签名重放特权接口"),
       payloads=("alg=none 无签名 token", "HS256 弱密钥爆破", "篡改 role=admin 重放"),
       expected_evidence=("伪造令牌访问特权接口返回 2xx 业务数据",),
       stop_conditions=("以普通身份拿到管理员能力即停",),
       false_positive_notes=("仅 base64 可解不算漏洞",)),
    _s(id="idor_bola", title="对象级越权 IDOR/BOLA（双身份对照）", cwe="CWE-639",
       triggers=("读他人对象", "跨账号", "跨租户", "换 ID"),
       keywords=("idor", "bola", "bopla", "对象级", "越权读取", "swap", "two-account", "cross-tenant", "tenant isolation", "他人购物车", "他人订单", "ownership"),
       boundaries=("功能级/垂直越权（要 admin 能力）→ bfla", "JWT 伪造 → jwt", "通用 401/403 绕过/GraphQL → api_testing"),
       steps=("准备两个身份 A/B", "用 B 的会话访问 A 的对象 ID", "据返回数据是否属于他人判定"),
       expected_evidence=("低权身份拿到他人/别租户对象数据",),
       stop_conditions=("复现一次即停",),
       false_positive_notes=("公开可读对象不算",)),
    _s(id="bfla", title="功能级越权 BFLA", cwe="CWE-862",
       triggers=("调用管理员功能", "角色门缺失", "垂直越权"),
       keywords=("bfla", "function-level", "功能级", "垂直越权", "admin endpoint", "role gate", "missing role", "越权调用管理"),
       boundaries=("对象级横向 → idor_bola", "批量赋值提权 → mass_assignment"),
       steps=("低权身份直接调用管理员/高权功能接口", "观察是否 2xx 且产生特权效果"),
       expected_evidence=("低权身份成功执行管理员功能",),
       stop_conditions=("成功执行即停",),
       false_positive_notes=("仅前端隐藏按钮不算",)),
    _s(id="mass_assignment", title="批量赋值/自动绑定", cwe="CWE-915",
       triggers=("注册/更新可提交特权字段",),
       keywords=("mass assignment", "批量赋值", "自动绑定", "role field", "admin=true", "is_admin", "deluxe", "特权字段", "提权字段"),
       boundaries=("改他人对象 → idor_bola",),
       steps=("在注册/更新提交 role/is_admin 等特权字段", "回读 /me 或响应看是否生效"),
       payloads=('{"role":"admin"}', '{"is_admin":true}'),
       expected_evidence=("响应/回读回显特权字段或获得管理员能力",),
       stop_conditions=("提权成立即停",),
       false_positive_notes=("字段被服务端忽略不算",)),
    _s(id="auth_session", title="认证与会话/OAuth", cwe="CWE-287",
       triggers=("登录绕过", "会话固定", "OAuth 滥用", "MFA 绕过"),
       keywords=("auth bypass", "会话固定", "session fixation", "oauth", "oidc", "redirect_uri", "mfa bypass", "登录绕过"),
       boundaries=("JWT 伪造 → jwt", "口令爆破 → weak_creds"),
       steps=("看认证流程与令牌生命周期", "测会话固定/登出失效/redirect_uri", "测 MFA 可跳过"),
       expected_evidence=("未认证/低认证获得已认证会话或他人身份",),
       stop_conditions=("获得有效会话即停",),
       false_positive_notes=("需真实会话才算",)),
    _s(id="api_testing", title="API/GraphQL 通用面", cwe="CWE-863",
       triggers=("GraphQL", "401/403 绕过", "版本漂移"),
       keywords=("graphql", "introspection", "401 bypass", "403 bypass", "swagger", "版本漂移", "api 枚举", "批量请求"),
       boundaries=("明确的对象/租户级 → idor_bola", "JWT alg → jwt", "功能级 → bfla"),
       steps=("拉 GraphQL introspection/schema", "测 401/403 头绕过与版本漂移", "测 batch/字段级 authz"),
       expected_evidence=("越权访问到 schema/数据/隐藏字段",),
       stop_conditions=("拿到越权数据即停",),
       false_positive_notes=("公开文档本身不算",)),
    _s(id="xss", title="跨站脚本 XSS", cwe="CWE-79",
       triggers=("输入反射/存储/DOM 执行",),
       keywords=("xss", "跨站", "reflected", "stored", "dom xss", "script 注入", "onerror", "反射型", "存储型"),
       boundaries=("模板注入到 RCE → ssti", "SQL → sqli"),
       steps=("找反射点/可写字段/DOM sink", "注入唯一标记判断转义与上下文", "浏览器确认 DOM"),
       payloads=("<script>alert(1)</script>", "\"><svg onload=alert(1)>", "<img src=x onerror=alert(1)>"),
       expected_evidence=("响应未转义回显或浏览器执行（DOM 需浏览器）",),
       stop_conditions=("出现可执行上下文即停",),
       false_positive_notes=("被转义/仅 JSON 不渲染不算",)),
    _s(id="ssti", title="服务端模板注入", cwe="CWE-1336",
       triggers=("模板引擎表达式被执行",),
       keywords=("ssti", "template injection", "模板注入", "jinja", "twig", "freemarker", "velocity"),
       boundaries=("前端 XSS → xss",),
       steps=("输入 {{7*7}}/${7*7} 看是否被求值", "按引擎沙箱逃逸到 RCE"),
       payloads=("{{7*7}}", "${7*7}"),
       expected_evidence=("表达式被服务端求值（返回 49）",),
       stop_conditions=("证明求值/到 RCE 边界即停",),
       false_positive_notes=("原样回显不算",)),
    _s(id="sqli", title="SQL 注入", cwe="CWE-89",
       triggers=("SQL 拼接可注入",),
       keywords=("sql", "sqli", "sql 注入", "union", "布尔盲注", "时间盲注", "报错注入"),
       boundaries=("NoSQL 操作符 → nosql",),
       steps=("单引号造错", "布尔差分", "UNION/时间盲提取证"),
       payloads=("'", "' OR 1=1-- -", "' UNION SELECT NULL-- -", "' AND SLEEP(5)-- -"),
       expected_evidence=("报错特征/布尔差分/UNION 数据/时间延迟",),
       stop_conditions=("取够证据即停，避免大批量拖库",),
       false_positive_notes=("仅 500 无库特征需谨慎",)),
    _s(id="nosql", title="NoSQL 操作符注入", cwe="CWE-943",
       triggers=("JSON 参数被当查询对象",),
       keywords=("nosql", "mongo", "$ne", "$gt", "$regex", "操作符注入"),
       boundaries=("SQL 语法 → sqli",),
       steps=("找以对象传参的登录/查询接口", "注入 $ne/$gt/$regex", "据返回差异判定"),
       payloads=('{"$ne":null}', '{"$gt":""}', '{"$regex":"^a"}'),
       expected_evidence=("绕过校验或返回本不该返回数据",),
       stop_conditions=("绕过/取数据即停",),
       false_positive_notes=("参数被强制转字符串无效",)),
    _s(id="ssrf", title="服务端请求伪造", cwe="CWE-918",
       triggers=("可控 URL 被服务端请求",),
       keywords=("ssrf", "server-side request", "169.254", "metadata", "回调 url", "callback", "webhook", "outbound", "出站"),
       boundaries=("仅前端跳转 → open_redirect",),
       steps=("找 url/callback 参数", "指向回连/元数据", "据回连/响应判定"),
       payloads=("http://169.254.169.254/latest/meta-data/", "http://<collab>/x"),
       expected_evidence=("服务端实际出站/返回内网内容",),
       stop_conditions=("命中回连即停",),
       false_positive_notes=("仅前端跳转不算",)),
    _s(id="xxe", title="XML 外部实体", cwe="CWE-611",
       triggers=("XML 解析未禁用实体",),
       keywords=("xxe", "external entity", "外部实体", "doctype", "<!entity"),
       boundaries=("反序列化对象 → deserialization",),
       steps=("提交带 DOCTYPE 实体指向 file:// 或回连", "据回显/回连判定"),
       payloads=('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'),
       expected_evidence=("响应含文件内容或回连命中",),
       stop_conditions=("读到文件/回连即停",),
       false_positive_notes=("实体被忽略不算",)),
    _s(id="deserialization", title="不安全反序列化", cwe="CWE-502",
       triggers=("不可信数据被原生反序列化",),
       keywords=("deserial", "反序列化", "pickle", "ysoserial", "gadget"),
       boundaries=("纯 XXE → xxe",),
       steps=("识别序列化入口", "按语言构造最小载荷", "观察命令/回连/异常"),
       expected_evidence=("命令执行回连或可复现反序列化",),
       stop_conditions=("到执行边界即停",),
       false_positive_notes=("仅解析报错不算",)),
    _s(id="path_traversal", title="路径穿越/LFI", cwe="CWE-22",
       triggers=("路径/文件名可逃逸或绕过过滤",),
       keywords=("path traversal", "lfi", "路径穿越", "穿越", "空字节", "null byte", "directory traversal", "../"),
       boundaries=("上传可执行文件 → file_upload",),
       steps=("注入 ../ 与编码变体", "测空字节/双编码绕过", "读已知敏感文件验证"),
       payloads=("../../etc/passwd", "..%2f..%2fetc%2fpasswd", "file.md%2500.pdf"),
       expected_evidence=("返回目标文件内容",),
       stop_conditions=("读到受限文件即停",),
       false_positive_notes=("统一错误页不算",)),
    _s(id="file_upload", title="文件上传校验绕过", cwe="CWE-434",
       triggers=("上传类型/路径可绕",),
       keywords=("file upload", "multipart", "上传绕过", "double extension", "content-type 伪造", "shell.php"),
       boundaries=("仅读文件 → path_traversal",),
       steps=("multipart 上传脚本/双扩展名/伪造 MIME", "看是否落库可访问/可执行"),
       payloads=("shell.php.jpg", "svg 含脚本"),
       expected_evidence=("上传成功且可访问/执行",),
       stop_conditions=("证明可上传受限类型即停",),
       false_positive_notes=("仅存储不可访问需谨慎",)),
    _s(id="business_logic", title="业务逻辑缺陷", cwe="CWE-840",
       triggers=("价格/数量/优惠券/流程可操纵",),
       keywords=("business logic", "业务逻辑", "负数量", "负数", "price", "改价", "coupon", "优惠券", "流程绕过", "payback"),
       boundaries=("并发双花 → race_condition",),
       steps=("改负/极大数量、价 0、重复用券", "跳步/重放状态变更", "核对最终金额/状态"),
       payloads=("quantity=-1", "price=0", "coupon 多次"),
       expected_evidence=("负金额/0 元订单或重复受益/越级状态",),
       stop_conditions=("规则被绕即停",),
       false_positive_notes=("前端限制后端拒绝不算",)),
    _s(id="race_condition", title="竞态与并发", cwe="CWE-362",
       triggers=("并发窗口可致双花/超额",),
       keywords=("race", "竞态", "并发", "concurrency", "double spend", "idempotency", "重复提交"),
       boundaries=("串行业务规则 → business_logic",),
       steps=("选一次性/有限资源接口", "并发发 N 请求", "核对是否超额成功"),
       expected_evidence=("并发下超额成功/重复收益",),
       stop_conditions=("复现一次双花即停",),
       false_positive_notes=("串行成功属正常",)),
    _s(id="request_smuggling", title="HTTP 请求走私", cwe="CWE-444",
       triggers=("前后端解析长度/分块不一致",),
       keywords=("request smuggling", "smuggling", "走私", "cl.te", "te.cl", "desync", "h2.cl"),
       boundaries=("缓存投毒机制不同 → 缓存类",),
       steps=("构造 CL.TE/TE.CL 探测", "观察后端队列/响应差异"),
       expected_evidence=("绕过前端控制或污染后续响应",),
       stop_conditions=("证明解析不一致即停",),
       false_positive_notes=("需要可复现差异",)),
)

_IMPORT_PATH = os.path.join(os.path.dirname(__file__), "community_skills_import.json")


def _load_import() -> tuple[dict[str, dict[str, Any]], list[AttackSkill]]:
    """加载 RedAmon community-skills 的并入结果（enrich + 新技能）；缺失则空。"""
    if not os.path.isfile(_IMPORT_PATH):
        return {}, []
    try:
        data = json.load(open(_IMPORT_PATH, encoding="utf-8"))
    except (OSError, ValueError):
        return {}, []
    enrich = data.get("enrich") or {}
    new_skills: list[AttackSkill] = []
    for item in data.get("new_skills") or []:
        try:
            new_skills.append(
                AttackSkill(
                    id=str(item["id"]),
                    title=str(item.get("title") or item["id"]),
                    cwe=str(item.get("cwe") or ""),
                    triggers=tuple(item.get("triggers") or []),
                    keywords=tuple(item.get("keywords") or []),
                    boundaries=tuple(item.get("boundaries") or []),
                    steps=tuple(item.get("steps") or []),
                    payloads=tuple(item.get("payloads") or []),
                    expected_evidence=tuple(item.get("expected_evidence") or []),
                    stop_conditions=tuple(item.get("stop_conditions") or []),
                    false_positive_notes=tuple(item.get("false_positive_notes") or []),
                )
            )
        except (KeyError, TypeError):
            continue
    return enrich, new_skills


_ENRICH, _IMPORTED = _load_import()
if _IMPORTED:
    ATTACK_SKILLS = ATTACK_SKILLS + tuple(_IMPORTED)
ATTACK_SKILLS_BY_ID = {s.id: s for s in ATTACK_SKILLS}

_DISAMBIGUATE: tuple[tuple[tuple[str, ...], str], ...] = (
    (("alg=none", "alg none", "jku", "x5u", "kid", "jwt"), "jwt"),
    (("swap", "two-account", "cross-tenant", "tenant isolation", "bola", "idor", "bopla", "越权读取"), "idor_bola"),
    (("bfla", "function-level", "功能级", "垂直越权", "admin endpoint"), "bfla"),
    (("mass assignment", "批量赋值", "role field", "admin=true", "is_admin"), "mass_assignment"),
    (("ssti", "template injection", "模板注入", "jinja", "twig"), "ssti"),
    (("nosql", "$ne", "$gt", "$regex", "mongo"), "nosql"),
    (("smuggling", "cl.te", "te.cl", "desync", "走私"), "request_smuggling"),
    (("xxe", "external entity", "外部实体", "doctype"), "xxe"),
    (("ssrf", "server-side request", "169.254", "callback", "webhook", "出站"), "ssrf"),
    (("deserial", "反序列化", "pickle", "ysoserial"), "deserialization"),
    (("path traversal", "lfi", "路径穿越", "空字节", "../"), "path_traversal"),
    (("file upload", "multipart", "上传", "shell.php"), "file_upload"),
    (("race", "竞态", "并发", "double spend"), "race_condition"),
    (("graphql", "introspection", "401 bypass", "403 bypass"), "api_testing"),
)


def route_attack_skill(text: str) -> dict[str, Any]:
    """按互斥关键词 + 消歧规则选唯一最贴切技能，并给出理由/候选。"""
    haystack = str(text or "").lower()
    if not haystack.strip():
        return {"skill_id": "", "confidence": 0.0, "matched": [], "reason": "空查询"}
    scores: dict[str, int] = {}
    matched: dict[str, list[str]] = {}
    order = [s.id for s in ATTACK_SKILLS]
    for skill in ATTACK_SKILLS:
        keyword_pool = list(skill.keywords) + list(
            _ENRICH.get(skill.id, {}).get("keywords", [])
        )
        hits = [kw for kw in dict.fromkeys(keyword_pool) if kw in haystack]
        if hits:
            scores[skill.id] = len(hits)
            matched[skill.id] = hits
    if not scores:
        return {"skill_id": "", "confidence": 0.0, "matched": [], "reason": "无关键词命中"}
    boost = {sid: 0 for sid in scores}
    for keys, skill_id in _DISAMBIGUATE:
        if skill_id in boost and any(k in haystack for k in keys):
            boost[skill_id] += 5
    ranked = sorted(
        scores,
        key=lambda sid: (scores[sid] + boost[sid], -order.index(sid)),
        reverse=True,
    )
    winner = ranked[0]
    total = scores[winner] + boost[winner]
    confidence = min(1.0, round(total / 4.0, 2))
    reason = (
        f"命中关键词 {matched[winner]}"
        + ("；按边界规则优先于相邻技能" if boost[winner] else "")
    )
    return {
        "skill_id": winner,
        "confidence": confidence,
        "matched": matched[winner],
        "alternatives": ranked[1:4],
        "reason": reason,
    }


def skill_prompt(skill_id: str) -> str:
    """把技能渲染为可注入系统提示的文本块（方法+边界+停止条件）。"""
    skill = ATTACK_SKILLS_BY_ID.get(skill_id)
    if skill is None:
        return ""
    lines = [
        f"【当前攻击技能：{skill.title}（{skill.cwe}）】",
        "触发场景：" + "；".join(skill.triggers),
        "执行步骤：",
        *[f"  - {step}" for step in skill.steps],
        "边界（不属于本技能时转给对应技能，不要越界）：" + "；".join(skill.boundaries),
    ]
    if skill.payloads:
        lines.append("参考载荷：" + " | ".join(skill.payloads))
    if skill.expected_evidence:
        lines.append("期望证据：" + "；".join(skill.expected_evidence))
    if skill.stop_conditions:
        lines.append("停止条件：" + "；".join(skill.stop_conditions))
    if skill.false_positive_notes:
        lines.append("误报提示：" + "；".join(skill.false_positive_notes))
    enrich = _ENRICH.get(skill_id, {})
    extra_triggers = [t for t in enrich.get("triggers", []) if t not in skill.triggers]
    if extra_triggers:
        lines.append("社区补充触发：" + "；".join(extra_triggers[:6]))
    extra_steps = [s for s in enrich.get("steps", []) if s not in skill.steps]
    if extra_steps:
        lines.append("社区补充步骤：" + "；".join(extra_steps[:10]))
    extra_payloads = [p for p in enrich.get("payloads", []) if p not in skill.payloads]
    if extra_payloads:
        lines.append("社区载荷示例：" + " | ".join(extra_payloads[:6]))
    return "\n".join(lines)


def route_and_prompt(text: str, *, min_confidence: float = 0.3) -> dict[str, Any]:
    """路由 + 渲染。低置信度不注入（返回 skill_id=''）。"""
    routed = route_attack_skill(text)
    if routed["skill_id"] and routed["confidence"] >= min_confidence:
        routed["prompt"] = skill_prompt(routed["skill_id"])
    else:
        routed["prompt"] = ""
        routed["skill_id"] = ""
    return routed
