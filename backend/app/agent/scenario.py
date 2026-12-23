from __future__ import annotations

from dataclasses import dataclass

from ..coverage_matrix import DOMAIN_KEYWORDS, PROBLEM_DOMAINS
from .scanner import DEFAULT_PROBE_PATHS


@dataclass(frozen=True, slots=True)
class ScenarioProfile:
    id: str
    label: str
    problem_domains: tuple[str, ...]
    focus_areas: tuple[str, ...]
    seed_paths: tuple[str, ...]
    notes: str
    confidence: str = "high"
    evidence: tuple[str, ...] = ()


_JS_KEYWORDS = (
    "前端",
    "javascript",
    "bundle",
    "source map",
    "sourcemap",
    "webpack",
    "vite",
    "单页应用",
    "spa",
    "脚本",
)

# “全量/完整/全面”这类整体性要求不等于只做暴露面检查；命中后应让模型按
# 侦察到的真实接口自行分配问题域，而不是退化成固定敏感文件基线。
_FULL_SCOPE_KEYWORDS = (
    "全量",
    "全面",
    "完整",
    "full scope",
    "full pentest",
    "comprehensive",
    "all vulnerabilities",
)

_DOMAIN_SCENARIOS: dict[str, tuple[str, tuple[str, ...]]] = {
    "authentication": ("认证与会话", ("登录与会话流程", "令牌与凭据使用", "认证绕过")),
    "access_control": ("越权与对象授权", ("对象归属", "横向与纵向越权", "功能级授权")),
    "injection": ("注入与代码执行", ("SQL/命令/模板注入", "参数差分", "错误回显")),
    "xss": ("XSS 与浏览器执行", ("反射/存储/DOM XSS", "脚本上下文")),
    "ssrf": ("SSRF 与出站请求", ("URL 参数与回调", "出站边界与重定向")),
    "file_deserialization": ("文件与反序列化", ("上传", "路径穿越", "反序列化")),
    "business_logic": ("业务逻辑", ("流程状态", "价格与数量篡改", "并发条件")),
}


def _domain_scores(prompt: str) -> dict[str, int]:
    haystack = f" {prompt.lower()} "
    scores: dict[str, int] = {}
    for domain, keywords in DOMAIN_KEYWORDS.items():
        hits = sum(1 for keyword in keywords if keyword and keyword in haystack)
        if hits:
            scores[domain] = hits
    return scores


LLM_SELECTABLE_SCENARIOS: tuple[str, ...] = (
    "authentication",
    "access_control",
    "injection",
    "xss",
    "ssrf",
    "file_deserialization",
    "business_logic",
    "api_security",
    "exposure",
    "full_scope",
    "js_analysis",
)


def profile_for_scenario_id(scenario_id: str) -> ScenarioProfile:
    """按场景 id 构造 profile；未知 id 直接报错，避免静默退化。"""

    if scenario_id == "full_scope":
        return classify_scenario("全量渗透测试")
    if scenario_id == "js_analysis":
        return classify_scenario("前端 JavaScript 分析")
    if scenario_id == "exposure":
        return classify_scenario("敏感信息与配置暴露")
    if scenario_id == "api_security":
        return ScenarioProfile(
            id="api_security",
            label="API 接口安全",
            problem_domains=("api_security", "access_control", "authentication"),
            focus_areas=("接口鉴权", "对象归属", "接口文档与调试面"),
            seed_paths=(),
            notes=(
                "以 OpenAPI 与接口清单为入口，重点验证接口级鉴权、"
                "对象归属与接口文档暴露。"
            ),
        )
    if scenario_id in _DOMAIN_SCENARIOS:
        label, focus = _DOMAIN_SCENARIOS[scenario_id]
        return ScenarioProfile(
            id=scenario_id,
            label=label,
            problem_domains=(scenario_id,),
            focus_areas=focus,
            seed_paths=(),
            notes=(
                f"围绕{label}组织受控检查：以模型规划与已发现接口为入口，"
                "本地确定性基线不再默认扫描敏感文件集。"
            ),
        )
    raise ValueError(f"未知场景 id：{scenario_id}")


def needs_model_review(profile: ScenarioProfile) -> bool:
    """规则置信度不足时需要模型复核纠偏；高置信度的明确要求不浪费模型预算。"""

    return profile.confidence != "high"


def classify_scenario(prompt: str) -> ScenarioProfile:
    """Map a free-text task request to a deterministic execution scenario.

    Only an explicit vulnerability class or front-end/JavaScript intent changes
    away from the exposure baseline; anything else stays on the safe default so
    that broad prompts keep the current high-value exposure probe set.
    """

    text = prompt or ""
    lower = f" {text.lower()} "
    scores = _domain_scores(text)

    if any(keyword in lower for keyword in _FULL_SCOPE_KEYWORDS):
        ordered_domains = [domain["id"] for domain in PROBLEM_DOMAINS]
        return ScenarioProfile(
            id="full_scope",
            label="全量渗透测试",
            problem_domains=tuple(ordered_domains),
            focus_areas=(
                "认证与对象授权",
                "注入与代码执行",
                "敏感信息与配置暴露",
                "业务逻辑与流程",
            ),
            seed_paths=(),
            notes=(
                "操作员要求全量渗透：以侦察与 OpenAPI 得到的真实接口为入口，"
                "覆盖认证、越权、注入、XSS、SSRF、文件与业务逻辑等全部问题域，"
                "不要只做敏感文件暴露基线。"
            ),
            confidence="high",
            evidence=("命中整体性要求关键词",),
        )

    if any(keyword in lower for keyword in _JS_KEYWORDS):
        return ScenarioProfile(
            id="js_analysis",
            label="前端 JS 分析",
            problem_domains=(
                "exposure",
                "injection",
                "xss",
                "access_control",
            ),
            focus_areas=(
                "同源 JS 与打包产物采集",
                "接口与参数提取",
                "硬编码密钥与令牌",
                "DOM sink 与危险调用",
            ),
            seed_paths=(),
            notes="以静态脚本分析为主：先采集并解析同源 JS，再按发现的接口与 sink 决定后续验证。",
            confidence="high",
            evidence=("命中前端脚本关键词",),
        )

    ordered = [
        domain["id"]
        for domain in PROBLEM_DOMAINS
        if domain["id"] in scores
    ]
    ordered.sort(key=lambda domain_id: -scores[domain_id])
    primary = ordered[0] if ordered else "exposure"

    if primary in {"exposure", "service_surface"} or primary not in _DOMAIN_SCENARIOS:
        # 没有任何问题域关键词命中时，exposure 只是默认兜底而非判断结果，
        # 必须标成低置信度，交由模型复核，避免“规则判错也无人纠正”。
        fallback = not scores
        return ScenarioProfile(
            id="exposure",
            label="敏感信息与配置暴露",
            problem_domains=(
                "exposure",
                "service_surface",
            ),
            focus_areas=(
                "环境配置与备份文件",
                "仓库元数据",
                "调试接口",
                "安全响应头与 Cookie 属性",
            ),
            seed_paths=tuple(DEFAULT_PROBE_PATHS),
            notes="沿用高价值暴露面基线探测集；仅在授权同源范围内做只读检查。",
            confidence="low" if fallback else "medium",
            evidence=(
                ("无问题域关键词命中，使用默认暴露面基线",)
                if fallback
                else ("仅命中暴露面/服务面关键词",)
            ),
        )

    label, focus = _DOMAIN_SCENARIOS[primary]
    top_score = scores.get(primary, 0)
    runner_up = max(
        (score for domain, score in scores.items() if domain != primary),
        default=0,
    )
    # 多个问题域得分接近时，规则的选择可能是偶然的，标为低置信度交给模型复核。
    confident = top_score >= 2 and top_score > runner_up
    return ScenarioProfile(
        id=primary,
        label=label,
        problem_domains=tuple(ordered),
        focus_areas=focus,
        seed_paths=(),
        notes=(
            f"围绕{label}组织受控检查：以模型规划与已发现接口为入口，"
            "本地确定性基线不再默认扫描敏感文件集。"
        ),
        confidence="high" if confident else "low",
        evidence=tuple(
            f"{domain}:{score}"
            for domain, score in sorted(
                scores.items(), key=lambda item: -item[1]
            )[:4]
        ),
    )
