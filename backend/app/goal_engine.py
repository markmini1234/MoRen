from __future__ import annotations

import re


ACTION_WORDS = (
    "确认",
    "验证",
    "发现",
    "获取",
    "检查",
    "测试",
    "证明",
    "定位",
    "复现",
    "利用",
    "读取",
    "越权",
    "接管",
    "上传",
    "注入",
)


def decompose_goal_text(prompt: str, *, limit: int = 6) -> list[str]:
    """把用户目标拆成可独立验证的 goal。

    规则拆解只做“用户明确写了什么就拆什么”，不发明目标：
    优先按换行/分号/句号切分，保留包含动作词的短句；拆不出来就保留整个目标。
    """
    text = str(prompt or "").strip()
    if not text:
        return []
    raw_parts = re.split(r"[\n;；。]+", text)
    candidates: list[str] = []
    for part in raw_parts:
        cleaned = re.sub(r"^[\s\-*•\d.、)）]+", "", part).strip()
        if not cleaned:
            continue
        if len(cleaned) > 300:
            cleaned = cleaned[:300]
        if any(word in cleaned for word in ACTION_WORDS):
            candidates.append(cleaned)
    candidates = list(dict.fromkeys(candidates))
    if not candidates:
        return [text[:300]]
    return candidates[:limit]
