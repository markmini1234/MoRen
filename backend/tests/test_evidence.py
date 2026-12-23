import pytest

from app.evidence import validate_confirmation_evidence


def test_confirmation_requires_complete_response_evidence() -> None:
    validate_confirmation_evidence(
        {
            "method": "GET",
            "url": "http://127.0.0.1:8000/lab/demo/.env",
            "status": 200,
            "headers": {"content-type": "text/plain"},
            "verification": "响应包含三组环境变量键值行。",
        }
    )
    with pytest.raises(ValueError, match="证据字段不完整"):
        validate_confirmation_evidence(
            {
                "method": "GET",
                "url": "http://127.0.0.1:8000/lab/demo/.env",
                "status": 200,
                "verification": "缺少响应头",
            }
        )
    with pytest.raises(ValueError, match="证据字段不完整"):
        validate_confirmation_evidence(
            {
                "method": "GET",
                "url": "http://127.0.0.1:8000/lab/demo/.env",
                "status": 200,
                "headers": {},
                "verification": "   ",
            }
        )


def test_source_confirmation_requires_file_line_and_snippet() -> None:
    validate_confirmation_evidence(
        {
            "evidence_kind": "source",
            "file": "app.py",
            "line": 12,
            "snippet": "api_key = '<redacted>'",
            "verification": "源文件直接包含敏感赋值。",
        }
    )
    with pytest.raises(ValueError, match="证据字段不完整"):
        validate_confirmation_evidence(
            {
                "evidence_kind": "source",
                "file": "app.py",
                "line": 12,
                "verification": "缺少脱敏片段",
            }
        )


def test_tool_confirmation_accepts_url_or_report_reference() -> None:
    validate_confirmation_evidence(
        {
            "evidence_kind": "tool",
            "url": "https://example.com/admin",
            "verification": "高低权限状态对比证据",
        }
    )
    with pytest.raises(ValueError, match="工具证据字段不完整"):
        validate_confirmation_evidence(
            {
                "evidence_kind": "tool",
                "verification": "缺少证据引用",
            }
        )
