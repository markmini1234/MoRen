from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit


UPLOAD_FIELD_HINTS = (
    "file",
    "upload",
    "image",
    "img",
    "avatar",
    "photo",
    "document",
    "attachment",
    "media",
    "logo",
    "firmware",
)
UPLOAD_PATH_HINTS = (
    "upload",
    "file",
    "image",
    "avatar",
    "photo",
    "media",
    "attachment",
    "document",
    "profile",
    "logo",
    "import",
)
_INLINE_SCRIPT_RE = re.compile(
    r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL
)
_FORM_DATA_RE = re.compile(r"\bFormData\b")
_APPEND_RE = re.compile(r"""\.append\(\s*["'`]([^"'`]{1,80})["'`]""")
_PATH_RE = re.compile(r"""["'`](/(?:[^"'`\s?#]{1,180}))["'`]""")
_ASSET_SUFFIXES = (
    ".js",
    ".mjs",
    ".css",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".svg",
    ".gif",
    ".woff",
    ".woff2",
)


def _normalize_action(action: str, page_url: str) -> str | None:
    raw = str(action or "").strip()
    page = str(page_url or "/").strip() or "/"
    if not raw:
        parsed = urlsplit(page) if "://" in page else None
        path = parsed.path if parsed is not None else page.split("?", 1)[0]
        return path or "/"
    base = (
        page
        if "://" in page
        else f"http://local{page if page.startswith('/') else '/' + page}"
    )
    resolved = urlsplit(urljoin(base, raw))
    if "://" in page:
        page_parsed = urlsplit(page)
        if resolved.scheme in {"http", "https"} and (
            resolved.netloc.lower() != page_parsed.netloc.lower()
        ):
            return None
    path = resolved.path or "/"
    if len(path) > 500 or any(segment == ".." for segment in path.split("/")):
        return None
    return path


class _UploadFormParser(HTMLParser):
    def __init__(self, page_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.forms: list[dict[str, Any]] = []
        self.current: dict[str, Any] | None = None
        self.orphan_file_fields: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {str(key).lower(): (value or "") for key, value in attrs}
        lowered = tag.lower()
        if lowered == "form":
            action = _normalize_action(values.get("action", ""), self.page_url)
            if action is None:
                self.current = {"skip": True}
                return
            self.current = {
                "action": action,
                "method": str(values.get("method") or "").strip().upper(),
                "enctype": str(values.get("enctype") or "").strip().lower(),
                "file_fields": [],
                "fields": [],
                "source": "html-form",
            }
            return
        if lowered != "input":
            return
        input_type = str(values.get("type") or "text").strip().lower()
        name = str(values.get("name") or "").strip()
        if not name:
            return
        if input_type == "file":
            entry = {
                "name": name,
                "accept": str(values.get("accept") or "").strip(),
                "multiple": "multiple" in values,
                "required": "required" in values,
            }
            if isinstance(self.current, dict) and not self.current.get("skip"):
                if len(self.current["file_fields"]) < 20:
                    self.current["file_fields"].append(entry)
            elif self.current is None:
                if len(self.orphan_file_fields) < 20:
                    self.orphan_file_fields.append(entry)
        elif isinstance(self.current, dict) and not self.current.get("skip"):
            if len(self.current["fields"]) < 50:
                self.current["fields"].append(
                    {"name": name, "type": input_type}
                )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() != "form" or self.current is None:
            return
        if not self.current.get("skip"):
            finalized = _finalize_form(
                self.current,
                self.current["file_fields"],
                self.current["fields"],
                str(self.current.get("source") or "html-form"),
            )
            if finalized is not None:
                self.forms.append(finalized)
        self.current = None

    def finish(self) -> list[dict[str, Any]]:
        if self.orphan_file_fields:
            orphan = _finalize_form(
                {
                    "action": _normalize_action("", self.page_url) or "/",
                    "method": "POST",
                    "enctype": "multipart/form-data",
                },
                self.orphan_file_fields,
                [],
                "html-input",
            )
            if orphan is not None:
                self.forms.append(orphan)
        return self.forms


def _finalize_form(
    form: dict[str, Any],
    file_fields: list[dict[str, Any]],
    fields: list[dict[str, Any]],
    source: str,
) -> dict[str, Any] | None:
    enctype = str(form.get("enctype") or "").strip().lower()
    if not file_fields and enctype != "multipart/form-data":
        return None
    method = str(form.get("method") or "").strip().upper()
    if method not in {"GET", "POST", "PUT", "PATCH"}:
        method = "POST" if file_fields else "GET"
    if file_fields and method == "GET":
        method = "POST"
    if not enctype:
        enctype = "multipart/form-data"
    return {
        "action": str(form.get("action") or "/"),
        "method": method,
        "enctype": enctype,
        "file_fields": file_fields[:20],
        "fields": fields[:50],
        "source": source,
    }


def extract_js_upload_forms(
    script: str,
    *,
    page_url: str = "/",
) -> list[dict[str, Any]]:
    forms: list[dict[str, Any]] = []
    source = str(script or "")
    for match in _FORM_DATA_RE.finditer(source):
        window = source[
            max(0, match.start() - 500) : min(len(source), match.end() + 1400)
        ]
        names = list(dict.fromkeys(_APPEND_RE.findall(window)))[:20]
        if not names:
            continue
        action = ""
        for candidate in _PATH_RE.findall(window):
            lower = candidate.lower()
            if lower.endswith(_ASSET_SUFFIXES):
                continue
            if any(hint in lower for hint in UPLOAD_PATH_HINTS):
                action = candidate.split("?", 1)[0]
                break
        file_fields: list[dict[str, Any]] = []
        other_fields: list[dict[str, Any]] = []
        for name in names:
            entry = {
                "name": name,
                "accept": "",
                "multiple": False,
                "required": False,
            }
            if any(hint in name.lower() for hint in UPLOAD_FIELD_HINTS):
                file_fields.append(entry)
            else:
                other_fields.append({"name": name, "type": "formdata"})
        if not file_fields and action:
            file_fields.append(
                {
                    "name": names[0],
                    "accept": "",
                    "multiple": False,
                    "required": False,
                }
            )
        if not file_fields:
            continue
        normalized = (
            _normalize_action(action, page_url) if action else ""
        )
        if action and normalized is None:
            continue
        forms.append(
            {
                "action": normalized or "",
                "method": "POST",
                "enctype": "multipart/form-data",
                "file_fields": file_fields,
                "fields": other_fields,
                "source": "javascript",
            }
        )
    return forms


def extract_upload_forms(
    html: str,
    *,
    page_url: str = "/",
) -> list[dict[str, Any]]:
    parser = _UploadFormParser(page_url)
    parser.feed(str(html or ""))
    forms = parser.finish()
    for match in _INLINE_SCRIPT_RE.finditer(str(html or "")):
        forms.extend(
            extract_js_upload_forms(match.group(1), page_url=page_url)
        )
    return merge_upload_forms(forms)


def merge_upload_forms(
    *sources: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    index: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
    for source in sources:
        for form in source or []:
            if not isinstance(form, dict):
                continue
            action = str(form.get("action") or "").strip()
            method = str(form.get("method") or "POST").strip().upper()
            enctype = str(form.get("enctype") or "multipart/form-data").strip().lower()
            file_fields = [
                dict(item)
                for item in (form.get("file_fields") or [])
                if isinstance(item, dict) and str(item.get("name") or "").strip()
            ]
            fields = [
                dict(item)
                for item in (form.get("fields") or [])
                if isinstance(item, dict) and str(item.get("name") or "").strip()
            ]
            if not file_fields and enctype != "multipart/form-data":
                continue
            key = (
                method,
                action,
                tuple(sorted(str(item.get("name") or "") for item in file_fields)),
            )
            existing = index.get(key)
            if existing is not None:
                names = {
                    str(item.get("name") or "")
                    for item in existing["file_fields"]
                }
                for item in file_fields:
                    name = str(item.get("name") or "")
                    if name not in names:
                        existing["file_fields"].append(item)
                        names.add(name)
                existing_names = {
                    str(item.get("name") or "") for item in existing["fields"]
                }
                for item in fields:
                    name = str(item.get("name") or "")
                    if name not in existing_names:
                        existing["fields"].append(item)
                        existing_names.add(name)
                continue
            entry = {
                "action": action,
                "method": method,
                "enctype": enctype or "multipart/form-data",
                "file_fields": file_fields[:20],
                "fields": fields[:50],
                "source": str(form.get("source") or "html-form"),
            }
            index[key] = entry
            merged.append(entry)
            if len(merged) >= 80:
                return merged
    return merged
