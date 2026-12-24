import { useEffect, useMemo, useState } from "react";
import { Loader2, Search } from "lucide-react";
import { api, ApiError } from "../api";
import { Modal } from "./Modal";
import type { TrafficBodyView, TrafficExchange } from "../types";

interface TrafficViewerProps {
  exchangeId: string;
  onClose: () => void;
}

function headerText(headers: Record<string, string> | undefined): string {
  return Object.entries(headers ?? {})
    .map(([name, value]) => `${name}: ${value}`)
    .join("\n");
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function prettyBody(raw: string, contentType: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return raw;
  if (contentType && !contentType.toLowerCase().includes("json")) return raw;
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return raw;
  }
}

function HighlightedText({ text, term }: { text: string; term: string }) {
  const needle = term.trim();
  if (!needle) return <>{text}</>;
  const parts = text.split(new RegExp(`(${escapeRegExp(needle)})`, "gi"));
  return (
    <>
      {parts.map((part, index) =>
        part.toLowerCase() === needle.toLowerCase() ? (
          <mark className="traffic-hit" key={index}>
            {part}
          </mark>
        ) : (
          <span key={index}>{part}</span>
        ),
      )}
    </>
  );
}

function matchCount(text: string, term: string): number {
  const needle = term.trim();
  if (!needle || !text) return 0;
  const matches = text.match(new RegExp(escapeRegExp(needle), "gi"));
  return matches ? matches.length : 0;
}

export function TrafficViewer({ exchangeId, onClose }: TrafficViewerProps) {
  const [exchange, setExchange] = useState<TrafficExchange | null>(null);
  const [body, setBody] = useState<TrafficBodyView | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError("");
    void Promise.all([
      api<TrafficExchange>(`/api/traffic/${exchangeId}`),
      api<TrafficBodyView>(`/api/traffic/${exchangeId}/body`),
    ])
      .then(([record, view]) => {
        if (!active) return;
        setExchange(record);
        setBody(view);
      })
      .catch((caught) => {
        if (active) {
          setError(
            caught instanceof ApiError ? caught.message : "流量包加载失败",
          );
        }
      })
      .then(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [exchangeId]);

  const requestText = useMemo(() => {
    if (!exchange) return "";
    const head = `${exchange.method} ${exchange.url}`;
    const headers = headerText(exchange.request_headers);
    const payload = prettyBody(
      exchange.request_body ?? "",
      exchange.request_headers?.["content-type"] ?? "",
    );
    return [head, headers, payload].filter((part) => part).join("\n\n");
  }, [exchange]);

  const responseText = useMemo(() => {
    if (!exchange || !body) return "";
    const head = `HTTP ${exchange.response_status} ${body.content_type || exchange.content_type || ""}`.trim();
    const headers = headerText(exchange.response_headers);
    const payload = body.binary
      ? `<二进制响应 ${body.size} 字节，未在查看器中解码>`
      : prettyBody(body.text, body.content_type);
    return [head, headers, payload].filter((part) => part).join("\n\n");
  }, [exchange, body]);

  const hits = matchCount(requestText, search) + matchCount(responseText, search);

  return (
    <Modal title="流量包" eyebrow={exchangeId} onClose={onClose} wide>
      {loading && (
        <div className="traffic-viewer-loading">
          <Loader2 size={16} className="spin" />
          正在读取完整请求与响应…
        </div>
      )}
      {error && <div className="form-error">{error}</div>}
      {exchange && body && (
        <>
          <div className="traffic-meta">
            <span>{exchange.tool_id}</span>
            <span>{exchange.host}</span>
            <span>{exchange.response_status}</span>
            <span>{body.size} 字节</span>
            <span>{exchange.duration_ms} ms</span>
            {exchange.response_truncated && <span className="traffic-warn">响应已截断</span>}
            {body.truncated && !exchange.response_truncated && (
              <span className="traffic-warn">查看器截断</span>
            )}
          </div>
          <label className="traffic-search">
            <Search size={13} />
            <input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="搜索请求与响应（高亮匹配）"
              spellCheck={false}
            />
            <small>{search.trim() ? `${hits} 处匹配` : ""}</small>
          </label>
          <div className="traffic-columns">
            <section className="traffic-pane">
              <header>
                <strong>请求 Request</strong>
                <code>{exchange.method}</code>
              </header>
              {exchange.request_body ? null : (
                <p className="traffic-note">该记录未保存请求体。</p>
              )}
              <pre className="traffic-payload">
                <HighlightedText text={requestText} term={search} />
              </pre>
            </section>
            <section className="traffic-pane">
              <header>
                <strong>响应 Response</strong>
                <code>{exchange.response_status}</code>
              </header>
              <pre className="traffic-payload">
                <HighlightedText text={responseText} term={search} />
              </pre>
            </section>
          </div>
        </>
      )}
    </Modal>
  );
}
