import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { ApiError } from "../api";
import { useI18n } from "../i18n";
import type { Organization } from "../types";
import { Modal } from "./Modal";

interface OrgModalProps {
  organization: Organization | null;
  onClose: () => void;
  onSave: (payload: {
    name: string;
    authorization_ref: string;
    scopes: string[];
  }) => Promise<void>;
}

export function OrgModal({ organization, onClose, onSave }: OrgModalProps) {
  const { t } = useI18n();
  const [name, setName] = useState(organization?.name ?? "");
  const [authRef, setAuthRef] = useState(organization?.authorization_ref ?? "");
  const [scopes, setScopes] = useState(organization?.scopes.join("\n") ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    const parsedScopes = scopes
      .split("\n")
      .map((scope) => scope.trim())
      .filter(Boolean);
    if (!name.trim() || !authRef.trim() || parsedScopes.length === 0) {
      setError(
        t(
          "请完整填写单位名称、授权依据和至少一个目标范围。",
          "Please fill in the organization name, authorization reference, and at least one scope.",
        ),
      );
      return;
    }
    setSaving(true);
    try {
      await onSave({
        name: name.trim(),
        authorization_ref: authRef.trim(),
        scopes: parsedScopes,
      });
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : t("保存失败，请检查服务日志。", "Failed to save. Check server logs."),
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      title={organization ? t("编辑授权单位", "Edit Organization") : t("新建授权单位", "New Organization")}
      eyebrow="TARGET AUTHORIZATION"
      onClose={onClose}
    >
      <form className="form-stack" onSubmit={submit}>
        <div className="callout callout-gold">
          <ShieldCheck size={18} />
          <p>
            {t(
              "授权范围会在每次任务启动时重新校验，并随任务保存快照。只填写你有权测试的目标。",
              "Authorization scopes are re-verified on every task launch and snapshotted. Only include targets you are authorized to test.",
            )}
          </p>
        </div>

        <label className="field">
          <span>{t("单位 / 项目组名称", "Organization / Project Name")}</span>
          <input
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder={t("例如：电商业务测试环境", "e.g. Staging E-Commerce Environment")}
            autoFocus
          />
        </label>

        <label className="field">
          <span>{t("书面授权依据", "Written Authorization Ref")}</span>
          <input
            value={authRef}
            onChange={(event) => setAuthRef(event.target.value)}
            placeholder={t("授权单编号、责任人邮件或内部审批记录", "Ticket ID, approval email, or internal sign-off")}
          />
        </label>

        <label className="field">
          <span>{t("授权目标范围", "Authorized Target Scopes")}</span>
          <textarea
            rows={5}
            value={scopes}
            onChange={(event) => setScopes(event.target.value)}
            placeholder={"https://staging.example.com\n*.test.example.com\n10.20.30.5\n10.20.30.0/24"}
          />
          <small>
            {t(
              "每行一个 URL、域名、通配域名、IP、/32 或 CIDR。裸 IP 与 /32 表示该主机全部 TCP 端口授权；HTTP 探测仍只打入口端口与扫描识别出的 Web 端口。路径 URL 只授权该前缀。",
              "One URL, domain, wildcard domain, IP, /32, or CIDR per line. A bare IP or /32 authorizes all TCP ports on that host; HTTP probes still only target the entry port and discovered Web ports. Path-scoped URLs only authorize that prefix.",
            )}
          </small>
        </label>

        {organization && (
          <div className="workspace-preview">
            <span>{t("专用工作目录", "Dedicated Workspace")}</span>
            <code>{organization.workspace_path}</code>
          </div>
        )}
        {error && <div className="form-error">{error}</div>}
        <div className="modal-actions">
          <button className="btn btn-ghost" type="button" onClick={onClose}>
            {t("取消", "Cancel")}
          </button>
          <button className="btn btn-gold" type="submit" disabled={saving}>
            {saving
              ? t("正在保存…", "Saving…")
              : organization
                ? t("保存授权变更", "Save Changes")
                : t("创建并启用", "Create & Enable")}
          </button>
        </div>
      </form>
    </Modal>
  );
}
