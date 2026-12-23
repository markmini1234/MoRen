import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { ApiError } from "../api";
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
      setError("请完整填写单位名称、授权依据和至少一个目标范围。");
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
      setError(caught instanceof ApiError ? caught.message : "保存失败，请检查服务日志。");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      title={organization ? "编辑授权单位" : "新建授权单位"}
      eyebrow="TARGET AUTHORIZATION"
      onClose={onClose}
    >
      <form className="form-stack" onSubmit={submit}>
        <div className="callout callout-gold">
          <ShieldCheck size={18} />
          <p>授权范围会在每次任务启动时重新校验，并随任务保存快照。只填写你有权测试的目标。</p>
        </div>

        <label className="field">
          <span>单位 / 项目组名称</span>
          <input
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="例如：电商业务测试环境"
            autoFocus
          />
        </label>

        <label className="field">
          <span>书面授权依据</span>
          <input
            value={authRef}
            onChange={(event) => setAuthRef(event.target.value)}
            placeholder="授权单编号、责任人邮件或内部审批记录"
          />
        </label>

        <label className="field">
          <span>授权目标范围</span>
          <textarea
            rows={5}
            value={scopes}
            onChange={(event) => setScopes(event.target.value)}
            placeholder={"https://staging.example.com\n*.test.example.com\n10.20.30.0/24"}
          />
          <small>
            每行一个入口、域名、通配域名或 CIDR；URL 带路径时仅授权该路径前缀，通配域名不包含根域。
          </small>
        </label>

        {organization && (
          <div className="workspace-preview">
            <span>专用工作目录</span>
            <code>{organization.workspace_path}</code>
          </div>
        )}
        {error && <div className="form-error">{error}</div>}
        <div className="modal-actions">
          <button className="btn btn-ghost" type="button" onClick={onClose}>
            取消
          </button>
          <button className="btn btn-gold" type="submit" disabled={saving}>
            {saving ? "正在保存…" : organization ? "保存授权变更" : "创建并启用"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
