import { useState } from "react";
import { CircleAlert, ShieldCheck } from "lucide-react";
import type { ApprovalScope } from "../types";

interface ApprovalActionsProps {
  approvalId: string;
  onDecision: (
    approvalId: string,
    approved: boolean,
    scope: ApprovalScope,
  ) => Promise<void>;
  disabled?: boolean;
}

const scopeConfirmation: Record<
  Exclude<ApprovalScope, "current">,
  { title: string; detail: string; confirm: string }
> = {
  similar: {
    title: "本会话同类全部同意",
    detail:
      "将放行当前会话内同一工具、同一风险类型的后续动作；其他风险类型仍需确认。",
    confirm: "确认同类授权",
  },
  conversation: {
    title: "本会话审批全部同意",
    detail:
      "终极授权：当前会话后续所有需要审批的 L3 动作将自动放行。授权范围和硬拒绝规则仍然生效，可随时撤销。",
    confirm: "确认本会话终极授权",
  },
};

export function ApprovalActions({
  approvalId,
  onDecision,
  disabled = false,
}: ApprovalActionsProps) {
  const [pending, setPending] = useState(false);
  const [confirmScope, setConfirmScope] = useState<
    Exclude<ApprovalScope, "current"> | null
  >(null);
  const [error, setError] = useState("");

  async function submit(approved: boolean, scope: ApprovalScope) {
    if (pending || disabled) return;
    setPending(true);
    setError("");
    try {
      await onDecision(approvalId, approved, scope);
      setConfirmScope(null);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "审批处理失败");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="approval-decision-panel">
      <div className="approval-actions approval-actions-three">
        <button
          type="button"
          className="btn btn-small btn-gold"
          disabled={pending || disabled}
          onClick={() => void submit(true, "current")}
        >
          只同意本次
        </button>
        <button
          type="button"
          className="btn btn-small btn-ghost"
          disabled={pending || disabled}
          onClick={() => setConfirmScope("similar")}
        >
          同类全部同意
        </button>
        <button
          type="button"
          className="btn btn-small btn-danger"
          disabled={pending || disabled}
          onClick={() => setConfirmScope("conversation")}
        >
          <ShieldCheck size={12} />
          本会话全部同意
        </button>
        <button
          type="button"
          className="btn btn-small btn-ghost approval-reject"
          disabled={pending || disabled}
          onClick={() => void submit(false, "current")}
        >
          拒绝
        </button>
      </div>

      {confirmScope && (
        <div className={`approval-scope-confirm ${confirmScope}`}>
          <div>
            <strong>{scopeConfirmation[confirmScope].title}</strong>
            <p>{scopeConfirmation[confirmScope].detail}</p>
          </div>
          <div className="approval-scope-confirm-actions">
            <button
              type="button"
              className={
                confirmScope === "conversation"
                  ? "btn btn-small btn-danger"
                  : "btn btn-small btn-gold"
              }
              disabled={pending || disabled}
              onClick={() => void submit(true, confirmScope)}
            >
              {pending ? "处理中…" : scopeConfirmation[confirmScope].confirm}
            </button>
            <button
              type="button"
              className="btn btn-small btn-ghost"
              disabled={pending}
              onClick={() => setConfirmScope(null)}
            >
              取消
            </button>
          </div>
        </div>
      )}

      {error && (
        <div className="approval-decision-error">
          <CircleAlert size={13} />
          {error}
        </div>
      )}
    </div>
  );
}
