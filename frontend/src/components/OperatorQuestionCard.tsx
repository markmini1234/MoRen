import { useState } from "react";
import { CircleAlert, MessageCircleQuestion } from "lucide-react";
import type { OperatorQuestion } from "../types";

interface OperatorQuestionCardProps {
  question: OperatorQuestion;
  onAnswer: (questionId: string, answer: string) => Promise<void>;
  disabled?: boolean;
}

export function OperatorQuestionCard({
  question,
  onAnswer,
  disabled = false,
}: OperatorQuestionCardProps) {
  const [answer, setAnswer] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  async function submit(value: string) {
    const cleaned = value.trim();
    if (pending || disabled || cleaned.length < 2) return;
    setPending(true);
    setError("");
    try {
      await onAnswer(question.id, cleaned);
      setAnswer("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "回答提交失败");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="operator-question-card">
      <div className="operator-question-head">
        <span className="operator-question-icon">
          <MessageCircleQuestion size={15} />
        </span>
        <div>
          <strong>主控 Agent 需要你确认</strong>
          <time>{new Date(question.created_at).toLocaleString()}</time>
        </div>
      </div>
      <p className="operator-question-text">{question.question}</p>

      {question.options.length > 0 && (
        <div className="operator-question-options">
          {question.options.map((option) => (
            <button
              key={option}
              type="button"
              className="btn btn-small btn-ghost"
              disabled={pending || disabled}
              onClick={() => void submit(option)}
            >
              {option}
            </button>
          ))}
        </div>
      )}

      <div className="operator-question-input">
        <textarea
          rows={2}
          value={answer}
          onChange={(event) => setAnswer(event.target.value)}
          placeholder="直接回答，回答会作为下一轮规划的最高优先级输入"
          disabled={pending || disabled}
        />
        <button
          type="button"
          className="btn btn-small btn-gold"
          disabled={pending || disabled || answer.trim().length < 2}
          onClick={() => void submit(answer)}
        >
          {pending ? "提交中…" : "回答并继续"}
        </button>
      </div>

      {error && (
        <div className="operator-question-error">
          <CircleAlert size={13} />
          {error}
        </div>
      )}
    </div>
  );
}
