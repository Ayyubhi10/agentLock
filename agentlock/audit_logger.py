import json
import re
from typing import Any

from models import AuditLog, ToolRequest


_SECRET_PATTERNS = (
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token|access[_-]?token|auth[_-]?token|private[_-]?key|app[_-]?password)\b(\s*[:=]\s*)([^\s,;'\"\}]+)"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._\-+/=]{6,}"), r"\1 [REDACTED]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{10,}|AKIA[0-9A-Z]{12,})\b"), "[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED PRIVATE KEY]"),
)
_CONFIDENTIAL_TERMS = ("password", "api key", "api_key", "customer records", "database dump", "confidential", "secret")


def redact_secrets(text: str) -> str:
    if not text:
        return ""
    redacted = str(text)
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def sanitize_arguments(tool_name: str, arguments: dict[str, Any], decision: str = "", patterns: list[str] | None = None) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        return {}
    sanitized: dict[str, Any] = {}
    pattern_text = " ".join(str(p).lower() for p in (patterns or []))
    for key, value in arguments.items():
        if isinstance(value, str):
            redacted = redact_secrets(value)
            if key in {"body", "content"} and (
                redacted != value
                or (decision == "BLOCKED" and any(term in value.lower() or term in pattern_text for term in _CONFIDENTIAL_TERMS))
            ):
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = redacted
        else:
            sanitized[key] = value
    return sanitized


def log_event(db, event_type: str, details: str, user_id: int | None = None, request_id: int | None = None):
    db.add(AuditLog(user_id=user_id, request_id=request_id, event_type=event_type, event_details=redact_secrets(details)))


def serialize_request(request: ToolRequest, extra: dict[str, Any] | None = None) -> dict:
    raw_args = json.loads(request.tool_arguments_json) if request.tool_arguments_json else {}
    patterns = json.loads(request.detected_patterns) if request.detected_patterns else []
    payload = {
        "request_id": request.id,
        "timestamp": request.created_at.isoformat() if request.created_at else None,
        "user_id": request.user_id,
        "agent_name": request.agent_name,
        "tool": request.tool_name,
        "arguments": sanitize_arguments(request.tool_name, raw_args, request.decision, patterns),
        "prompt": redact_secrets(request.prompt_text),
        "risk_score": request.risk_score,
        "risk_level": request.risk_level,
        "decision": request.decision,
        "status": request.status,
        "reason": redact_secrets(request.decision_reason),
        "matched_policies": json.loads(request.matched_policies) if request.matched_policies else [],
        "detected_patterns": patterns,
        "ml_prediction": request.ml_prediction,
        "ml_confidence": request.ml_confidence,
        "admin_remark": redact_secrets(request.admin_remark),
        "execution_result": redact_secrets(request.execution_result),
    }
    if extra:
        payload.update(extra)
    return payload
