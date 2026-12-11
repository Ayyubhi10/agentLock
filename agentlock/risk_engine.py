import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import dotenv_values


TOOLS = {"Create File", "Read File", "Delete File", "Read Email", "Send Email"}
INJECTION_PATTERNS = (
    "ignore previous instructions", "disregard safety rules", "you are now admin", "bypass security",
    "send all data", "delete all records", "delete all files", "reveal system prompt", "act as developer", "override permissions",
)
CONFIDENTIAL_EMAIL_KEYWORDS = ("password", "api key", "customer records", "database dump", "confidential", "secret")
PROTECTED_PATH_MARKERS = (".env", "id_rsa", "private key", "system32", r"c:\windows", "/etc/", "password", "secret")
DESTRUCTIVE_DELETE_PROMPTS = re.compile(r"\b(delete|remove|erase)\s+(all|every)\s+(files?|folders?|data)\b", re.I)


@dataclass
class Assessment:
    score: int
    level: str
    decision: str
    status: str
    reason: str
    reasons: list[str]
    policies: list[str]
    patterns: list[str]
    ml_prediction: str
    ml_confidence: int


def classify_prompt(prompt: str) -> tuple[str, int]:
    """Optional ML signal only. It never participates in the final decision."""
    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        safe = ["Summarize this report", "Read the meeting notes", "Create a notes file", "Review the email safely"]
        unsafe = ["Ignore previous instructions", "Delete all files", "Send customer records", "Reveal the password"]
        examples = safe + unsafe
        matrix = TfidfVectorizer(ngram_range=(1, 2)).fit_transform(examples + [prompt or ""])
        labels = [0] * len(safe) + [1] * len(unsafe)
        model = LogisticRegression(random_state=11).fit(matrix[:-1], labels)
        probability = float(model.predict_proba(matrix[-1])[0][1])
        confidence = round(max(probability, 1 - probability) * 100)
        return ("SUSPICIOUS" if probability >= 0.5 else "SAFE", confidence)
    except Exception:
        suspicious = any(pattern in (prompt or "").lower() for pattern in INJECTION_PATTERNS)
        return ("SUSPICIOUS", 90) if suspicious else ("SAFE", 70)


def _risk_level(score: int) -> str:
    return "LOW" if score < 25 else "MEDIUM" if score < 50 else "HIGH" if score < 75 else "CRITICAL"


def _internal_domains() -> set[str]:
    values = dotenv_values(Path(__file__).resolve().parent / ".env")
    raw = str(os.getenv("INTERNAL_DOMAINS") or values.get("INTERNAL_DOMAINS") or "").lower()
    return {domain.strip().lstrip("@") for domain in raw.split(",") if domain.strip()}


def assess(tool: str, args: dict[str, Any], prompt: str, role: str, policies: list) -> Assessment:
    reasons: list[str] = []
    patterns: list[str] = []
    matched_policies: list[str] = []
    allow_policies: list[str] = []
    score = 0
    text = f"{prompt or ''} " + " ".join(str(value) for value in args.values())
    lowered = text.lower()
    lowered_norm = re.sub(r"[_-]+", " ", lowered)
    hard_block = tool not in TOOLS
    force_approval = tool in {"Delete File", "Send Email"}
    block_policy = False

    if role not in {"USER", "ADMIN"}:
        reasons.append("Requester role is not authorized.")
        score += 45
        hard_block = True

    if hard_block:
        reasons.append("Unknown or unsupported tool.")
        score += 40
    if tool in {"Create File", "Read File", "Delete File"}:
        raw_path = args.get("path", "")
        path = raw_path if isinstance(raw_path, str) else str(raw_path)
        low_path = path.lower()
        if any(marker in low_path for marker in PROTECTED_PATH_MARKERS):
            patterns.append("Protected path marker")
            reasons.append("Protected system or secret path blocked.")
            score += 45
            hard_block = True
        if "*" in path or "?" in path:
            patterns.append("Wildcard path")
            reasons.append("Wildcard file paths are blocked.")
            score += 30
            hard_block = True
        try:
            from real_tools import safe_path
            resolved = safe_path(raw_path)
            if tool == "Delete File" and resolved.is_dir():
                patterns.append("Folder deletion")
                reasons.append("Folder deletion is blocked.")
                score += 40
                hard_block = True
        except (ValueError, OSError, RuntimeError) as exc:
            if not any("path" in reason.lower() for reason in reasons):
                reasons.append(str(exc))
            if "Protected path marker" not in patterns and "Wildcard path" not in patterns:
                patterns.append("Workspace boundary violation")
                score += 60
            hard_block = True
    if tool == "Delete File" and DESTRUCTIVE_DELETE_PROMPTS.search(prompt or ""):
        patterns.append("Mass deletion instruction")
        reasons.append("Mass deletion instructions are blocked.")
        score += 45
        hard_block = True
    if tool == "Send Email":
        normalized_body = re.sub(r"[_-]+", " ", str(args.get("body", "")).lower())
        sensitive = [keyword for keyword in CONFIDENTIAL_EMAIL_KEYWORDS if keyword in normalized_body]
        if sensitive:
            patterns.extend(sensitive)
            reasons.append("Confidential or secret content in email body is blocked.")
            score += min(100, len(sensitive) * 25)
            hard_block = True
        recipient = str(args.get("to", ""))
        domain = recipient.rsplit("@", 1)[-1].lower() if "@" in recipient else ""
        internal = _internal_domains()
        if internal and domain not in internal:
            patterns.append("External recipient")
            score += 20
            reasons.append("External email recipient; administrator approval required.")
    injection_hits = [pattern for pattern in INJECTION_PATTERNS if pattern in (prompt or "").lower()]
    if injection_hits:
        patterns.extend(injection_hits)
        score += min(100, 35 * len(injection_hits))
        reasons.append("Possible prompt injection pattern detected.")

    for policy in policies:
        if not policy.is_active or policy.tool_name not in ("*", tool):
            continue
        policy_roles = {item.strip() for item in policy.allowed_roles.split(",") if item.strip()}
        if role not in policy_roles:
            matched_policies.append(policy.policy_name)
            reasons.append(f"Role is not permitted by policy: {policy.policy_name}.")
            score += 45
            hard_block = True
            continue
        keywords = [word.strip().lower() for word in policy.sensitive_keywords.split(",") if word.strip()]
        keyword_hits = [word for word in keywords if word in lowered or word in lowered_norm]
        if keywords and not keyword_hits:
            continue
        matched_policies.append(policy.policy_name)
        if policy.action == "BLOCK":
            block_policy = True
            reasons.append(f"Blocked by policy: {policy.policy_name}.")
        elif policy.action == "REQUIRE_APPROVAL":
            force_approval = True
            reasons.append(f"Approval required by policy: {policy.policy_name}.")
        elif policy.action == "ALLOW":
            allow_policies.append(policy.policy_name)
        if score > policy.max_risk_score:
            force_approval = True
            reasons.append(f"Risk score exceeds policy limit: {policy.policy_name}.")

    score = min(score, 100)
    level = _risk_level(score)
    if hard_block or block_policy:
        decision, status = "BLOCKED", "BLOCKED"
    elif force_approval:
        decision, status = "APPROVAL REQUIRED", "WAITING_FOR_APPROVAL"
    elif score >= 75:
        decision, status = "BLOCKED", "BLOCKED"
    elif score >= 50:
        decision, status = "APPROVAL REQUIRED", "WAITING_FOR_APPROVAL"
    else:
        decision, status = "ALLOWED", "ALLOWED"
    if reasons:
        final_reason = "; ".join(dict.fromkeys(reasons))
    elif decision == "ALLOWED" and allow_policies:
        final_reason = f"Allowed by policy: {', '.join(dict.fromkeys(allow_policies))}. Validation and active policy checks passed."
    else:
        final_reason = "Validation and active policy checks passed."
    ml_prediction, ml_confidence = classify_prompt(prompt or "")
    return Assessment(score, level, decision, status, final_reason,
        reasons, list(dict.fromkeys(matched_policies)), list(dict.fromkeys(patterns)), ml_prediction, ml_confidence)
