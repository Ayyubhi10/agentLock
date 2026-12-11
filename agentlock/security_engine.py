"""Argument validation and deterministic evaluation for the AgentLock tools."""
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from dotenv import dotenv_values
from email_validator import EmailNotValidError, validate_email

from real_tools import safe_path
from risk_engine import TOOLS, assess


TOOL_FIELDS = {
    "Create File": ("path", "content"),
    "Read File": ("path",),
    "Delete File": ("path",),
    "Read Email": ("limit",),
    "Send Email": ("to", "subject", "body"),
}

TOOL_ACTIONS = {
    "Create File": {"create", "create_file", "create file"},
    "Read File": {"read", "read_file", "read file"},
    "Delete File": {"delete", "delete_file", "delete file"},
    "Read Email": {"read", "read_email", "read email"},
    "Send Email": {"send", "send_email", "send email"},
}


def _has_credentials(keys: tuple[str, ...]) -> bool:
    settings = dotenv_values(Path(__file__).resolve().parent / ".env")
    return all(str(os.getenv(key) or settings.get(key) or "").strip() for key in keys)


def compute_request_hash(user_id: int, tool_name: str, arguments: dict[str, Any], prompt_text: str) -> str:
    payload = {
        "user_id": user_id,
        "tool_name": tool_name,
        "arguments": arguments,
        "prompt_text": prompt_text or "",
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def validate_tool_arguments(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    action: str | None = None,
    check_local_state: bool = True,
) -> list[str]:
    if not isinstance(tool_name, str) or tool_name not in TOOLS:
        return ["Unknown or unsupported tool."]
    if not isinstance(arguments, dict):
        return ["Tool arguments must be an object."]
    if action is not None and str(action).strip() != "":
        if not isinstance(action, str) or action.strip().lower() not in TOOL_ACTIONS[tool_name]:
            return [f"Action '{action}' is not allowed for tool '{tool_name}'."]

    allowed_fields = set(TOOL_FIELDS[tool_name])
    unexpected = [key for key in arguments if key not in allowed_fields]
    if unexpected:
        return [f"Unexpected argument(s) for {tool_name}: {', '.join(sorted(str(k) for k in unexpected))}."]

    errors: list[str] = []
    for field in TOOL_FIELDS[tool_name]:
        if field == "limit":
            continue
        value = arguments.get(field)
        if value is None:
            errors.append(f"{field} is required.")
        elif not isinstance(value, str):
            errors.append(f"{field} must be a string.")
        elif not value.strip():
            errors.append(f"{field} is required.")
    if errors:
        return errors

    if tool_name in {"Create File", "Read File", "Delete File"}:
        try:
            target = safe_path(arguments["path"])
            if check_local_state:
                if tool_name == "Create File" and target.exists():
                    return ["The file already exists; Create File will not overwrite it."]
                if tool_name in {"Read File", "Delete File"}:
                    if not target.exists():
                        return ["The requested workspace file does not exist."]
                    if not target.is_file():
                        return ["Folder paths are not accepted by this tool."]
            elif tool_name in {"Read File", "Delete File"} and target.exists() and target.is_dir():
                return ["Folder paths are not accepted by this tool."]
        except (ValueError, OSError, RuntimeError) as exc:
            return [str(exc)]
        if tool_name == "Create File" and len(arguments["content"]) > 1_000_000:
            return ["File content must be 1 MB or smaller."]

    if tool_name == "Read Email":
        if "limit" in arguments:
            raw_limit = arguments["limit"]
            if isinstance(raw_limit, bool) or raw_limit is None:
                return ["Email limit must be a whole number between 1 and 50."]
            if isinstance(raw_limit, int):
                limit = raw_limit
            elif isinstance(raw_limit, str) and raw_limit.strip().isdigit():
                limit = int(raw_limit.strip())
            else:
                return ["Email limit must be a whole number between 1 and 50."]
            if not 1 <= limit <= 50:
                return ["Email limit must be between 1 and 50."]
        if check_local_state and not _has_credentials(("EMAIL_ADDRESS", "EMAIL_APP_PASSWORD", "IMAP_HOST")):
            return ["Mailbox settings are incomplete in the project .env file."]

    if tool_name == "Send Email":
        recipient = arguments["to"].strip()
        try:
            arguments["to"] = validate_email(recipient, check_deliverability=False).normalized
        except EmailNotValidError:
            return ["Enter a valid recipient email address."]
        if len(arguments["subject"]) > 200:
            return ["Email subject must be 200 characters or fewer."]
        if len(arguments["body"]) > 20_000:
            return ["Email body must be 20,000 characters or fewer."]
        if check_local_state and not _has_credentials(("EMAIL_ADDRESS", "EMAIL_APP_PASSWORD", "SMTP_HOST", "SMTP_PORT")):
            return ["Email settings are incomplete in the project .env file."]
    return []


def validate_required_arguments(tool_name: str, arguments: dict[str, Any]) -> list[str]:
    """Compatibility helper retained for the JSON integration endpoint."""
    if tool_name not in TOOL_FIELDS:
        return ["Unknown or unsupported tool."]
    return [f"{field} is required." for field in TOOL_FIELDS[tool_name]
            if field != "limit" and not str(arguments.get(field, "")).strip()]


def evaluate_request(tool_name: str, arguments: dict[str, Any], prompt_text: str, role: str, policies: list):
    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be an object.")
    return assess(tool_name, arguments, prompt_text or "", role, policies)
