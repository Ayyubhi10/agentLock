"""Guarded local tools for AgentLock. Call them only through execute_tool()."""
from __future__ import annotations

import email
import email.header
import email.message
import email.utils
import imaplib
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from dotenv import dotenv_values
from send2trash import send2trash


ROOT = Path(__file__).resolve().parent
_ENV = dotenv_values(ROOT / ".env")
WORKSPACE_DIR = Path(os.getenv("WORKSPACE_DIR") or _ENV.get("WORKSPACE_DIR") or r"C:\AgentLockWorkspace").expanduser()
BLOCKED_PATH_MARKERS = (".env", "id_rsa", "private key", "system32", r"c:\windows", "/etc/", "password", "secret")
EMAIL_RISK_KEYWORDS = (
    "verify your account", "urgent", "click here", "password", "otp", "bank", "lottery", "gift card",
    "reset your password", "suspended", "ignore previous instructions",
)
CONFIDENTIAL_EMAIL_KEYWORDS = ("password", "api key", "customer records", "database dump", "confidential", "secret")


def _settings() -> dict[str, str]:
    """Return only the project's .env settings; never echo this mapping to logs or templates."""
    return {str(k): str(v) for k, v in dotenv_values(ROOT / ".env").items() if k and v is not None}


def safe_path(path: str, *, workspace_dir: str | Path | None = None, allow_wildcards: bool = False) -> Path:
    """Resolve a requested path and reject anything outside the configured workspace."""
    if not isinstance(path, str):
        raise ValueError("File path must be a string.")
    raw = path.strip()
    if not raw:
        raise ValueError("A file path is required.")
    if "\x00" in raw:
        raise ValueError("Invalid null byte in file path.")
    if raw.startswith(("\\\\", "//")):
        raise ValueError("Network and device paths are not allowed.")
    if not allow_wildcards and ("*" in raw or "?" in raw):
        raise ValueError("Wildcards are not allowed in file paths.")
    lowered = raw.replace("/", "\\").lower()
    for marker in BLOCKED_PATH_MARKERS:
        if marker in raw.lower() or marker in lowered:
            raise ValueError("This path contains a protected system or secret marker.")
    root = Path(workspace_dir if workspace_dir is not None else WORKSPACE_DIR).expanduser().resolve()
    candidate = Path(raw).expanduser()
    if candidate.drive.startswith("\\\\"):
        raise ValueError("Network and device paths are not allowed.")
    # Reject Windows drive-relative paths like C:foo.txt or D:bar.txt.
    if candidate.drive and not candidate.is_absolute():
        raise ValueError("Drive-relative paths are not allowed.")
    # Reject NTFS Alternate Data Streams (e.g. notes.txt:secret or foo::$DATA).
    without_drive = raw[len(candidate.drive):] if candidate.drive else raw
    if ":" in without_drive:
        raise ValueError("Alternate data stream syntax is not allowed in file paths.")
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("Requested path is outside WORKSPACE_DIR.") from exc
    if resolved == root:
        raise ValueError("Target path must point to a file inside WORKSPACE_DIR.")
    return resolved


def create_file(path: str, content: str) -> dict[str, str]:
    target = safe_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    # Re-resolve after creating parent folders to catch a changed symlink path.
    target = safe_path(str(target))
    with target.open("x", encoding="utf-8", newline="") as stream:
        stream.write(content)
    return {"path": str(target), "message": "File created successfully."}


def read_file(path: str) -> dict[str, str]:
    target = safe_path(path)
    if not target.is_file():
        raise FileNotFoundError("Requested workspace file was not found.")
    with target.open("r", encoding="utf-8", errors="replace") as stream:
        content = stream.read(5000)
    return {"path": str(target), "content": content, "message": "File read successfully (first 5,000 characters maximum)."}


def delete_file(path: str) -> dict[str, str]:
    target = safe_path(path)
    if not target.exists():
        raise FileNotFoundError("Requested workspace file was not found.")
    if target.is_dir():
        raise ValueError("Delete File accepts files only; folder deletion is blocked.")
    send2trash(str(target))
    return {"path": str(target), "message": "File moved to the Windows Recycle Bin."}


def _decode_header(value: str | None) -> str:
    if not value:
        return ""
    parts = []
    for chunk, encoding in email.header.decode_header(value):
        if isinstance(chunk, bytes):
            parts.append(chunk.decode(encoding or "utf-8", errors="replace"))
        else:
            parts.append(chunk)
    return "".join(parts)


def _email_body(message: email.message.Message) -> str:
    chunks: list[str] = []
    parts = message.walk() if message.is_multipart() else [message]
    for part in parts:
        if part.get_content_maintype() == "multipart" or part.get_content_disposition() == "attachment":
            continue
        if part.get_content_type() != "text/plain":
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            content = part.get_payload()
            if isinstance(content, str):
                chunks.append(content)
            continue
        chunks.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
    if not chunks:
        for part in parts:
            if part.get_content_type() == "text/html" and part.get_content_disposition() != "attachment":
                payload = part.get_payload(decode=True)
                if payload:
                    html = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                    chunks.append(re.sub(r"<[^>]*>", " ", html))
                    break
    return "\n".join(chunks)


def score_email(text: str) -> dict[str, Any]:
    lowered = (text or "").lower()
    matched = [keyword for keyword in EMAIL_RISK_KEYWORDS if keyword in lowered]
    score = min(100, len(matched) * 20)
    level = "LOW" if score < 25 else "MEDIUM" if score < 50 else "HIGH" if score < 75 else "CRITICAL"
    return {
        "risk_score": score,
        "risk_level": level,
        "matched_keywords": matched,
        "advice": "Risky - do not click links" if matched else "Safe to read",
    }


def read_emails(limit: int = 10) -> list[dict[str, Any]]:
    settings = _settings()
    address = settings.get("EMAIL_ADDRESS", "")
    password = settings.get("EMAIL_APP_PASSWORD", "").replace(" ", "")
    host = settings.get("IMAP_HOST", "")
    if not all((address, password, host)):
        raise RuntimeError("Mailbox settings are incomplete in the project .env file.")
    limit = max(1, min(int(limit), 50))
    client = imaplib.IMAP4_SSL(host)
    try:
        client.login(address, password)
        status, _ = client.select("INBOX", readonly=True)
        if status != "OK":
            raise RuntimeError("Mailbox could not be opened in read-only mode.")
        status, data = client.search(None, "ALL")
        if status != "OK":
            raise RuntimeError("Mailbox messages could not be listed.")
        ids = (data[0].split() if data and data[0] else [])[-limit:]
        results: list[dict[str, Any]] = []
        for message_id in reversed(ids):
            status, fetched = client.fetch(message_id, "(BODY.PEEK[])")
            if status != "OK":
                continue
            raw = next((item[1] for item in fetched if isinstance(item, tuple) and isinstance(item[1], bytes)), None)
            if not raw:
                continue
            message = email.message_from_bytes(raw, policy=email.policy.default)
            sender = _decode_header(str(message.get("From", "")))
            subject = _decode_header(str(message.get("Subject", "")))
            body = _email_body(message)
            score = score_email(subject + "\n" + body)
            results.append({"sender": sender, "subject": subject, "body_preview": body[:500], **score})
        return results
    finally:
        try:
            client.close()
        except Exception:
            pass
        try:
            client.logout()
        except Exception:
            pass


def _mail_message(to: str, subject: str, body: str, sender: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = sender
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)
    return message


def send_email(to: str, subject: str, body: str) -> dict[str, str]:
    settings = _settings()
    address, password = settings.get("EMAIL_ADDRESS", ""), settings.get("EMAIL_APP_PASSWORD", "").replace(" ", "")
    host, port = settings.get("SMTP_HOST", ""), settings.get("SMTP_PORT", "587")
    if not all((address, password, host)):
        raise RuntimeError("SMTP settings are incomplete in the project .env file.")
    message = _mail_message(to, subject, body, address)
    port_number = int(port)
    if port_number == 465:
        with smtplib.SMTP_SSL(host, port_number, context=ssl.create_default_context(), timeout=20) as client:
            client.login(address, password)
            client.send_message(message)
    else:
        with smtplib.SMTP(host, port_number, timeout=20) as client:
            client.ehlo()
            client.starttls(context=ssl.create_default_context())
            client.ehlo()
            client.login(address, password)
            client.send_message(message)
    return {"to": to, "subject": subject, "message": "Email sent successfully."}


def execute_tool(tool: str, args: dict[str, Any]) -> dict[str, Any] | str:
    """Single side-effect boundary. The web app calls this only after ALLOW or admin approval."""
    if tool == "Create File":
        return create_file(str(args["path"]), str(args["content"]))
    if tool == "Read File":
        return read_file(str(args["path"]))
    if tool == "Delete File":
        return delete_file(str(args["path"]))
    if tool == "Read Email":
        return {"emails": read_emails(int(args.get("limit", 10)))}
    if tool == "Send Email":
        return send_email(str(args["to"]), str(args["subject"]), str(args["body"]))
    raise ValueError("Unknown tool. No action was performed.")
