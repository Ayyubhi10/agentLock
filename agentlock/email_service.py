"""SMTP configuration, encryption, connection checks, and AgentLock notices."""

import os
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from dotenv import dotenv_values
from email_validator import EmailNotValidError, validate_email
from sqlalchemy.orm import Session, joinedload

from audit_logger import log_event
from models import EmailSettings, ToolRequest


ROOT = Path(__file__).resolve().parent
ENCRYPTION_CHOICES = {"STARTTLS", "SSL/TLS", "NONE"}


class EmailServiceError(RuntimeError):
    """A safe, user-facing SMTP/configuration error with no credential data."""


def _env_value(name: str, default: str = "") -> str:
    value = os.getenv(name)
    if value is not None:
        return value
    return str(dotenv_values(ROOT / ".env").get(name) or default)


def _fernet() -> Fernet:
    key = _env_value("FERNET_KEY").strip()
    if not key:
        raise EmailServiceError("FERNET_KEY is missing from the project .env file.")
    try:
        return Fernet(key.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise EmailServiceError("FERNET_KEY is invalid. Generate a valid Fernet key and update .env.") from None


def _encrypt_password(password: str) -> str:
    if not password:
        return ""
    return _fernet().encrypt(password.encode("utf-8")).decode("ascii")


def _decrypt_password(settings: EmailSettings) -> str:
    if not settings.encrypted_password:
        return ""
    try:
        return _fernet().decrypt(settings.encrypted_password.encode("ascii")).decode("utf-8")
    except InvalidToken:
        raise EmailServiceError("The saved SMTP password cannot be decrypted. Check that FERNET_KEY has not changed.") from None
    except (UnicodeEncodeError, ValueError):
        raise EmailServiceError("The saved SMTP password is invalid. Replace it in Email Settings.") from None


def load_email_settings(db: Session) -> EmailSettings | None:
    return (db.query(EmailSettings)
            .options(joinedload(EmailSettings.updated_by_admin))
            .order_by(EmailSettings.id.asc()).first())


def _validated_data(data: dict) -> dict:
    encryption = str(data.get("encryption", "STARTTLS")).strip().upper()
    if encryption not in ENCRYPTION_CHOICES:
        raise EmailServiceError("Choose STARTTLS, SSL/TLS, or None for SMTP encryption.")
    try:
        port = int(data.get("smtp_port", 587))
    except (TypeError, ValueError):
        raise EmailServiceError("SMTP port must be a whole number from 1 to 65535.") from None
    if not 1 <= port <= 65535:
        raise EmailServiceError("SMTP port must be a whole number from 1 to 65535.")

    from_email = str(data.get("from_email", "")).strip()
    if from_email:
        try:
            from_email = validate_email(from_email, check_deliverability=False).normalized
        except EmailNotValidError:
            raise EmailServiceError("Enter a valid From Email Address.") from None

    host = str(data.get("smtp_host", "")).strip()
    username = str(data.get("smtp_username", "")).strip()
    from_name = str(data.get("from_name", "AgentLock Security")).strip()
    if len(host) > 255 or len(username) > 255 or len(from_name) > 120:
        raise EmailServiceError("SMTP host, username, or From Display Name is too long.")

    notifications_enabled = bool(data.get("notifications_enabled"))
    if notifications_enabled and (not host or not from_email):
        raise EmailServiceError("SMTP Host and From Email Address are required before enabling notifications.")
    return {
        "smtp_host": host,
        "smtp_port": port,
        "encryption": encryption,
        "smtp_username": username,
        "from_email": from_email,
        "from_name": from_name or "AgentLock Security",
        "notifications_enabled": notifications_enabled,
        "notify_admin_on_approval": bool(data.get("notify_admin_on_approval")),
        "notify_user_on_decision": bool(data.get("notify_user_on_decision")),
    }


def save_email_settings(db: Session, admin_id: int, data: dict) -> EmailSettings:
    values = _validated_data(data)
    settings = db.get(EmailSettings, 1)
    raw_password = str(data.get("smtp_password", "") or "").strip()
    if not raw_password and settings is None:
        raw_password = _env_value("SMTP_PASSWORD").strip()
    encrypted_password = _encrypt_password(raw_password) if raw_password else None

    if settings is None:
        settings = EmailSettings(id=1, updated_by=admin_id)
        db.add(settings)
    for key, value in values.items():
        setattr(settings, key, value)
    if encrypted_password is not None:
        settings.encrypted_password = encrypted_password
    settings.updated_by = admin_id
    settings.connection_status = "NOT_CONFIGURED"
    settings.last_tested_at = None
    log_event(db, "EMAIL_SETTINGS_UPDATED", "SMTP email settings updated; password omitted.", admin_id)
    db.commit()
    db.refresh(settings)
    return settings


def _safe_smtp_error(exc: Exception) -> EmailServiceError:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return EmailServiceError("SMTP authentication failed. Check the SMTP username and app password.")
    if isinstance(exc, smtplib.SMTPConnectError):
        return EmailServiceError("Could not connect to the SMTP server. Check the host, port, and encryption setting.")
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return EmailServiceError("The SMTP server disconnected during the request.")
    if isinstance(exc, TimeoutError):
        return EmailServiceError("The SMTP connection timed out. Check the host and port, then try again.")
    if isinstance(exc, ssl.SSLError):
        return EmailServiceError("SMTP TLS/SSL negotiation failed. Check the encryption setting and port.")
    if isinstance(exc, smtplib.SMTPException):
        return EmailServiceError("The SMTP server rejected the request. Check the settings and try again.")
    if isinstance(exc, OSError):
        return EmailServiceError("Could not reach the SMTP server. Check the host, port, and network connection.")
    return EmailServiceError("The SMTP operation failed. Check the settings and try again.")


def _open_smtp(settings: EmailSettings):
    if not settings.smtp_host:
        raise EmailServiceError("SMTP Host is not configured.")
    if not 1 <= int(settings.smtp_port) <= 65535:
        raise EmailServiceError("SMTP port must be a whole number from 1 to 65535.")
    encryption = str(settings.encryption).upper()
    if encryption not in ENCRYPTION_CHOICES:
        raise EmailServiceError("Choose STARTTLS, SSL/TLS, or None for SMTP encryption.")
    if not settings.smtp_username:
        raise EmailServiceError("SMTP Username is required to test or send email.")
    password = _decrypt_password(settings)
    if not password:
        raise EmailServiceError("SMTP Password or App Password is required to test or send email.")
    client = None
    try:
        if encryption == "SSL/TLS":
            client = smtplib.SMTP_SSL(
                settings.smtp_host, int(settings.smtp_port),
                context=ssl.create_default_context(), timeout=15,
            )
        else:
            client = smtplib.SMTP(settings.smtp_host, int(settings.smtp_port), timeout=15)
            client.ehlo()
            if encryption == "STARTTLS":
                client.starttls(context=ssl.create_default_context())
                client.ehlo()
        client.login(settings.smtp_username, password)
        return client
    except EmailServiceError:
        if client is not None:
            try:
                client.quit()
            except Exception:
                pass
        raise
    except (smtplib.SMTPAuthenticationError, smtplib.SMTPConnectError,
            smtplib.SMTPServerDisconnected, TimeoutError, ssl.SSLError,
            smtplib.SMTPException, OSError) as exc:
        if client is not None:
            try:
                client.quit()
            except Exception:
                pass
        raise _safe_smtp_error(exc) from None


def test_smtp_connection(settings: EmailSettings) -> str:
    client = _open_smtp(settings)
    try:
        return "SMTP connection and login succeeded."
    finally:
        try:
            client.quit()
        except Exception:
            pass


def send_email(settings: EmailSettings, to_email: str, subject: str, body: str) -> None:
    if not settings.notifications_enabled:
        raise EmailServiceError("Email notifications are disabled in Email Settings.")
    if not settings.from_email:
        raise EmailServiceError("From Email Address is not configured.")
    try:
        recipient = validate_email(to_email, check_deliverability=False).normalized
    except EmailNotValidError:
        raise EmailServiceError("Enter a valid recipient email address.") from None

    message = EmailMessage()
    message["From"] = formataddr((settings.from_name or "AgentLock Security", settings.from_email))
    message["To"] = recipient
    message["Subject"] = str(subject)[:200]
    message.set_content(str(body)[:20000])
    client = _open_smtp(settings)
    try:
        client.send_message(message)
    except (smtplib.SMTPAuthenticationError, smtplib.SMTPConnectError,
            smtplib.SMTPServerDisconnected, TimeoutError, ssl.SSLError,
            smtplib.SMTPException, OSError) as exc:
        raise _safe_smtp_error(exc) from None
    finally:
        try:
            client.quit()
        except Exception:
            pass


def send_approval_request_email(settings: EmailSettings, tool_request: ToolRequest) -> None:
    admin = settings.updated_by_admin
    if not admin or not admin.email:
        raise EmailServiceError("No admin email address is available for approval notifications.")
    send_email(
        settings,
        admin.email,
        f"AgentLock approval required: request #{tool_request.id}",
        f"Request #{tool_request.id} from {tool_request.user.email} needs administrator review.\n"
        f"Tool: {tool_request.tool_name}\nAgent: {tool_request.agent_name}\n"
        "Sign in to AgentLock to review the request.",
    )


def send_decision_email(settings: EmailSettings, tool_request: ToolRequest) -> None:
    if not tool_request.user or not tool_request.user.email:
        raise EmailServiceError("No requester email address is available for decision notifications.")
    if tool_request.status == "APPROVED_AND_EXECUTED":
        status = "approved"
    elif tool_request.status == "EXECUTION_FAILED":
        status = "approved (execution failed)"
    else:
        status = "rejected"
    send_email(
        settings,
        tool_request.user.email,
        f"AgentLock request #{tool_request.id} {status}",
        f"Your request #{tool_request.id} for {tool_request.tool_name} was {status}.\n"
        f"Status: {tool_request.status.replace('_', ' ')}\n"
        f"Admin remark: {tool_request.admin_remark or 'None'}",
    )
