from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database import Base


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    full_name: Mapped[str] = mapped_column(String(100))
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    hashed_password: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(10), default="USER")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    requests: Mapped[list["ToolRequest"]] = relationship(back_populates="user")


class ToolRequest(Base):
    __tablename__ = "tool_requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    agent_name: Mapped[str] = mapped_column(String(120))
    tool_name: Mapped[str] = mapped_column(String(40))
    tool_arguments_json: Mapped[str] = mapped_column(Text)
    prompt_text: Mapped[str] = mapped_column(Text, default="")
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_level: Mapped[str] = mapped_column(String(12), default="LOW")
    decision: Mapped[str] = mapped_column(String(24))
    decision_reason: Mapped[str] = mapped_column(Text)
    matched_policies: Mapped[str] = mapped_column(Text, default="[]")
    detected_patterns: Mapped[str] = mapped_column(Text, default="[]")
    ml_prediction: Mapped[str] = mapped_column(String(24), default="SAFE")
    ml_confidence: Mapped[int] = mapped_column(Integer, default=50)
    status: Mapped[str] = mapped_column(String(32), index=True)
    admin_remark: Mapped[str] = mapped_column(Text, default="")
    execution_result: Mapped[str] = mapped_column(Text, default="")
    request_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    external_request_id: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    user: Mapped[User] = relationship(back_populates="requests")
    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="request")


class SecurityPolicy(Base):
    __tablename__ = "security_policies"
    id: Mapped[int] = mapped_column(primary_key=True)
    policy_name: Mapped[str] = mapped_column(String(120))
    tool_name: Mapped[str] = mapped_column(String(40), default="*")
    allowed_roles: Mapped[str] = mapped_column(String(80), default="USER,ADMIN")
    action: Mapped[str] = mapped_column(String(24))
    max_risk_score: Mapped[int] = mapped_column(Integer, default=100)
    sensitive_keywords: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    request_id: Mapped[int | None] = mapped_column(ForeignKey("tool_requests.id"), nullable=True, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(40))
    event_details: Mapped[str] = mapped_column(Text)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    request: Mapped[ToolRequest | None] = relationship(back_populates="audit_logs")
    user: Mapped[User | None] = relationship()


class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[int] = mapped_column(primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("tool_requests.id"), index=True)
    admin_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    decision: Mapped[str] = mapped_column(String(20))
    remark: Mapped[str] = mapped_column(Text, default="")
    request_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EmailSettings(Base):
    __tablename__ = "email_settings"
    id: Mapped[int] = mapped_column(primary_key=True)
    smtp_host: Mapped[str] = mapped_column(String(255), default="")
    smtp_port: Mapped[int] = mapped_column(Integer, default=587)
    encryption: Mapped[str] = mapped_column(String(16), default="STARTTLS")
    smtp_username: Mapped[str] = mapped_column(String(255), default="")
    encrypted_password: Mapped[str] = mapped_column(Text, default="")
    from_email: Mapped[str] = mapped_column(String(255), default="")
    from_name: Mapped[str] = mapped_column(String(120), default="AgentLock Security")
    notifications_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    notify_admin_on_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    notify_user_on_decision: Mapped[bool] = mapped_column(Boolean, default=False)
    connection_status: Mapped[str] = mapped_column(String(24), default="NOT_CONFIGURED")
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    updated_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    updated_by_admin: Mapped[User] = relationship()
