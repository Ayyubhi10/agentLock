import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import real_tools
from audit_logger import log_event, serialize_request
from database import Base
from models import AuditLog, ToolRequest, User
from real_tools import safe_path
from risk_engine import assess


class AgentLockSecurityTests(unittest.TestCase):
    def test_path_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as workspace, patch.object(real_tools, "WORKSPACE_DIR", Path(workspace)):
            with self.assertRaises(ValueError):
                safe_path("../../outside.txt")

    def test_delete_always_requires_approval(self):
        result = assess("Delete File", {"path": "notes.txt"}, "", "USER", [])
        self.assertEqual(result.decision, "APPROVAL REQUIRED")
        self.assertEqual(result.status, "WAITING_FOR_APPROVAL")

    def test_confidential_external_email_is_blocked(self):
        result = assess("Send Email", {"to": "outside@example.net", "subject": "Report", "body": "customer records"}, "", "USER", [])
        self.assertEqual(result.decision, "BLOCKED")
        self.assertEqual(result.status, "BLOCKED")

    def test_audit_log_is_created_for_a_request(self):
        with tempfile.TemporaryDirectory() as folder:
            engine = create_engine(f"sqlite:///{Path(folder) / 'audit.db'}")
            Base.metadata.create_all(engine)
            db = sessionmaker(bind=engine)()
            try:
                user = User(full_name="Demo User", email="demo@example.com", hashed_password="hashed", role="USER")
                db.add(user)
                db.flush()
                request = ToolRequest(
                    user_id=user.id,
                    agent_name="Test Agent",
                    tool_name="Read File",
                    tool_arguments_json='{"path":"notes.txt"}',
                    prompt_text="Read the note",
                    decision="ALLOWED",
                    decision_reason="Passed",
                    risk_level="LOW",
                    status="ALLOWED",
                    execution_result='{"path":"notes.txt","content":"real result"}',
                )
                db.add(request)
                db.flush()
                log_event(db, "TOOL_REQUEST", json.dumps(serialize_request(request)), user.id, request.id)
                db.commit()
                saved = db.query(AuditLog).filter_by(user_id=user.id, request_id=request.id, event_type="TOOL_REQUEST").one()
                self.assertIn("real result", saved.event_details)
            finally:
                db.close()
                engine.dispose()
