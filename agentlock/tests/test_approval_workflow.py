import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

import main
from database import Base
from models import Approval, AuditLog, ToolRequest, User


class ApprovalWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.engine = create_engine(f"sqlite:///{Path(self.temp_dir.name) / 'approvals.db'}")
        Base.metadata.create_all(self.engine)
        self.db = sessionmaker(bind=self.engine, expire_on_commit=False)()
        self.user = User(full_name="Requester", email="requester@example.com", hashed_password="hashed", role="USER")
        self.admin = User(full_name="Reviewer", email="reviewer@example.com", hashed_password="hashed", role="ADMIN")
        self.db.add_all([self.user, self.admin])
        self.db.flush()
        self.tool_request = ToolRequest(
            user_id=self.user.id,
            agent_name="Test Agent",
            tool_name="Delete File",
            tool_arguments_json=json.dumps({"path": "notes.txt"}),
            prompt_text="Delete notes.txt",
            decision="APPROVAL REQUIRED",
            decision_reason="Delete File requires administrator approval.",
            risk_level="MEDIUM",
            status="WAITING_FOR_APPROVAL",
        )
        self.db.add(self.tool_request)
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()
        self.temp_dir.cleanup()

    def request(self, user_id):
        return Request({
            "type": "http",
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": f"/admin/approvals/{self.tool_request.id}/approve",
            "raw_path": b"/admin/approvals/1/approve",
            "query_string": b"",
            "headers": [],
            "client": ("testclient", 123),
            "server": ("testserver", 80),
            "session": {"user_id": user_id, "csrf": "test-csrf"},
        })

    def test_approval_executes_and_records_admin_audit(self):
        with patch("main.execute_tool", return_value={"path": "notes.txt", "message": "Moved to Recycle Bin."}):
            response = main.approve_request(
                self.request(self.admin.id), self.tool_request.id, "Reviewed", "test-csrf", self.db
            )

        saved = self.db.get(ToolRequest, self.tool_request.id)
        approval = self.db.query(Approval).filter_by(request_id=saved.id).one()
        events = self.db.query(AuditLog).filter_by(request_id=saved.id).all()
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/admin/approvals")
        self.assertEqual(saved.status, "APPROVED_AND_EXECUTED")
        self.assertEqual(saved.decision, "ALLOWED")
        self.assertEqual(saved.admin_remark, "Reviewed")
        self.assertIsNotNone(saved.reviewed_at)
        self.assertEqual(approval.admin_id, self.admin.id)
        self.assertEqual(approval.decision, "APPROVED")
        self.assertEqual(approval.remark, "Reviewed")
        self.assertIn("Moved to Recycle Bin", saved.execution_result)
        self.assertEqual({event.event_type for event in events}, {"TOOL_EXECUTION", "APPROVAL_REVIEWED"})

    def test_approval_rejects_missing_and_non_pending_requests(self):
        with self.assertRaises(HTTPException) as missing:
            main.approve_request(self.request(self.admin.id), 999999, "", "test-csrf", self.db)
        self.assertEqual(missing.exception.status_code, 404)

        self.tool_request.status = "BLOCKED"
        self.db.commit()
        with self.assertRaises(HTTPException) as stale:
            main.approve_request(self.request(self.admin.id), self.tool_request.id, "", "test-csrf", self.db)
        self.assertEqual(stale.exception.status_code, 400)

    def test_reject_route_records_rejection_and_audit(self):
        response = main.reject_request(
            self.request(self.admin.id), self.tool_request.id, "Unsafe", "test-csrf", self.db
        )

        saved = self.db.get(ToolRequest, self.tool_request.id)
        approval = self.db.query(Approval).filter_by(request_id=saved.id).one()
        event = self.db.query(AuditLog).filter_by(request_id=saved.id, event_type="APPROVAL_REVIEWED").one()
        self.assertEqual(response.status_code, 303)
        self.assertEqual(saved.status, "REJECTED_BY_ADMIN")
        self.assertEqual(saved.decision, "BLOCKED")
        self.assertEqual(approval.admin_id, self.admin.id)
        self.assertEqual(approval.decision, "REJECTED")
        self.assertEqual(approval.remark, "Unsafe")
        self.assertIn("REJECTED", event.event_details)

    def test_non_admin_cannot_approve(self):
        with self.assertRaises(HTTPException) as denied:
            main.approve_request(self.request(self.user.id), self.tool_request.id, "", "test-csrf", self.db)
        self.assertEqual(denied.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
