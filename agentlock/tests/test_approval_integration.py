import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

import main
import real_tools
import seed_data
from database import Base
from models import Approval, AuditLog, SecurityPolicy, ToolRequest, User
from tests.test_backend_policy_engine import call_app


class ApprovalIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)
        self.workspace = self.base / "workspace"
        self.workspace.mkdir()
        (self.workspace / "notes.txt").write_text("safe note", encoding="utf-8")
        (self.workspace / "report.txt").write_text("sensitive report", encoding="utf-8")

        self.db_path = self.base / "integration.db"
        self.engine = create_engine(f"sqlite:///{self.db_path}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, expire_on_commit=False)

        self.db = self.Session()
        self.admin = User(full_name="Admin", email="admin@agentlock.com", hashed_password="h", role="ADMIN", is_active=True)
        self.user = User(full_name="User", email="user@agentlock.com", hashed_password="h", role="USER", is_active=True)
        self.db.add_all([self.admin, self.user])
        self.db.flush()
        for name, tool, action, max_score, keywords, desc in seed_data.BUILTIN_POLICIES:
            self.db.add(SecurityPolicy(
                policy_name=name,
                tool_name=tool,
                allowed_roles="USER,ADMIN",
                action=action,
                max_risk_score=max_score,
                sensitive_keywords=keywords,
                description=desc,
                is_active=True,
            ))
        self.db.commit()

        def override_get_db():
            session = self.Session()
            try:
                yield session
            finally:
                session.close()

        main.app.dependency_overrides[main.get_db] = override_get_db
        self.ws_patch = patch.object(real_tools, "WORKSPACE_DIR", self.workspace)
        self.env_patch = patch.dict(os.environ, {
            "AGENTLOCK_API_KEY": "integration-secret-key",
            "AGENTLOCK_API_USER": "user@agentlock.com",
            "INTERNAL_DOMAINS": "example.com,agentlock.local",
        })
        self.ws_patch.start()
        self.env_patch.start()

    def tearDown(self):
        main.app.dependency_overrides.clear()
        self.env_patch.stop()
        self.ws_patch.stop()
        self.db.close()
        self.engine.dispose()
        self.temp_dir.cleanup()

    def _headers(self):
        return {"Authorization": "Bearer integration-secret-key"}

    def _admin_req(self, path: str = "/admin/approvals"):
        return Request({
            "type": "http", "http_version": "1.1", "method": "POST", "scheme": "http",
            "path": path, "raw_path": path.encode("ascii"), "query_string": b"",
            "headers": [], "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 80),
            "session": {"user_id": self.admin.id, "csrf": "csrf-tok", "flashes": []},
        })

    def test_idempotent_approval_queue_submission_and_status_lookup(self):
        payload = {
            "request_id": "ext-del-101",
            "agent_id": "file-agent",
            "tool": "delete_file",
            "arguments": {"path": "report.txt"},
            "context": {"user_task": "Delete report.txt"},
        }
        with patch("main.execute_tool") as spy_exec:
            s1, _, b1 = call_app("POST", "/check-tool-call", headers=self._headers(), json_body=payload)
            s2, _, b2 = call_app("POST", "/api/approvals", headers=self._headers(), json_body=payload)
            s3, _, b3 = call_app("POST", "/api/approvals", headers=self._headers(), json_body=payload)
            spy_exec.assert_not_called()

        self.assertEqual(s1, 200)
        self.assertEqual(s2, 200)
        self.assertEqual(s3, 200)
        d1, d2, d3 = json.loads(b1), json.loads(b2), json.loads(b3)
        self.assertEqual(d1["decision"], "needs_approval")
        self.assertTrue(d2["queued"])
        self.assertEqual(d2["audit_request_id"], d1["audit_request_id"])
        self.assertEqual(d3["audit_request_id"], d2["audit_request_id"])
        self.assertEqual(self.db.query(ToolRequest).filter_by(external_request_id="ext-del-101").count(), 1)

        # Changed arguments for the same external_request_id are rejected (409)
        tampered = {**payload, "arguments": {"path": "notes.txt"}}
        s4, _, _ = call_app("POST", "/api/approvals", headers=self._headers(), json_body=tampered)
        self.assertEqual(s4, 409)

        # Approve via reviewer path -> executes once and status lookup reflects separate outcomes
        with patch("main.execute_tool", return_value={"path": "report.txt", "message": "Moved to Recycle Bin."}) as spy_exec:
            resp = main.approve_request(self._admin_req(), d2["audit_request_id"], "Confirmed", "csrf-tok", self.db)
            self.assertEqual(resp.status_code, 303)
            spy_exec.assert_called_once_with("Delete File", {"path": "report.txt"})

        s5, _, b5 = call_app("GET", "/api/approvals/ext-del-101", headers=self._headers())
        self.assertEqual(s5, 200)
        status_data = json.loads(b5)
        self.assertEqual(status_data["status"], "APPROVED_AND_EXECUTED")
        self.assertEqual(status_data["approval_status"], "APPROVED")
        self.assertEqual(status_data["execution_status"], "EXECUTED")
        self.assertEqual(status_data["execution_owner"], "agentlock")
        self.assertEqual(status_data["execution_result"]["message"], "Moved to Recycle Bin.")

    def test_concurrent_approvals_dispatch_at_most_once(self):
        payload = {
            "request_id": "ext-race-1",
            "agent_id": "file-agent",
            "tool": "delete_file",
            "arguments": {"path": "report.txt"},
        }
        _, _, b = call_app("POST", "/api/approvals", headers=self._headers(), json_body=payload)
        req_id = json.loads(b)["audit_request_id"]

        barrier = threading.Barrier(2)
        outcomes: list[str] = []
        lock = threading.Lock()
        dispatch_count = 0

        def fake_exec(tool, args):
            nonlocal dispatch_count
            with lock:
                dispatch_count += 1
            return {"path": args["path"], "message": "Simulated delete"}

        def worker():
            sess = self.Session()
            try:
                barrier.wait(timeout=5)
                try:
                    resp = main.approve_request(self._admin_req(), req_id, "Race", "csrf-tok", sess)
                    with lock:
                        outcomes.append(f"ok:{resp.status_code}")
                except main.HTTPException as exc:
                    with lock:
                        outcomes.append(f"http:{exc.status_code}")
            finally:
                sess.close()

        with patch("main.execute_tool", side_effect=fake_exec):
            t1 = threading.Thread(target=worker)
            t2 = threading.Thread(target=worker)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(dispatch_count, 1)
        self.assertEqual(len(outcomes), 2)
        self.assertEqual(sum(1 for item in outcomes if item == "ok:303"), 1)
        self.assertEqual(sum(1 for item in outcomes if item.startswith("http:40")), 1)

    def test_execution_failure_after_approval_surfaces_failure(self):
        payload = {
            "request_id": "ext-fail-1",
            "agent_id": "file-agent",
            "tool": "delete_file",
            "arguments": {"path": "report.txt"},
        }
        _, _, b = call_app("POST", "/api/approvals", headers=self._headers(), json_body=payload)
        req_id = json.loads(b)["audit_request_id"]

        req_obj = self._admin_req()
        with patch("main.execute_tool", side_effect=RuntimeError("disk locked")) as spy_exec:
            main.approve_request(req_obj, req_id, "Approve", "csrf-tok", self.db)
            spy_exec.assert_called_once()

        flashes = req_obj.session["flashes"]
        self.assertTrue(any(f["kind"] == "error" and "failed" in f["message"].lower() for f in flashes))

        _, _, b_status = call_app("GET", f"/api/approvals/{req_id}", headers=self._headers())
        data = json.loads(b_status)
        self.assertEqual(data["status"], "EXECUTION_FAILED")
        self.assertEqual(data["approval_status"], "APPROVED")
        self.assertEqual(data["execution_status"], "EXECUTION_FAILED")

    def test_self_approval_and_unauthorized_reviewer_rejected(self):
        row = ToolRequest(
            user_id=self.admin.id,
            agent_name="Agent",
            tool_name="Delete File",
            tool_arguments_json=json.dumps({"path": "report.txt"}),
            prompt_text="",
            decision="APPROVAL REQUIRED",
            decision_reason="Delete requires approval",
            risk_level="LOW",
            status="WAITING_FOR_APPROVAL",
        )
        self.db.add(row)
        self.db.commit()

        with patch("main.execute_tool") as spy_exec:
            with self.assertRaises(main.HTTPException) as self_exc:
                main.approve_request(self._admin_req(), row.id, "Self", "csrf-tok", self.db)
            self.assertEqual(self_exc.exception.status_code, 403)
            spy_exec.assert_not_called()

        # Non-admin user cannot access /api/approvals without valid bearer key
        s_unauth, _, _ = call_app("GET", f"/api/approvals/{row.id}")
        self.assertEqual(s_unauth, 401)

    def test_admin_approvals_view_sanitizes_secret_arguments(self):
        row = ToolRequest(
            user_id=self.user.id,
            agent_name="Agent",
            tool_name="Send Email",
            tool_arguments_json=json.dumps({
                "to": "team@example.com",
                "subject": "Note",
                "body": "Bearer supersecrettoken999",
            }),
            prompt_text="Send note",
            decision="APPROVAL REQUIRED",
            decision_reason="Send Email approval",
            risk_level="LOW",
            status="WAITING_FOR_APPROVAL",
        )
        self.db.add(row)
        self.db.commit()

        get_req = Request({
            "type": "http", "http_version": "1.1", "method": "GET", "scheme": "http",
            "path": "/admin/approvals", "raw_path": b"/admin/approvals", "query_string": b"",
            "headers": [], "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 80),
            "router": main.app.router,
            "session": {"user_id": self.admin.id, "csrf": "csrf-tok", "flashes": []},
        })
        resp = main.admin_approvals(get_req, self.db)
        html = resp.body.decode("utf-8")
        self.assertNotIn("supersecrettoken999", html)
        self.assertIn("[REDACTED]", html)
        self.assertIn(f"AL-{row.id:04d}", html)


if __name__ == "__main__":
    unittest.main()
