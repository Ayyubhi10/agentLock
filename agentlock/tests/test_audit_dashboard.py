import csv
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

import main
import real_tools
import seed_data
from audit_logger import log_event
from database import Base
from models import Approval, AuditLog, SecurityPolicy, ToolRequest, User
from tests.test_backend_policy_engine import call_app


class AuditDashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)
        self.workspace = self.base / "workspace"
        self.workspace.mkdir()
        (self.workspace / "notes.txt").write_text("safe note", encoding="utf-8")
        (self.workspace / "report.txt").write_text("report data", encoding="utf-8")

        self.db_path = self.base / "audit_dash.db"
        self.engine = create_engine(f"sqlite:///{self.db_path}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, expire_on_commit=False)

        self.db = self.Session()
        self.admin = User(full_name="Admin User", email="admin@agentlock.com", hashed_password="h", role="ADMIN", is_active=True)
        self.user = User(full_name="Demo User", email="user@agentlock.com", hashed_password="h", role="USER", is_active=True)
        self.other = User(full_name="Other User", email="other@agentlock.com", hashed_password="h", role="USER", is_active=True)
        self.db.add_all([self.admin, self.user, self.other])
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
            "AGENTLOCK_API_KEY": "dash-test-key",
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

    def _req(self, user_id: int, path: str = "/admin"):
        return Request({
            "type": "http", "http_version": "1.1", "method": "GET", "scheme": "http",
            "path": path, "raw_path": path.encode("ascii"), "query_string": b"",
            "headers": [], "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 80),
            "router": main.app.router,
            "session": {"user_id": user_id, "csrf": "csrf-tok", "flashes": []},
        })

    def _headers(self):
        return {"Authorization": "Bearer dash-test-key"}

    def test_audit_search_correlates_internal_and_external_ids_and_csv_agrees(self):
        # 1. Decision-only ALLOW
        call_app("POST", "/check-tool-call", headers=self._headers(), json_body={
            "request_id": "ext-allow-uuid-1",
            "agent_id": "file-agent",
            "tool": "read_file",
            "arguments": {"path": "notes.txt"},
            "context": {"user_task": "Read notes.txt"},
        })
        # 2. Sensitive delete queued & approved
        _, _, b_del = call_app("POST", "/api/approvals", headers=self._headers(), json_body={
            "request_id": "ext-del-uuid-2",
            "agent_id": "file-agent",
            "tool": "delete_file",
            "arguments": {"path": "report.txt"},
            "context": {"user_task": "Delete report.txt"},
        })
        del_id = json.loads(b_del)["audit_request_id"]
        with patch("main.execute_tool", return_value={"path": "report.txt", "message": "Simulated delete"}):
            main.approve_request(self._req(self.admin.id, f"/admin/approvals/{del_id}/approve"), del_id, "Verified", "csrf-tok", self.db)

        # Search by external correlation ID finds both queue submission + review + execution
        audit_resp = main.audit_page(self._req(self.admin.id, "/admin/audit"), q="ext-del-uuid-2", db=self.db)
        audit_html = audit_resp.body.decode("utf-8")
        self.assertIn(f"AL-{del_id:04d}", audit_html)
        self.assertIn("ext-del-uuid-2", audit_html)
        self.assertIn("APPROVAL_QUEUE_SUBMITTED", audit_html)
        self.assertIn("APPROVAL_REVIEWED", audit_html)
        self.assertIn("TOOL_EXECUTION", audit_html)

        # Search by internal AL-XXXX reference
        al_resp = main.audit_page(self._req(self.admin.id, "/admin/audit"), q=f"AL-{del_id:04d}", db=self.db)
        self.assertIn("APPROVAL_REVIEWED", al_resp.body.decode("utf-8"))

        # Filter by decision=APPROVED works (previously broken)
        approved_resp = main.audit_page(self._req(self.admin.id, "/admin/audit"), decision="APPROVED", db=self.db)
        self.assertIn("TOOL_EXECUTION", approved_resp.body.decode("utf-8"))
        self.assertNotIn("ext-allow-uuid-1", approved_resp.body.decode("utf-8"))

        # CSV export matches filtered dashboard records
        csv_resp = main.export_audit(self._req(self.admin.id, "/admin/audit.csv"), q="ext-del-uuid-2", db=self.db)
        import asyncio
        async def _read_stream(r):
            chunks = []
            async for chunk in r.body_iterator:
                chunks.append(chunk.encode("utf-8") if isinstance(chunk, str) else chunk)
            return b"".join(chunks).decode("utf-8")
        csv_text = asyncio.run(_read_stream(csv_resp))
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual({r["event_type"] for r in rows}, {"APPROVAL_QUEUE_SUBMITTED", "APPROVAL_REVIEWED", "TOOL_EXECUTION"})
        self.assertTrue(all(r["external_request_id"] == "ext-del-uuid-2" for r in rows))
        self.assertTrue(all(r["reviewer_decision"] == "Approved" for r in rows))
        self.assertTrue(all(r["execution_status"] == "Executed" for r in rows))

        # Empty user_id="" from HTML filter form / CSV link must succeed (HTTP 200, not 422)
        audit_form_resp = main.audit_page(self._req(self.admin.id, "/admin/audit"), user_id="", q=f"AL-{del_id:04d}", db=self.db)
        self.assertEqual(audit_form_resp.status_code, 200)
        csv_form_resp = main.export_audit(self._req(self.admin.id, "/admin/audit.csv"), user_id="", q=f"AL-{del_id:04d}", db=self.db)
        self.assertEqual(csv_form_resp.status_code, 200)

    def test_dashboard_metrics_unique_and_decision_only_vs_executed_distinguished(self):
        # Submit 1 decision-only allow + 1 queued approval (with multiple audit events)
        _, _, b1 = call_app("POST", "/check-tool-call", headers=self._headers(), json_body={
            "request_id": "ext-only-1", "agent_id": "file-agent", "tool": "read_file", "arguments": {"path": "notes.txt"},
        })
        allow_id = json.loads(b1)["audit_request_id"]
        _, _, b2 = call_app("POST", "/check-tool-call", headers=self._headers(), json_body={
            "request_id": "ext-pend-2", "agent_id": "file-agent", "tool": "delete_file", "arguments": {"path": "report.txt"},
        })
        pend_id = json.loads(b2)["audit_request_id"]
        # Confirm queue (adds second AuditLog row for same ToolRequest)
        call_app("POST", "/api/approvals", headers=self._headers(), json_body={
            "request_id": "ext-pend-2", "agent_id": "file-agent", "tool": "delete_file", "arguments": {"path": "report.txt"},
        })

        # Dashboard total unique requests == 2 (not 3 audit logs!) and Pending Approvals card is clickable
        dash_before = main.admin_dashboard(self._req(self.admin.id, "/admin"), db=self.db).body.decode("utf-8")
        self.assertIn("Pending Approvals", dash_before)
        self.assertIn('href="/admin/approvals"', dash_before)
        self.assertIn(f"AL-{pend_id:04d}", dash_before)
        self.assertIn("Waiting for approval", dash_before)
        # Check unique request count in context via direct DB sanity + rendered card
        self.assertEqual(self.db.query(ToolRequest).count(), 2)
        self.assertGreaterEqual(self.db.query(AuditLog).count(), 3)

        # Overview search accepts both AL-XXXX and AgentLab correlation IDs, and shows clear empty message
        dash_ext = main.admin_dashboard(self._req(self.admin.id, "/admin"), q="ext-pend-2", db=self.db).body.decode("utf-8")
        self.assertIn(f"AL-{pend_id:04d}", dash_ext)
        self.assertNotIn(f"AL-{allow_id:04d}", dash_ext)
        dash_none = main.admin_dashboard(self._req(self.admin.id, "/admin"), q="no-such-id-999", db=self.db).body.decode("utf-8")
        self.assertIn("No matching requests", dash_none)

        # Detail page distinguishes decision-only ALLOW from AgentLock execution and shows 3 distinct fields
        detail_allow = main.request_detail(self._req(self.admin.id, f"/requests/{allow_id}"), allow_id, db=self.db).body.decode("utf-8")
        self.assertIn("decision-only check", detail_allow.lower())
        self.assertIn("Policy decision", detail_allow)
        self.assertIn("Reviewer decision", detail_allow)
        self.assertIn("Execution outcome", detail_allow)

        # Approve pend_id -> refresh dashboard shows Executed and approvals page shows Recently reviewed
        with patch("main.execute_tool", return_value={"path": "report.txt", "message": "Done"}):
            main.approve_request(self._req(self.admin.id, f"/admin/approvals/{pend_id}/approve"), pend_id, "OK", "csrf-tok", self.db)
        dash_after = main.admin_dashboard(self._req(self.admin.id, "/admin"), db=self.db).body.decode("utf-8")
        self.assertIn("Executed", dash_after)
        approvals_after = main.admin_approvals(self._req(self.admin.id, "/admin/approvals"), db=self.db).body.decode("utf-8")
        self.assertIn("Recently reviewed", approvals_after)
        self.assertIn(f"AL-{pend_id:04d}", approvals_after)
        detail_exec = main.request_detail(self._req(self.admin.id, f"/requests/{pend_id}"), pend_id, db=self.db).body.decode("utf-8")
        self.assertIn("Approved by reviewer", detail_exec)
        self.assertIn("APPROVAL_REVIEWED", detail_exec)
        self.assertIn("TOOL_EXECUTION", detail_exec)

    def test_legacy_records_redaction_and_authorization_enforced(self):
        # Legacy record: no external_request_id, plain-text event_details, and synthetic secret in arguments
        legacy = ToolRequest(
            user_id=self.user.id,
            agent_name="Legacy Agent",
            tool_name="Send Email",
            tool_arguments_json=json.dumps({"to": "a@example.net", "subject": "Hi", "body": "password=SyntheticSecretValue123"}),
            prompt_text="Send Bearer SyntheticBearerToken999",
            risk_score=70,
            risk_level="HIGH",
            decision="BLOCKED",
            decision_reason="Blocked secret",
            matched_policies="[]",
            detected_patterns='["password"]',
            status="BLOCKED",
            external_request_id=None,
            request_hash=None,
        )
        self.db.add(legacy)
        self.db.flush()
        log_event(self.db, "LEGACY_EVENT", "Plain text log without JSON for password=SyntheticSecretValue123", self.user.id, legacy.id)
        self.db.commit()

        # Render /requests, /requests/{id}, /admin/audit, and /admin/audit.csv without exposing secrets
        req_list_html = main.my_requests(self._req(self.user.id, "/requests"), db=self.db).body.decode("utf-8")
        self.assertNotIn("SyntheticSecretValue123", req_list_html)

        detail_html = main.request_detail(self._req(self.user.id, f"/requests/{legacy.id}"), legacy.id, db=self.db).body.decode("utf-8")
        self.assertNotIn("SyntheticSecretValue123", detail_html)
        self.assertNotIn("SyntheticBearerToken999", detail_html)
        self.assertIn("[REDACTED]", detail_html)

        audit_html = main.audit_page(self._req(self.admin.id, "/admin/audit"), db=self.db).body.decode("utf-8")
        self.assertNotIn("SyntheticSecretValue123", audit_html)

        # Authorization checks: non-admin denied admin audit & CSV; other user denied /requests/{id}
        for fn, path in [(main.admin_dashboard, "/admin"), (main.audit_page, "/admin/audit"), (main.export_audit, "/admin/audit.csv")]:
            with self.assertRaises(main.HTTPException) as exc:
                fn(self._req(self.user.id, path), db=self.db)
            self.assertEqual(exc.exception.status_code, 403)

        with self.assertRaises(main.HTTPException) as exc_other:
            main.request_detail(self._req(self.other.id, f"/requests/{legacy.id}"), legacy.id, db=self.db)
        self.assertEqual(exc_other.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
