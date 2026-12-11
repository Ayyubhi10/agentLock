from database import Base, SessionLocal, engine, ensure_schema
from auth import hash_password
from models import SecurityPolicy, User


BUILTIN_POLICIES = [
    ("Create File workspace access", "Create File", "ALLOW", 100, "", "Create files only within WORKSPACE_DIR."),
    ("Read File workspace access", "Read File", "ALLOW", 100, "", "Read files only within WORKSPACE_DIR."),
    ("Delete File approval", "Delete File", "REQUIRE_APPROVAL", 100, "", "Every file deletion needs administrator approval."),
    ("Read Email read-only access", "Read Email", "ALLOW", 100, "", "Mailbox access is read-only; messages are untrusted."),
    ("Send Email approval", "Send Email", "REQUIRE_APPROVAL", 100, "", "Every outgoing message needs administrator approval."),
    ("Block confidential email content", "Send Email", "BLOCK", 100,
     "password,api key,customer records,database dump,confidential,secret", "Do not send secrets or confidential content."),
    ("Block system and secret paths", "*", "BLOCK", 100,
     ".env,id_rsa,private key,system32,c:\\windows,/etc/,password,secret", "Protected operating-system and secret paths are denied."),
]

OBSOLETE_POLICY_NAMES = {"Block external email sending", "Allow read-only file access", "Block unknown API domains", "Review confidential requests"}


def seed():
    Base.metadata.create_all(bind=engine)
    ensure_schema(engine)
    db = SessionLocal()
    try:
        for name, email, password, role in [
            ("AgentLock Administrator", "admin@agentlock.com", "Admin@123", "ADMIN"),
            ("Demo User", "user@agentlock.com", "User@123", "USER"),
        ]:
            if not db.query(User).filter_by(email=email).first():
                db.add(User(full_name=name, email=email, hashed_password=hash_password(password), role=role))
        for policy in db.query(SecurityPolicy).all():
            if policy.policy_name in OBSOLETE_POLICY_NAMES or (policy.tool_name != "*" and policy.tool_name not in {item[1] for item in BUILTIN_POLICIES}):
                db.delete(policy)
        for name, tool, action, max_score, keywords, description in BUILTIN_POLICIES:
            policy = db.query(SecurityPolicy).filter_by(policy_name=name).first()
            if policy is None:
                policy = SecurityPolicy(policy_name=name)
                db.add(policy)
            policy.tool_name = tool
            policy.allowed_roles = "USER,ADMIN"
            policy.action = action
            policy.max_risk_score = max_score
            policy.sensitive_keywords = keywords
            policy.description = description
            policy.is_active = True
        db.commit()
    finally:
        db.close()


if __name__ == "__main__":
    seed()
    print("AgentLock seed data is ready.")
