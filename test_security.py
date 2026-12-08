import os
import tempfile

# Use an isolated database for the test process.
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="xhub-test-")
os.environ["COOKIE_SECURE"] = "false"

import app as xhub


def client():
    xhub.app.config.update(TESTING=True)
    db = xhub.DB(); db.execute("DELETE FROM auth_attempts"); db.commit(); db.close()
    return xhub.app.test_client()


def test_health_and_security_headers():
    c = client()
    r = c.get("/healthz")
    assert r.status_code == 200
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_mutations_require_custom_header():
    c = client()
    r = c.post("/api/register", json={"username": "safeuser", "password": "a-very-long-password"})
    assert r.status_code == 403


def test_registration_password_policy():
    headers = {"X-XHub-Request": "1"}
    weak = client().post("/api/register", json={"username": "safeuser", "email": "safe@example.com", "password": "short"}, headers=headers)
    assert weak.status_code == 400


def test_path_normalization_rejects_traversal():
    assert xhub.clean_path("frames/001.png") == "frames/001.png"
    assert xhub.clean_path("../secret.txt") is None
    assert xhub.clean_path("/etc/passwd") is None
    assert xhub.clean_path(r"C:\\Windows\\system.ini") is None
    assert xhub.clean_path("frames/\x00bad.png") is None


def test_new_session_expires_and_me_requires_new_token():
    c = client()
    headers = {"X-XHub-Request": "1"}
    from werkzeug.security import generate_password_hash
    db = xhub.DB()
    db.insert("INSERT INTO users(username,email,pw,created,verified_at) VALUES(?,?,?,?,?)", ("sessionuser", "session@example.com", generate_password_hash("another-long-password"), __import__("time").time(), __import__("time").time()))
    db.commit(); db.close()
    login = c.post("/api/login", json={"username": "sessionuser", "password": "another-long-password"}, headers=headers)
    assert login.status_code == 200
    assert c.get("/api/me").json["username"] == "sessionuser"
    db = xhub.DB()
    expiry = db.execute("SELECT expires FROM sessions").fetchone()["expires"]
    db.close()
    assert 6 * 24 * 60 * 60 < expiry - __import__("time").time() <= 7 * 24 * 60 * 60


def test_cross_site_mutations_are_rejected():
    c = client()
    headers = {"X-XHub-Request": "1", "Origin": "https://attacker.example", "Sec-Fetch-Site": "cross-site"}
    r = c.post("/api/register", json={"username": "crosssite", "password": "a-very-long-password"}, headers=headers)
    assert r.status_code == 403


def test_frontend_is_external_and_script_policy_is_strict():
    c = client()
    r = c.get("/")
    assert r.status_code == 200
    assert b'/static/app.js' in r.data
    assert b'<script>' not in r.data
    csp = r.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp
    assert "script-src 'self' 'unsafe-inline'" not in csp


def test_private_blob_is_not_cacheable_and_requires_access():
    import io
    c = client()
    headers = {"X-XHub-Request": "1"}
    from werkzeug.security import generate_password_hash
    db = xhub.DB()
    uid = db.insert("INSERT INTO users(username,email,pw,created,verified_at) VALUES(?,?,?,?,?)", ("privateuser", "private@example.com", generate_password_hash("a-very-long-password"), __import__("time").time(), __import__("time").time()))
    db.commit(); db.close()
    login = c.post("/api/login", json={"username": "privateuser", "password": "a-very-long-password"}, headers=headers)
    assert login.status_code == 200
    created = c.post("/api/repos", json={"name": "private-repo", "private": True}, headers=headers)
    assert created.status_code == 200
    committed = c.post(
        "/api/repos/privateuser/private-repo/commit",
        data={"message": "initial", "paths": "secret.txt", "files": (io.BytesIO(b"private bytes"), "secret.txt")},
        headers=headers,
        content_type="multipart/form-data",
    )
    assert committed.status_code == 200
    repo = c.get("/api/repos/privateuser/private-repo")
    blob_id = repo.json["files"][0]["blob"]
    allowed = c.get("/api/blob/" + blob_id)
    assert allowed.status_code == 200
    assert allowed.headers["Cache-Control"] == "private, no-store"
    c.post("/api/logout", headers=headers)
    denied = c.get("/api/blob/" + blob_id)
    assert denied.status_code == 404
