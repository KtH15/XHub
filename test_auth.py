import os
import tempfile

os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="xhub-auth-test-")
os.environ["COOKIE_SECURE"] = "false"
os.environ["OTP_PEPPER"] = "test-only-pepper-with-enough-entropy-123456789"

import app as xhub

HEADERS = {"X-XHub-Request": "1"}


def client():
    xhub.app.config.update(TESTING=True)
    db = xhub.DB(); db.execute("DELETE FROM auth_attempts"); db.commit(); db.close()
    return xhub.app.test_client()


def test_registration_requires_email_and_sends_ten_digit_code(monkeypatch):
    sent = {}
    def fake_send(email, username, code):
        sent.update(email=email, username=username, code=code)
    monkeypatch.setattr(xhub, "send_verification_email", fake_send)
    c = client()
    bad = c.post("/api/register", json={"username": "artist01", "email": "bad", "password": "a-long-password-123"}, headers=HEADERS)
    assert bad.status_code == 400
    response = c.post("/api/register", json={"username": "artist01", "email": "artist@example.com", "password": "a-long-password-123"}, headers=HEADERS)
    assert response.status_code == 202
    assert response.json["verification_required"] is True
    assert sent["email"] == "artist@example.com"
    assert sent["username"] == "artist01"
    assert len(sent["code"]) == 10 and sent["code"].isdigit()
    assert c.get("/api/me").json["username"] is None
    verified = c.post("/api/verify-email", json={"username": "artist01", "code": sent["code"]}, headers=HEADERS)
    assert verified.status_code == 200
    assert verified.json["username"] == "artist01"
    assert c.get("/api/me").json["username"] == "artist01"


def test_wrong_code_limited_and_single_use(monkeypatch):
    sent = {}
    monkeypatch.setattr(xhub, "send_verification_email", lambda email, username, code: sent.update(code=code))
    c = client()
    c.post("/api/register", json={"username": "animator", "email": "a@example.com", "password": "a-long-password-123"}, headers=HEADERS)
    wrong = c.post("/api/verify-email", json={"username": "animator", "code": "0000000000" if sent["code"] != "0000000000" else "0000000001"}, headers=HEADERS)
    assert wrong.status_code == 400
    good = c.post("/api/verify-email", json={"username": "animator", "code": sent["code"]}, headers=HEADERS)
    assert good.status_code == 200
    again = c.post("/api/verify-email", json={"username": "animator", "code": sent["code"]}, headers=HEADERS)
    assert again.status_code == 400


def test_login_accepts_verified_email(monkeypatch):
    sent = {}
    monkeypatch.setattr(xhub, "send_verification_email", lambda email, username, code: sent.update(code=code))
    c = client()
    c.post("/api/register", json={"username": "emailuser", "email": "login@example.com", "password": "a-long-password-123"}, headers=HEADERS)
    c.post("/api/verify-email", json={"username": "emailuser", "code": sent["code"]}, headers=HEADERS)
    c.post("/api/logout", headers=HEADERS)
    login = c.post("/api/login", json={"username": "login@example.com", "password": "a-long-password-123"}, headers=HEADERS)
    assert login.status_code == 200
    assert login.json["username"] == "emailuser"
