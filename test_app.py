# Run with:  python -m pytest -v
# Each new concept has two tests: defence OFF (attack works), ON (blocked).
import os
import re

from cryptography.fernet import Fernet

# Test keys. They are set BEFORE app is imported.
if not os.environ.get("SECRET_KEY"):
    os.environ["SECRET_KEY"] = "test-only-key"
os.environ["DATA_KEY"] = Fernet.generate_key().decode()
os.environ["DEMO_PASSWORD"] = "Test-Passw0rd"

from app import app, limiter, run_sql   # noqa: E402
from init_db import init_db             # noqa: E402

app.config["DB_PATH"] = "test.db"
HTTPS = "https://localhost"             # the session cookie needs HTTPS
PASSWORD = "Test-Passw0rd"


def new_client(csrf=False, rate_limit=False, headers=True):
    """A fresh database and a client, with the defences we choose."""
    init_db("test.db")
    app.config["WTF_CSRF_ENABLED"] = csrf
    app.config["HEADERS_ENABLED"] = headers
    limiter.enabled = rate_limit
    if rate_limit:
        limiter.reset()                 # start counting from zero
    return app.test_client()


def login(client, username="alice", password=PASSWORD, **extra):
    data = {"username": username, "password": password, **extra}
    return client.post("/login", data=data, base_url=HTTPS)


def trap_1_exists():
    return len(run_sql("SELECT id FROM traps WHERE id = 1")) == 1


# ---------- New concept 1: CSRF ----------
def test_if_forged_request_works_with_csrf_off():
    client = new_client(csrf=False)
    login(client)
    client.post("/traps/1/delete", base_url=HTTPS)    # no token, like the attacker
    assert not trap_1_exists()


def test_if_forged_request_is_blocked_with_csrf_on():
    client = new_client(csrf=True)
    page = client.get("/login", base_url=HTTPS).get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    response = client.post("/login", base_url=HTTPS,
                           headers={"Referer": HTTPS + "/login"},   # HTTPS rule
                           data={"username": "alice", "password": PASSWORD,
                                 "csrf_token": token})
    assert response.status_code == 302                # real form works
    assert client.post("/traps/1/delete", base_url=HTTPS).status_code == 400
    assert trap_1_exists()


# ---------- New concept 2: rate limiting ----------
def test_if_guessing_works_with_rate_limit_off():
    client = new_client(rate_limit=False)
    for n in range(9):
        login(client, password="wrong" + str(n))
    assert login(client).status_code == 302           # 10th guess gets in


def test_if_guessing_is_blocked_with_rate_limit_on():
    client = new_client(rate_limit=True)
    for n in range(5):
        assert login(client, password="wrong" + str(n)).status_code == 200
    assert login(client).status_code == 429           # even the right password


# ---------- New concept 3: security headers ----------
def test_if_page_can_be_framed_with_headers_off():
    response = new_client(headers=False).get("/login")
    assert "X-Frame-Options" not in response.headers


def test_if_framing_is_forbidden_with_headers_on():
    response = new_client(headers=True).get("/login")
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


# ---------- Controls from the course ----------
def test_if_password_is_hashed_and_note_is_encrypted():
    new_client()
    user = run_sql("SELECT password_hash FROM users")[0]
    trap = run_sql("SELECT note_encrypted FROM traps")[0]
    assert PASSWORD not in user["password_hash"]
    assert b"shared drive" not in trap["note_encrypted"]


def test_if_user_does_not_see_others_traps():
    client = new_client()
    login(client, "bob")
    assert client.get("/traps/1", base_url=HTTPS).status_code == 403
    assert client.post("/traps/1/delete", base_url=HTTPS).status_code == 403
    assert trap_1_exists()


def test_if_logout_ends_the_session():
    client = new_client()
    login(client)
    assert client.get("/traps", base_url=HTTPS).status_code == 200
    client.post("/logout", base_url=HTTPS)
    assert client.get("/traps", base_url=HTTPS).status_code == 302


def test_if_sql_injection_login_fails():
    response = login(new_client(), "alice' --", "anything")
    assert b"Wrong username or password" in response.data


def test_if_wrong_input_is_rejected():
    client = new_client()
    login(client)
    client.post("/traps", data={"name": "<script>", "note": "x"}, base_url=HTTPS)
    assert len(run_sql("SELECT id FROM traps")) == 2  # still only alice's and bob's


def test_if_intruder_script_is_shown_as_text():
    client = new_client()
    key = run_sql("SELECT secret_key FROM traps WHERE id = 1")[0]["secret_key"]
    client.get("/t/" + key, headers={"User-Agent": "<script>alert(1)</script>"})
    login(client)
    page = client.get("/traps/1", base_url=HTTPS).data
    assert b"<script>alert(1)" not in page
    assert b"&lt;script&gt;" in page


def test_if_there_is_one_error_page_and_debug_is_off():
    response = new_client().get("/nothing")
    assert response.status_code == 404
    assert b"Error 404" in response.data
    assert app.debug is False


def test_if_session_cookie_is_secure():
    cookie = login(new_client()).headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Lax" in cookie
