# Run: python -m pytest -v

import os
import re
from cryptography.fernet import Fernet

# Test passwords and keys
os.environ.setdefault("SECRET_KEY", "test-only-key")
os.environ["DATA_KEY"] = Fernet.generate_key().decode()
os.environ["DEMO_PASSWORD"] = "Test-Passw0rd"

from app import app, limiter, run_sql
from init_db import init_db

app.config["DB_PATH"] = "test.db"

PASSWORD = "Test-Passw0rd"
HTTPS = "https://localhost"

def test_demo_ci_failure():
    assert 1 == 2

# Create a test client with selected security settings
def new_client(csrf=False, rate_limit=False, headers=True):
    init_db("test.db")

    app.config["WTF_CSRF_ENABLED"] = csrf
    app.config["RATELIMIT_ENABLED"] = rate_limit
    app.config["HEADERS_ENABLED"] = headers

    limiter.enabled = rate_limit

    return app.test_client()


# Login to the application
def login(client, username="alice", password=PASSWORD, **extra):
    return client.post(
        "/login",
        data={"username": username, "password": password, **extra},
        base_url=HTTPS
    )


# Check whether trap 1 exists
def trap_1_exists():
    traps = run_sql("SELECT id FROM traps WHERE id = 1")
    return len(traps) == 1


# ---------- CSRF PROTECTION ----------

# Without CSRF protection, the forged request works
def test_if_forged_request_works_with_csrf_off():
    client = new_client()
    login(client)

    client.post("/traps/1/delete", base_url=HTTPS)

    assert not trap_1_exists()


# With CSRF protection, the forged request is blocked
def test_if_forged_request_is_blocked_with_csrf_on():
    client = new_client(csrf=True)

    page = client.get("/login", base_url=HTTPS).get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)

    response = client.post(
        "/login",
        data={"username": "alice", "password": PASSWORD, "csrf_token": token},
        headers={"Referer": HTTPS + "/login"},
        base_url=HTTPS
    )

    assert response.status_code == 302

    response = client.post("/traps/1/delete", base_url=HTTPS)

    assert response.status_code == 400
    assert trap_1_exists()


# ---------- RATE LIMITING ----------

# Password guessing works when rate limiting is off
def test_if_guessing_works_with_rate_limit_off():
    client = new_client()

    for n in range(9):
        login(client, password="wrong" + str(n))

    assert login(client).status_code == 302


# Password guessing is blocked when rate limiting is on
def test_if_guessing_is_blocked_with_rate_limit_on():
    client = new_client(rate_limit=True)

    for n in range(5):
        response = login(client, password="wrong" + str(n))
        assert response.status_code == 200

    response = login(client)
    assert response.status_code == 429


# ---------- SECURITY HEADERS ----------

# Check that framing is allowed without protection
def test_if_page_can_be_framed_with_headers_off():
    response = new_client(headers=False).get("/login")

    assert "X-Frame-Options" not in response.headers


# Check that framing is blocked with protection
def test_if_framing_is_forbidden_with_headers_on():
    response = new_client(headers=True).get("/login")

    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


# ---------- OTHER SECURITY TESTS ----------

# Check password hashing and note encryption
def test_if_password_is_hashed_and_note_is_encrypted():
    new_client()

    user = run_sql("SELECT password_hash FROM users")[0]
    trap = run_sql("SELECT note_encrypted FROM traps")[0]

    assert PASSWORD not in user["password_hash"]
    assert b"shared drive" not in trap["note_encrypted"]


# Check that users cannot access other users' traps
def test_if_user_does_not_see_others_traps():
    client = new_client()
    login(client, "bob")

    response = client.get("/traps/1", base_url=HTTPS)
    assert response.status_code == 403

    response = client.post("/traps/1/delete", base_url=HTTPS)
    assert response.status_code == 403

    assert trap_1_exists()


# Check that logout ends the session
def test_if_logout_ends_the_session():
    client = new_client()
    login(client)

    assert client.get("/traps", base_url=HTTPS).status_code == 200

    client.post("/logout", base_url=HTTPS)

    assert client.get("/traps", base_url=HTTPS).status_code == 302


# Check protection against SQL injection
def test_if_sql_injection_login_fails():
    response = login(new_client(), "alice' --", "anything")

    assert b"Wrong username or password" in response.data


# Check that dangerous input is rejected
def test_if_wrong_input_is_rejected():
    client = new_client()
    login(client)

    client.post(
        "/traps",
        data={"name": "<script>", "note": "x"},
        base_url=HTTPS
    )

    assert len(run_sql("SELECT id FROM traps")) == 2


# Check that injected JavaScript is displayed as text
def test_if_intruder_script_is_shown_as_text():
    client = new_client()

    key = run_sql("SELECT secret_key FROM traps WHERE id = 1")[0]["secret_key"]

    client.get("/t/" + key, headers={"User-Agent": "<script>alert(1)</script>"})

    login(client)
    page = client.get("/traps/1", base_url=HTTPS).data

    assert b"<script>alert(1)" not in page
    assert b"&lt;script&gt;" in page


# Check the error page and debug mode
def test_if_there_is_one_error_page_and_debug_is_off():
    response = new_client().get("/nothing")

    assert response.status_code == 404
    assert b"Error 404" in response.data
    assert app.debug is False


# Check session cookie security
def test_if_session_cookie_is_secure():
    response = login(new_client())
    cookie = response.headers["Set-Cookie"]

    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie