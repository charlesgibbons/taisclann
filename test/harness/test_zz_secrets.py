"""Secrets never leak (runs last, after the other tests have made users,
tokens and identity providers): not in API answers, exports or the audit
log, and not in the server's or the collector's logs."""
import json
import os
import shutil
import subprocess

import pytest

import lib

DB_KEY = os.environ.get("HARNESS_DB_KEY", "harness-only-database-key-0123456789abcdefghij")
COMPOSE = os.path.join(os.path.dirname(__file__), "..", "docker-compose.test.yml")


def secrets():
    return {"administrator password": lib.ADMIN_PASSWORD, "user password": "harness user passphrase 1",
            "client secret": lib.IDP_CLIENT_SECRET, "database key": DB_KEY, "set-up token": lib.SETUP_TOKEN,
            **{f"API token {i}": t for i, t in enumerate(lib.issued_tokens())}}


def leaks(text):
    return [name for name, value in secrets().items() if value and value in text]


def logs():
    files = [f for f in os.environ.get("HARNESS_LOG_FILES", "").split(os.pathsep) if f]
    if files:
        return "".join(open(f, errors="replace").read() for f in files if os.path.exists(f))
    if shutil.which("docker") and os.path.exists(COMPOSE):
        r = subprocess.run(["docker", "compose", "-f", COMPOSE, "logs", "--no-color", "--no-log-prefix", "taisclann", "collector"],
                           capture_output=True, text=True, timeout=60)
        if r.returncode == 0 and r.stdout:
            return r.stdout
    return None


@pytest.mark.plan("T74")
def test_api_answers_hold_no_secrets(admin):
    lib.issued(admin.post("/api/tokens", {"name": lib.unique("leak-check"), "ownerId": admin.get("/api/auth/me")["id"],
                                                        "scopes": ["inventory:read"], "expiresDays": 1}, want=201)["token"])
    for path in ["/api/identity-providers", "/api/users", "/api/tokens", "/api/audit?limit=1000", "/api/settings", "/api/collectors",
                 "/api/connections", "/api/auth/config", "/api/intel"]:
        text = json.dumps(admin.get(path))
        assert not leaks(text), f"{path} holds {leaks(text)}"
        assert "passwordHash" not in text and "$argon2" not in text and "$2a$" not in text, f"{path} holds a password hash"


@pytest.mark.plan("T74", "T33")
def test_exports_hold_no_secrets(admin):
    for path in ["/api/export/json", "/api/export/graphml", "/api/export/servicenow", "/api/export/csv/application"]:
        text = admin.get(path, raw=True).text
        assert not leaks(text), f"{path} holds {leaks(text)}"
        assert "$argon2" not in text and "oidcSubject" not in text


@pytest.mark.logs
@pytest.mark.plan("T74", "T77")
def test_logs_hold_no_secrets():
    text = logs()
    if text is None:
        if lib.STRICT:
            pytest.fail("no logs to read: set HARNESS_LOG_FILES or run with docker compose")
        pytest.skip("no logs to read: set HARNESS_LOG_FILES or run with docker compose")
    assert text.strip(), "the logs are empty"
    assert not leaks(text), f"the logs hold {leaks(text)}"
    # Logs are structured JSON, one record a line, so they can be shipped and searched.
    lines = [ln for ln in text.splitlines() if ln.startswith("{")]
    assert lines, "no JSON log lines"
    for ln in lines[:500]:
        rec = json.loads(ln)
        assert "time" in rec and "level" in rec and "msg" in rec
