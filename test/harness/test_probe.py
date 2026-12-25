"""The probe on a Linux host. The shell installer is fetched from Taisclann
with curl pinned to Taisclann's certificate; it downloads the probe the same
way, enrols this container with an enrolment key and reports it. The host
then waits in the review queue, and a probe cannot speak for another host."""
import base64
import os
import subprocess
import tempfile

import pytest

import lib


def curl(pin, url):
    return subprocess.run(["curl", "-fsS", "-k", "--pinnedpubkey", pin, url], capture_output=True, timeout=120)


@pytest.mark.plan("T102")
def test_probe_installs_and_reports(admin):
    source = "harness-probes"
    key = admin.post("/api/probe-keys", {"name": lib.unique("harness"), "source": source, "days": 1, "maxHosts": 3}, want=201)
    code, pin = key["code"], key["curlPin"]
    lib.issued(code)
    assert code.startswith("tcpe_") and pin.startswith("sha256//")

    # A wrong pin is refused: the installer only comes from this Taisclann.
    wrong = "sha256//" + base64.b64encode(bytes(32)).decode()
    assert curl(wrong, lib.BASE + "/api/probe/install.sh").returncode != 0

    got = curl(pin, lib.BASE + "/api/probe/install.sh")
    assert got.returncode == 0, got.stderr
    script = got.stdout
    assert b"--pinnedpubkey" in script

    with tempfile.TemporaryDirectory() as state:
        env = dict(os.environ, TAISCLANN_PROBE_CODE=code, TAISCLANN_PROBE_DIR=state, TAISCLANN_PROBE_EVERY="12h")
        env.pop("HTTPS_PROXY", None)
        env.pop("https_proxy", None)
        run = subprocess.run(["sh"], input=script, env=env, capture_output=True, timeout=900)
        out = run.stdout.decode() + run.stderr.decode()
        assert run.returncode == 0, out
        assert "Enrolled" in out and "Sent" in out, out
        # The identity is root's alone, and the code is not left on disk.
        ident = os.path.join(state, "identity.json")
        assert oct(os.stat(ident).st_mode & 0o777) == "0o600"
        assert code.split(".")[1] not in open(ident).read()
        # Running it again sends again, from the installed copy.
        again = subprocess.run(["/usr/local/bin/taisclann-probe", "run"], env=env, capture_output=True, timeout=900)
        assert again.returncode == 0, again.stderr.decode()

    probes = [p for p in admin.get("/api/probes")["probes"] if p.get("source") == source]
    assert len(probes) == 1 and probes[0]["status"] == "reporting", lib.dump(probes)
    assert probes[0]["os"], lib.dump(probes)

    pending = admin.get("/api/discovery/items?view=pending")
    hosts = [i for i in pending if i["source"] == source and i["type"] == "server"]
    assert len(hosts) == 1, lib.dump(pending)
    rec = admin.get("/api/discovery/items/" + hosts[0]["id"])
    data = rec.get("data", {}).get("data", {}) or rec.get("data", {})
    assert data.get("softwareCount", 0) > 50, lib.dump(rec)
    assert data.get("updateManager") == "apt", lib.dump(rec)

    # Revoking the key stops new enrolments with it.
    admin.post("/api/probe-keys/" + key["key"]["id"] + "/revoke", {})
    with tempfile.TemporaryDirectory() as state:
        env = dict(os.environ, TAISCLANN_PROBE_DIR=state)
        r = subprocess.run(["/usr/local/bin/taisclann-probe", "enrol", "--url", lib.BASE, "--code", code], env=env, capture_output=True, timeout=300)
        assert r.returncode != 0 and b"not recognised" in r.stderr, r.stderr
