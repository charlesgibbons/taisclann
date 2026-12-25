"""Helpers shared by the harness tests: an API client and the instance details."""
import json
import os
import time
import urllib.parse

import requests
import urllib3

# The instances under test use self-signed certificates on localhost, made
# fresh at each start, so the harness doesn't verify them. Never point the
# harness at a server you care about.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE = os.environ.get("TAISCLANN_URL", "https://localhost:8443").rstrip("/")
SHORT = os.environ.get("TAISCLANN_SHORT_URL", "https://localhost:9443").rstrip("/")
# 127.0.0.1, not localhost: Taisclann sends HSTS, and WebKit applies it to
# localhost on every port, which would turn the mock provider's http:// into
# https://. Browsers don't apply HSTS to IP addresses.
IDP = os.environ.get("IDP_URL", "http://127.0.0.1:8080").rstrip("/")
WIREMOCK = os.environ.get("WIREMOCK_URL", "http://localhost:8081").rstrip("/")
SETUP_TOKEN = os.environ.get("TAISCLANN_SETUP_TOKEN", "harness-setup-token")
ADMIN_EMAIL = "admin@example.org"
ADMIN_PASSWORD = "harness administrator passphrase"
IDP_CLIENT_ID = "taisclann"
IDP_CLIENT_SECRET = "harness-client-secret"
TOKENS_FILE = os.environ.get("HARNESS_TOKENS_FILE", os.path.join(os.path.dirname(__file__), "..", "results", ".issued-tokens"))


def issued(token):
    """Note an API token made during the run, for the leak checks (which may run in a later pytest)."""
    os.makedirs(os.path.dirname(TOKENS_FILE), exist_ok=True)
    with open(TOKENS_FILE, "a") as f:
        f.write(token + "\n")
    return token


def issued_tokens():
    try:
        return [t for t in open(TOKENS_FILE).read().split() if t]
    except FileNotFoundError:
        return []


STRICT = os.environ.get("REQUIRE_ALL", "") == "1"   # in CI: a missing mock fails rather than skips


class Client:
    """A signed-in (or not) API client with its own cookies and CSRF token."""

    def __init__(self, base=BASE):
        self.base = base
        self.s = requests.Session()
        self.s.verify = False
        self.s.trust_env = False   # local addresses: never through a proxy
        self.csrf = ""
        self.token = ""

    def call(self, method, path, body=None, want=200, headers=None, raw=False, **kw):
        h = {"Accept": "application/json"}
        if self.csrf:
            h["X-CSRF-Token"] = self.csrf
        if self.token:
            h["Authorization"] = "Bearer " + self.token
        h.update(headers or {})
        r = self.s.request(method, self.base + path, json=body, headers=h, timeout=30, allow_redirects=False, **kw)
        if want is not None:
            wants = want if isinstance(want, (list, tuple, set)) else [want]
            assert r.status_code in wants, f"{method} {path}: {r.status_code}, wanted {want}: {r.text[:300]}"
        if raw:
            return r
        try:
            return r.json()
        except ValueError:
            return {}

    def get(self, path, **kw):
        return self.call("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.call("POST", path, body if body is not None else {}, **kw)

    def put(self, path, body=None, **kw):
        return self.call("PUT", path, body if body is not None else {}, **kw)

    def delete(self, path, **kw):
        return self.call("DELETE", path, **kw)

    def login(self, email, password, want=200):
        self.s.cookies.clear()
        self.csrf = ""
        r = self.post("/api/auth/login", {"email": email, "password": password}, want=want)
        if want == 200:
            self.csrf = self.get("/api/auth/me")["csrfToken"]
        return r

    def cookies_for_browser(self):
        host = urllib.parse.urlsplit(self.base).hostname
        return [{"name": c.name, "value": c.value, "domain": host, "path": c.path or "/", "secure": True,
                 "httpOnly": True, "sameSite": "Lax"} for c in self.s.cookies]


_plain = requests.Session()
_plain.verify = False
_plain.trust_env = False


def wait_until_up(base, seconds=90):
    end = time.time() + seconds
    last = None
    while time.time() < end:
        try:
            r = _plain.get(base + "/api/health", timeout=5)
            if r.status_code == 200:
                return
            last = r.status_code
        except requests.RequestException as e:
            last = e
        time.sleep(1)
    raise RuntimeError(f"{base} did not come up: {last}")


def reachable(url):
    try:
        _plain.get(url, timeout=3)
        return True
    except requests.RequestException:
        return False


def admin_client(base=BASE):
    """Sign in as the harness administrator, running first-run set-up if needed."""
    wait_until_up(base)
    c = Client(base)
    if c.get("/api/auth/config").get("needsSetup"):
        c.post("/api/setup", {"organisationName": "Harness NHS Trust", "email": ADMIN_EMAIL, "displayName": "Harness admin",
                              "password": ADMIN_PASSWORD, "loadSampleData": True, "setupToken": SETUP_TOKEN}, want=201)
    c.login(ADMIN_EMAIL, ADMIN_PASSWORD)
    return c


def unique(prefix):
    return f"{prefix}-{int(time.time() * 1000) % 10**9}"


def dump(obj):
    return json.dumps(obj, indent=1)[:2000]


STALLS = []   # page loads that stalled and were tried again


def open_page(ctx, url, wait="domcontentloaded", on_page=None):
    """Open a page in a new tab, trying a stalled load again.

    Firefox under Playwright now and then never finishes a navigation to this
    server (seen in CI, a few loads in a few hundred, at random pages, in no
    other engine). A stalled load is tried again, up to twice, and noted in
    results/stalls.txt; a third stall fails the test."""
    from playwright.sync_api import TimeoutError as PlaywrightTimeout
    for attempt in (1, 2, 3):
        page = ctx.new_page()
        if on_page:
            on_page(page)
        try:
            page.goto(url, wait_until=wait, timeout=20000)
            return page
        except PlaywrightTimeout:
            page.close()
            if attempt == 3:
                raise
            STALLS.append(url)
            try:
                os.makedirs(os.path.dirname(TOKENS_FILE), exist_ok=True)
                with open(os.path.join(os.path.dirname(TOKENS_FILE), "stalls.txt"), "a") as f:
                    f.write(f"{time.strftime('%H:%M:%S')} {ctx.browser.browser_type.name if ctx.browser else '?'} {url}\n")
            except OSError:
                pass


def seal(sealing_key_b64, context, secret):
    """Seal a secret to a collector, as the browser does (see seal.ts)."""
    import base64
    import hashlib
    import os as _os
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import serialization

    def b64d(s):
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    def b64e(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    rpk = b64d(sealing_key_b64)
    recipient = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), rpk)
    eph = ec.generate_private_key(ec.SECP256R1())
    epk = eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    shared = eph.exchange(ec.ECDH(), recipient)
    info = ("taisclann sealed secret v1\n" + context).encode()
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=epk + rpk, info=info).derive(shared)
    nonce = _os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, secret.encode(), info)
    return {"v": 1, "alg": "P256-HKDF-SHA256-A256GCM", "kid": hashlib.sha256(rpk).hexdigest()[:16],
            "epk": b64e(epk), "nonce": b64e(nonce), "ct": b64e(ct)}
