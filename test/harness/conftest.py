"""Harness wiring: plan IDs, the results file, and browser contexts.

Each test carries @pytest.mark.plan("T11", ...) naming rows of the Taisclann
test plan. After a run, results/plan.json lists every plan row the harness
touched with its tests and their outcomes, and results/report.html (when
pytest-html is installed) has the detail.
"""
import json
import os
import time
from collections import defaultdict

import pytest

import lib

# The upgrade checks run only from test/upgrade/upgrade.sh, which sets the stage.
collect_ignore = [] if os.environ.get("UPGRADE_STAGE") else ["test_upgrade.py"]

RESULTS = os.environ.get("HARNESS_RESULTS", os.path.join(os.path.dirname(__file__), "..", "results"))
_outcomes = defaultdict(list)


def pytest_addoption(parser):
    parser.addoption("--results-dir", default=None, help="where plan.json goes (default test/results)")
    parser.addoption("--shared-dir", default=None, help="folder shared with the collector container (join code)")


def pytest_configure(config):
    global RESULTS
    if config.getoption("--results-dir"):
        RESULTS = config.getoption("--results-dir")
    os.makedirs(RESULTS, exist_ok=True)
    if config.pluginmanager.hasplugin("html") and not config.getoption("htmlpath", None):
        config.option.htmlpath = os.path.join(RESULTS, "report.html")
        config.option.self_contained_html = True


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    out = yield
    rep = out.get_result()
    if rep.when == "call" or (rep.when == "setup" and rep.outcome != "passed"):
        ids = [i for m in item.iter_markers("plan") for i in m.args]
        result = "skipped" if rep.skipped else rep.outcome
        reason = ""
        if rep.skipped and isinstance(rep.longrepr, tuple):
            reason = rep.longrepr[2]
        elif rep.failed:
            reason = str(rep.longreprtext).strip().splitlines()[-1][:300] if rep.longreprtext else ""
        for i in ids or ["(no plan ID)"]:
            _outcomes[i].append({"test": item.nodeid, "outcome": result, "detail": reason})


def pytest_sessionfinish(session, exitstatus):
    rows = {}
    for pid in sorted(_outcomes, key=lambda s: (len(s), s)):
        tests = _outcomes[pid]
        counts = {k: sum(1 for t in tests if t["outcome"] == k) for k in ("passed", "failed", "skipped")}
        status = "failed" if counts["failed"] else ("passed" if counts["passed"] else "skipped")
        rows[pid] = {"status": status, **counts, "tests": tests}
    with open(os.path.join(RESULTS, "plan.json"), "w") as f:
        json.dump({"finishedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "exitStatus": int(exitstatus),
                   "plan": rows}, f, indent=1)


def pytest_terminal_summary(terminalreporter):
    if not _outcomes:
        return
    terminalreporter.section("Test plan rows")
    for pid in sorted(_outcomes, key=lambda s: (len(s), s)):
        tests = _outcomes[pid]
        bad = sum(1 for t in tests if t["outcome"] == "failed")
        ok = sum(1 for t in tests if t["outcome"] == "passed")
        terminalreporter.write_line(f"  {pid:5} {'FAIL' if bad else ('pass' if ok else 'skip')}  {ok} passed, {bad} failed, {len(tests) - ok - bad} skipped")


# ---- the instance under test --------------------------------------------------------

@pytest.fixture(scope="session")
def admin():
    return lib.admin_client()


@pytest.fixture(scope="session")
def shared_dir(pytestconfig):
    return pytestconfig.getoption("--shared-dir") or os.path.join(os.path.dirname(__file__), "..", ".shared")


def need(url, what):
    if not lib.reachable(url):
        if lib.STRICT:
            pytest.fail(f"{what} is not running at {url}")
        pytest.skip(f"{what} is not running at {url} (start it with make test-all)")


@pytest.fixture(scope="session")
def idp():
    need(lib.IDP + "/probe/.well-known/openid-configuration", "the mock identity provider")
    return lib.IDP


@pytest.fixture(scope="session")
def wiremock():
    need(lib.WIREMOCK + "/__admin/mappings", "WireMock")
    return lib.WIREMOCK


# ---- browsers -------------------------------------------------------------------------

FORM_FACTORS = {
    "desktop": {"viewport": {"width": 1366, "height": 900}},
    "phone": {"viewport": {"width": 360, "height": 780}, "device_scale_factor": 3, "is_mobile": True, "has_touch": True},
    "tablet": {"viewport": {"width": 820, "height": 1180}, "device_scale_factor": 2, "is_mobile": True, "has_touch": True},
}


@pytest.fixture(params=list(FORM_FACTORS))
def form_factor(request):
    return request.param


@pytest.fixture
def context_for(browser, browser_name):
    """Make a browser context for a form factor, signed in with a client's cookies or not."""
    made = []

    def make(form="desktop", client=None):
        opts = dict(FORM_FACTORS[form])
        if browser_name == "firefox":   # Firefox has no mobile emulation: same size, no touch flags
            opts.pop("is_mobile", None)
        ctx = browser.new_context(ignore_https_errors=True, locale="en-GB", timezone_id="Europe/London", **opts)
        ctx.set_default_timeout(20000)
        ctx.set_default_navigation_timeout(45000)
        if client:
            ctx.add_cookies(client.cookies_for_browser())
        made.append(ctx)
        return ctx

    yield make
    for c in made:
        c.close()
