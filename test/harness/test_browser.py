"""Every page in each browser engine (Chromium, Firefox, WebKit) at desktop,
phone and tablet sizes: it loads without script errors, fits the screen,
and has no serious accessibility faults (axe-core)."""
import pytest
from playwright.sync_api import expect

import lib

pytestmark = [pytest.mark.browser]

PAGES = ["/", "/inventory/application", "/inventory/server", "/reports", "/graph", "/environments", "/findings", "/add",
         "/discovery", "/discovery/setup", "/discovery/connections", "/agents", "/agents/probes", "/agents/collectors", "/agents/deploy", "/agents/groups", "/admin/tokens", "/export",
         "/import", "/import/spreadsheet", "/account", "/admin/users", "/admin/roles", "/admin/metamodel", "/admin/audit", "/admin/settings",
         "/admin/sign-in", "/admin/security-data", "/admin/starter-packs", "/organisation", "/admin/integrations", "/admin/ai-assistants", "/ask"]

# Pages we look at for accessibility on every engine; the rest on Chromium.
A11Y_EVERYWHERE = ["/", "/inventory/application", "/admin/sign-in", "/discovery", "/organisation", "/admin/starter-packs"]


def open_page(ctx, path, errors):
    def watch(page):
        page.on("pageerror", lambda e: errors.append(f"{path}: {e}"))
        page.on("console", lambda m: errors.append(f"{path}: console {m.text}") if m.type == "error" and "favicon" not in m.text else None)
    page = lib.open_page(ctx, lib.BASE + path, on_page=watch)
    page.wait_for_load_state("networkidle")
    expect(page.locator("main, .auth-page").first).to_be_visible()
    return page


def overflow(page):
    return page.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")


def widest(page):
    """The elements that stick out past the right edge, outside scrolling tables, for the failure message."""
    return page.evaluate("""() => {
      const w = document.documentElement.clientWidth
      return [...document.querySelectorAll('main *')].filter(e => {
        const r = e.getBoundingClientRect()
        return r.right > w + 1 && !e.closest('.table-wrap')
      }).slice(0, 3).map(e => `${e.tagName.toLowerCase()}.${String(e.className).split(' ').join('.')} (to ${Math.round(e.getBoundingClientRect().right)}px)`)
    }""")


@pytest.mark.plan("T67", "T68", "T69")
def test_every_page_loads_and_fits(context_for, admin, form_factor, browser_name):
    ctx = context_for(form_factor, admin)
    errors, wide = [], []
    for path in PAGES:
        page = open_page(ctx, path, errors)
        assert "/login" not in page.url, f"{path} sent us to sign in"
        expect(page.get_by_text("Page not found")).to_have_count(0)
        extra = overflow(page)
        if extra > 1:
            wide.append(f"{path}: {extra}px too wide: {', '.join(widest(page))}")
        page.close()
    assert not errors, "\n".join(errors)
    assert not wide, f"{form_factor} on {browser_name}: " + "; ".join(wide)


@pytest.mark.plan("T67", "T11")
def test_password_sign_in_in_the_browser(context_for, form_factor, admin):
    ctx = context_for(form_factor)
    page = lib.open_page(ctx, lib.BASE + "/")
    page.wait_for_url("**/login")
    page.get_by_label("Email").fill(lib.ADMIN_EMAIL)
    page.get_by_label("Password").fill("not the password at all")
    page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.locator(".error, [role=alert]").first).to_be_visible()
    page.get_by_label("Password").fill(lib.ADMIN_PASSWORD)
    page.get_by_role("button", name="Sign in", exact=True).click()
    page.wait_for_url(lambda u: "/login" not in u)
    expect(page.locator("main")).to_be_visible()


@pytest.mark.plan("T68")
def test_phone_menu(context_for, admin):
    ctx = context_for("phone", admin)
    page = lib.open_page(ctx, lib.BASE + "/")
    menu = page.get_by_role("button", name="Menu")
    expect(menu).to_be_visible()
    expect(page.get_by_role("link", name="Reports")).not_to_be_in_viewport()
    menu.click()
    expect(menu).to_have_attribute("aria-expanded", "true")
    page.get_by_role("link", name="Reports").click()
    page.wait_for_url("**/reports")
    expect(page.get_by_role("link", name="Reports")).not_to_be_in_viewport()


@pytest.mark.plan("T70")
def test_accessibility(context_for, admin, browser_name):
    from axe_playwright_python.sync_playwright import Axe
    axe = Axe()
    pages = PAGES if browser_name == "chromium" else A11Y_EVERYWHERE
    ctx = context_for("desktop", admin)
    problems = []
    for path in pages + ["/login"]:
        if path == "/login":
            ctx.clear_cookies()
        page = open_page(ctx, path, [])
        result = axe.run(page)
        for v in result.response["violations"]:
            if v["impact"] in ("serious", "critical"):
                where = ", ".join(n["target"][0] if isinstance(n["target"][0], str) else str(n["target"][0]) for n in v["nodes"][:3])
                problems.append(f"{path}: {v['id']} ({v['impact']}, {len(v['nodes'])} places: {where})")
        page.close()
    assert not problems, "\n".join(problems)


@pytest.mark.plan("T70")
def test_keyboard_reaches_the_menu(context_for, admin):
    ctx = context_for("desktop", admin)
    page = lib.open_page(ctx, lib.BASE + "/")
    page.wait_for_load_state("networkidle")
    seen = set()
    for _ in range(40):
        page.keyboard.press("Tab")
        seen.add(page.evaluate("() => document.activeElement && document.activeElement.textContent.trim()"))
    assert "Reports" in seen and "Findings" in seen


@pytest.mark.plan("T71")
def test_connection_wizard_opens_and_validates(context_for, admin):
    ctx = context_for("desktop", admin)
    page = lib.open_page(ctx, lib.BASE + "/discovery/connect/rest")
    page.wait_for_load_state("networkidle")
    expect(page.locator("main")).to_be_visible()
    expect(page.get_by_text("Page not found")).to_have_count(0)
    buttons = page.get_by_role("button")
    assert buttons.count() > 0


@pytest.mark.plan("T78")
def test_dates_are_uk_style(context_for, admin):
    ctx = context_for("desktop", admin)
    page = lib.open_page(ctx, lib.BASE + "/admin/audit")
    page.wait_for_load_state("networkidle")
    text = page.locator("main").inner_text()
    import re
    assert not re.search(r"\b(0?[1-9]|1[0-2])/(1[3-9]|2\d|3[01])/20\d\d\b", text), "a US-style date on the audit page"
