"""Starter packs: the Example Acute Trust demo through the API, with the
organisation tree, discovered department names and removal; then the pet shop
through Administration → Starter packs in a browser. Each test removes what it
installed, so the rest of the harness sees the instance as it was."""
import pytest
from playwright.sync_api import expect

import lib


def names(admin, typ):
    return {d["data"]["name"] for d in admin.get(f"/api/fs/{typ}?limit=500")["items"]}


def installed(admin, key):
    return next(p for p in admin.get("/api/packs") if p["key"] == key)["installed"]


@pytest.mark.plan("T111", "T112")
def test_acute_trust_demo(admin):
    if installed(admin, "example-acute-trust"):
        admin.post("/api/packs/example-acute-trust/remove", {"everything": True})
    before = {t: names(admin, t) for t in ("organisation", "application", "server")}

    pre = admin.get("/api/packs/example-acute-trust")
    assert pre["organisationLevels"][0] == "Trust" and pre["problems"], pre
    res = admin.post("/api/packs/example-acute-trust/install", {})
    assert res["records"] + res["matched"] == pre["records"], res
    admin.post("/api/packs/example-acute-trust/install", {}, want=409)

    # The tree, with the pack's levels.
    tree = admin.get("/api/organisation/tree")
    assert tree["levels"] == ["Trust", "Portfolio", "Division or directorate", "Specialty or team", "Site"]
    by_id = {n["id"]: n for n in tree["nodes"]}
    ed = next(n for n in tree["nodes"] if n["name"] == "Emergency Department")
    assert by_id[ed["parent"]]["name"] == "Medicine and Emergency Care"
    assert ed["level"] == "Specialty or team"

    # Findings come from the demo's problems.
    text = repr(admin.get("/api/findings"))
    for name in ("pacs-prd-db01", "EPR clinical database", "EPR named-user licence"):
        assert name in text, f"no finding about {name}"

    # A record you change is kept by a normal removal.
    cardio = next(d for d in admin.get("/api/fs/organisation?limit=500&q=Cardiology")["items"] if d["data"]["name"] == "Cardiology")
    cardio["data"]["head"] = "Clinical Lead"
    admin.put(f"/api/fs/organisation/{cardio['id']}", {"data": cardio["data"], "version": cardio["version"]})
    plan = admin.get("/api/packs/example-acute-trust/removal")
    assert [r["name"] for r in plan["changed"]] == ["Cardiology"], plan
    out = admin.post("/api/packs/example-acute-trust/remove", {})
    assert out["removed"] > 100 and len(out["changed"]) == 1, out
    assert installed(admin, "example-acute-trust"), "the pack should still list what it kept"

    out = admin.post("/api/packs/example-acute-trust/remove", {"everything": True})
    assert out["removed"] == 1 and out["levelsRestored"], out
    assert installed(admin, "example-acute-trust") is None
    for t, was in before.items():
        assert names(admin, t) == was, f"{t} not as it was"


@pytest.mark.plan("T111")
@pytest.mark.browser
def test_pet_shop_in_the_browser(context_for, admin, browser_name):
    if browser_name != "chromium":
        pytest.skip("the API test covers the rest; one engine is enough for the page")
    if installed(admin, "example-pet-shop"):
        admin.post("/api/packs/example-pet-shop/remove", {"everything": True})
    ctx = context_for("desktop", admin)
    page = lib.open_page(ctx, lib.BASE + "/admin/starter-packs")
    card = page.locator(".pack-card", has_text="Example Pet Shop")
    card.get_by_role("button", name="Preview and install…").click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text("Company → Function → Region or department → Store or team")
    expect(dialog).to_contain_text("Card payment rules (PCI DSS)")
    dialog.get_by_role("button", name="Install Example Pet Shop").click()
    expect(page.locator(".notice")).to_contain_text("Example Pet Shop is installed")

    page.get_by_role("link", name="See the organisation tree").click()
    page.wait_for_url("**/organisation")
    expect(page.get_by_role("link", name="Brighton shop")).to_be_visible()
    page.get_by_label("Find in the tree").fill("Distribution")
    expect(page.get_by_role("link", name="Warehouse")).to_be_visible()
    expect(page.get_by_role("link", name="Leeds shop")).to_have_count(0)

    page.goto(lib.BASE + "/admin/starter-packs")
    page.locator(".pack-card", has_text="Example Pet Shop").get_by_role("button", name="Remove…").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("button", name="Remove").last.click()
    expect(page.locator(".notice")).to_contain_text("Removed")
    assert installed(admin, "example-pet-shop") is None
