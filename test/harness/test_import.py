"""Data → Import → Spreadsheet, in each browser: an Excel workbook with a
title above its table, columns mapped onto an application (existing fields,
new fields, a relationship to servers, values translated), a preview with
the values that won't read, then the rows in the review queue."""
import os

import pytest
from playwright.sync_api import expect

import lib

pytestmark = [pytest.mark.browser]
WORKBOOK = os.path.join(os.path.dirname(__file__), "register.xlsx")


@pytest.mark.plan("T99")
def test_import_a_spreadsheet(context_for, admin, browser_name):
    ctx = context_for("desktop", admin)
    page = lib.open_page(ctx, lib.BASE + "/import")
    page.get_by_role("link", name="Import a spreadsheet").click()
    page.wait_for_url("**/import/spreadsheet")
    page.get_by_label("Excel workbook or CSV file").set_input_files(WORKBOOK)

    # The headings are found under the title, on row 3.
    expect(page.locator("tr.header-row")).to_contain_text("App ID")
    expect(page.get_by_label("Headings are on row")).to_have_value("3")
    page.get_by_label("Each row is").select_option("application")
    page.get_by_role("button", name="Next: columns").click()

    expect(page.get_by_label("Map Application to")).to_have_value("field:name")
    expect(page.get_by_label("Map App Owner to")).to_have_value("field:businessOwner")
    expect(page.get_by_label("Map Servers to")).to_have_value("relation")
    expect(page.get_by_label("Map Criticality to")).to_have_value("field:criticality")
    page.get_by_label("Map Notes to").select_option("ignore")
    page.get_by_role("button", name="Next: values").click()

    # High, Medium and low become the criticality field's choices.
    expect(page.get_by_label("High becomes")).not_to_have_value("")
    page.get_by_role("button", name="Next: matching").click()
    expect(page.get_by_label("The column that identifies a row")).to_have_value("App ID")
    page.get_by_role("button", name="Next: preview").click()

    expect(page.locator(".tile").first).to_be_visible()
    expect(page.get_by_text("not known")).to_be_visible()   # a date that won't read
    expect(page.get_by_text("Relationships name 3 servers")).to_be_visible()
    name = lib.unique(f"Register {browser_name}")
    page.get_by_label("Name for this import").fill(name)
    page.get_by_role("button", name="Send to the review queue").click()
    expect(page.get_by_role("heading", name="Sent to the review queue")).to_be_visible()

    page.get_by_role("link", name="Review the rows").click()
    page.wait_for_url("**/discovery?source=*")
    expect(page.get_by_text("Electronic Patient Record").first).to_be_visible(timeout=30000)
    expect(page.get_by_text("srv-epr-02").first).to_be_visible()

    # The same columns are recognised next time.
    page = lib.open_page(ctx, lib.BASE + "/import/spreadsheet")
    page.get_by_label("Excel workbook or CSV file").set_input_files(WORKBOOK)
    expect(page.get_by_text("This looks like").first).to_be_visible()
    expect(page.get_by_role("button", name="Use its mapping").first).to_be_visible()


@pytest.mark.plan("T99")
def test_import_api_refuses_what_it_cannot_read(admin):
    admin.post("/api/imports/inspect", {"fileName": "old.xls", "content": "x"}, want=400)
    r = admin.post("/api/imports/inspect", {"fileName": "notes.csv", "content": "Name,Owner\nPayroll,HR\n"})
    assert r["format"] == "csv" and r["sheets"][0]["headerRow"] == 1


@pytest.mark.plan("T99")
def test_viewers_cannot_import(admin):
    email = lib.unique("importviewer") + "@example.org"
    admin.post("/api/users", {"email": email, "displayName": "Viewer", "roles": ["viewer"], "password": "harness user passphrase 1"}, want=201)
    c = lib.Client()
    c.login(email, "harness user passphrase 1")
    c.post("/api/imports/inspect", {"fileName": "a.csv", "content": "Name\nx\n"}, want=403)
