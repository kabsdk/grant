#!/usr/bin/env python3
"""Native Chromium forms against a disposable Compose fixture, never live data."""
import json
import os
import subprocess
import sys
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

PROJECT, POSTGRES, PUBLIC, MANAGEMENT = sys.argv[1:]
assert PROJECT.startswith("grant-compose-")
inspection = json.loads(subprocess.check_output(["docker", "inspect", POSTGRES], text=True))[0]
assert inspection["Config"]["Labels"]["com.docker.compose.project"] == PROJECT
for origin in (PUBLIC, MANAGEMENT):
    assert urlsplit(origin).hostname in ("127.0.0.1", "localhost")
PASSWORD = "Compose synthetic cedar tree 84!"


def submit(page, action):
    form = page.locator('form[action="' + action + '"]').first
    button = form.locator("button[type=submit], button:not([type])").first
    if not button.is_visible():
        # Sign out sits in the user menu; open it as a person would.
        form.locator("xpath=ancestor::details[1]/summary").click()
    with page.expect_response(lambda r: r.request.method == "POST" and urlsplit(r.url).path == action) as result:
        button.click()
    response = result.value
    # Observe the browser's own header; never manufacture or intercept it.
    expected = MANAGEMENT if page.url.startswith(MANAGEMENT) else PUBLIC
    assert response.request.all_headers().get("origin") == expected
    page.wait_for_load_state("networkidle")
    return response.status


with sync_playwright() as p:
    settings = {"args": ["--no-sandbox"]}
    if os.environ.get("GRANT_BROWSER_EXECUTABLE"):
        settings["executable_path"] = os.environ["GRANT_BROWSER_EXECUTABLE"]
    browser = p.chromium.launch(**settings)
    context = browser.new_context()
    public, management, recovery = [context.new_page() for _ in range(3)]
    try:
        public.goto(PUBLIC + "/login")
        management.goto(MANAGEMENT + "/login")
        # Each site has its own stylesheet and says which site it is; My
        # account names the organisation, if any, not Grant.
        for page, origin, site, sheet in ((public, PUBLIC, "My account", "account.css"), (management, MANAGEMENT, "Management", "style.css")):
            brand = page.locator("header .brand").text_content()
            assert site in brand and ("Grant" in brand) == (site == "Management"), brand
            assert page.locator('form[action="/login"]').is_visible()
            assert page.locator(f'link[href="/static/{sheet}"]').count() == 1
            assert context.request.get(origin + "/static/" + sheet).ok

        public.get_by_label("Username", exact=True).fill("administrator")
        public.get_by_label("Password", exact=True).fill("synthetic unsupported account")
        assert submit(public, "/login") == 401
        assert "administrator signs in to Management" in public.locator('[role="alert"]').inner_text()
        assert public.locator('a[href$="/login/break-glass"]').count() == 0

        public.get_by_label("Username", exact=True).fill("alice")
        public.get_by_label("Password", exact=True).fill(PASSWORD)
        assert submit(public, "/login") == 303
        public.wait_for_url(PUBLIC + "/account")
        assert public.get_by_role("heading", name="Profile", exact=True).count() == 1
        assert public.locator('nav a[href="/users"]').count() == 0
        assert public.locator('form[action="/account/profile"]').count() == 0
        public.get_by_role("link", name="Edit", exact=True).click()
        public.wait_for_url(PUBLIC + "/account/profile")
        assert public.get_by_role("heading", name="Edit your name", exact=True).count() == 1
        profile = public.locator('form[action="/account/profile"]')
        original = profile.locator('[name="display_name"]').input_value()
        profile.locator('[name="display_name"]').fill("Browser profile check")
        assert submit(public, "/account/profile") == 200
        assert "Browser profile check" in public.locator("h1").inner_text()
        public.get_by_role("link", name="Edit", exact=True).click()
        assert public.locator('[name="display_name"]').input_value() == "Browser profile check"
        public.locator('[name="display_name"]').fill(original)
        assert submit(public, "/account/profile") == 200

        public.get_by_role("link", name="Change", exact=True).click()
        assert public.locator('[name="proposed_email"]').count() == 1
        public.get_by_role("link", name="Cancel", exact=True).click()
        public.get_by_role("link", name="Change password", exact=True).first.click()
        assert public.locator('[name="current_password"]').count() == 1
        assert public.locator('[name="operation_id"]').count() == 0
        public.get_by_role("link", name="Cancel", exact=True).click()
        public.set_viewport_size({"width": 390, "height": 844})
        assert public.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        if os.environ.get("GRANT_ACCOUNT_UI_SCREENSHOT_DIR"):
            from pathlib import Path
            destination = Path(os.environ["GRANT_ACCOUNT_UI_SCREENSHOT_DIR"])
            destination.mkdir(parents=True, exist_ok=True)
            public.screenshot(path=str(destination / "account-mobile.png"), full_page=True)
            public.set_viewport_size({"width": 1280, "height": 900})
            public.screenshot(path=str(destination / "account-overview.png"), full_page=True)

        management.get_by_label("Username", exact=True).fill("alice")
        management.get_by_label("Password", exact=True).fill(PASSWORD)
        assert submit(management, "/login") == 303
        assert management.get_by_role("link", name="My account", exact=True).count() == 0
        assert context.request.get(MANAGEMENT + "/my-account").status == 404
        assert context.request.get(MANAGEMENT + "/forgot-password").status == 404

        # End the named management session before testing recovery on that host.
        assert submit(management, "/logout") == 303
        recovery.goto(MANAGEMENT + "/login/break-glass?next=/groups")
        recovery.get_by_label("Username", exact=True).fill("administrator")
        recovery.get_by_label("Password", exact=True).fill("grant-admin-dev-only")
        assert submit(recovery, "/login/break-glass") == 303
        assert "administrator" in recovery.locator("header").inner_text()
        assert recovery.locator('form[action="/my-account/profile"]').count() == 0
        assert context.request.get(PUBLIC + "/login/break-glass").status == 404
        assert context.request.post(PUBLIC + "/account/profile", headers={"Origin": "null"}, form={}).status == 403
        assert submit(public, "/logout") == 303
        assert submit(recovery, "/logout") == 303
        print("PASS Chromium: each site's own look, native form origins, separate person sign-in, portal profile editing and logout, recovery guidance and private recovery sign-in.")
    finally:
        context.close()
        browser.close()
