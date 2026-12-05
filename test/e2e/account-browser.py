#!/usr/bin/env python3
"""Full Grant browser journeys in fresh PostgreSQL/389 DS fixtures.

The SMTP fixture only captures bytes in memory, accepts example.test recipients,
and has no forwarding code. The HTTP proxy connects only to a fixed loopback
listener. No existing directory, database, mail relay, or Compose volume is used.
"""
import contextlib
import email
import email.policy
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.request
import uuid

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[2]
DIRECTORY_IMAGE = "quay.io/389ds/dirsrv:c9s"
INITIAL = "original orbit fern harbor 19"
CHANGED = "  É 🔑 Changed native password 7!  "
RESET = "Reset comet cedar brook 73!"
ADMIN_RESET = "Admin sent harbor maple 58!"
INVITED = "Invited violet river orchard 84!"
HANDED = "Handed copper lantern meadow 26!"


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def wait_for(check, description, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
        except (OSError, subprocess.CalledProcessError, urllib.error.URLError):
            pass
        time.sleep(0.25)
    raise AssertionError("Timed out: " + description)


class Capture(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, cert, key):
        self.messages = []
        self.lock = threading.Lock()
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(cert, key)
        super().__init__(("127.0.0.1", 0), CaptureHandler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(10)
        return self.tls.wrap_socket(connection, server_side=True), address

    def message(self, recipient, subject):
        with self.lock:
            matches = [m for m in self.messages if m["recipient"] == recipient and m["subject"] == subject]
            return matches[-1] if matches else None


class CaptureHandler(socketserver.StreamRequestHandler):
    def handle(self):
        recipients = []
        self.wfile.write(b"220 local capture\r\n")
        while line := self.rfile.readline(8192):
            verb = line.decode("ascii").strip()
            if verb.startswith("EHLO "):
                self.wfile.write(b"250-local capture\r\n250 8BITMIME\r\n")
            elif verb.startswith("MAIL FROM:"):
                recipients = []
                self.wfile.write(b"250 OK\r\n")
            elif verb.startswith("RCPT TO:"):
                recipient = verb.split("<", 1)[1].split(">", 1)[0]
                if not recipient.endswith("@example.test"):
                    self.wfile.write(b"550 synthetic recipients only\r\n")
                else:
                    recipients.append(recipient)
                    self.wfile.write(b"250 OK\r\n")
            elif verb == "DATA" and recipients:
                self.wfile.write(b"354 capture data\r\n")
                body = bytearray()
                while data := self.rfile.readline(8192):
                    if data == b".\r\n":
                        break
                    body.extend(data[1:] if data.startswith(b"..") else data)
                    if len(body) > 65536:
                        raise AssertionError("oversized fixture message")
                parsed = email.message_from_bytes(bytes(body), policy=email.policy.default)
                text = parsed.get_body(preferencelist=("plain",)).get_content() if parsed.is_multipart() else parsed.get_content()
                with self.server.lock:
                    for recipient in recipients:
                        self.server.messages.append({"recipient": recipient, "subject": str(parsed["Subject"]), "body": text})
                self.wfile.write(b"250 stored locally\r\n")
            elif verb == "QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"502 unsupported\r\n")


# The visitor's address the proxy reports to Grant. Grant limits each address
# (sign-in pages, sign-ins, reset requests), and the journeys run one after
# another from one machine, so a later journey acts as another visitor rather
# than spend the first one's allowance.
VISITOR = {"address": "127.0.0.1"}


class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def forward(self):
        size = int(self.headers.get("Content-Length", "0"))
        assert size <= 65536
        body = self.rfile.read(size) if size else None
        headers = {k: v for k, v in self.headers.items() if not k.lower().startswith(("x-forwarded-", "forwarded"))}
        headers.update({"Host": self.server.public_host, "X-Forwarded-Host": self.server.public_host,
                        "X-Forwarded-Proto": "http", "X-Forwarded-For": VISITOR["address"]})
        connection = http.client.HTTPConnection("127.0.0.1", self.server.backend, timeout=30)
        try:
            connection.request(self.command, self.path, body, headers)
            response = connection.getresponse()
            data = response.read()
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() not in ("transfer-encoding", "connection", "content-length"):
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        finally:
            connection.close()

    do_GET = do_POST = forward


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def submit(page, action, button=None):
    form = page.locator('form[action="' + action + '"]').first
    assert form.count() == 1, (action, page.locator("main").inner_text())
    control = form.get_by_role("button", name=button, exact=True) if button else form.locator("button[type=submit], button:not([type])").first
    # A button that asks first (data-confirm) gets its answer: yes.
    def agree(dialog):
        dialog.accept()
    page.on("dialog", agree)
    try:
        with page.expect_response(lambda response: response.request.method == "POST" and response.url.endswith(action)) as result:
            control.click()
    finally:
        page.remove_listener("dialog", agree)
    response = result.value
    assert response.request.all_headers().get("origin") == page.url.split("/", 3)[0] + "//" + page.url.split("/")[2]
    page.wait_for_load_state("networkidle")
    return response.status


def take_over(management, admin_password):
    """The fixture directory already holds people and a group. A Grant that has
    never synced only lists them; the administrator must agree before Grant
    deletes them and makes its own entries."""
    with sync_playwright() as p:
        options = {"args": ["--no-sandbox"]}
        if os.environ.get("GRANT_BROWSER_EXECUTABLE"):
            options["executable_path"] = os.environ["GRANT_BROWSER_EXECUTABLE"]
        browser = p.chromium.launch(**options)
        try:
            page = browser.new_context().new_page()
            page.goto(management + "/login/break-glass")
            page.get_by_label("Username", exact=True).fill("administrator")
            page.get_by_label("Password", exact=True).fill(admin_password)
            assert submit(page, "/login/break-glass") == 303
            found = "Grant found 3 user entries and 1 group entry it didn't create."

            def listed():
                page.goto(management + "/operations/ldap")
                return found in page.locator("main").inner_text()
            wait_for(listed, "the sync status page to list the directory's entries")
            text = page.locator("main").inner_text()
            for entry in ("uid=alice,ou=people,dc=account-spike,dc=test", "uid=service-fixture,ou=services,dc=account-spike,dc=test",
                          "cn=fixture-group,ou=groups,dc=account-spike,dc=test"):
                assert entry in text, text
            assert "No sync run has been recorded." not in text and "waiting" in text
            assert submit(page, "/operations/ldap/start", "Delete them and start syncing") == 303
            assert "Grant deletes the entries it found" in page.locator("main").inner_text()

            def started():
                page.goto(management + "/operations/ldap")
                text = page.locator("main").inner_text()
                return "Sync has not started" not in text and "succeeded" in text.lower()
            wait_for(started, "sync to start after the administrator agreed")
        finally:
            browser.close()
    print("PASS: a Grant that had never synced listed the directory's 4 entries, wrote nothing, and started only after the administrator agreed to delete them.", flush=True)


def journeys(public, capture, grant, restart, api, in_directory):
    def message(recipient, subject):
        return wait_for(lambda: capture.message(recipient, subject), subject)

    def open_reset_link(page, url):
        # A link opened over the reset page changes only the fragment; the
        # page then reloads itself, so wait until it holds the new token.
        page.goto(url)
        page.wait_for_function("token => document.getElementById('reset-token')?.value === token", arg=url.split("#token=", 1)[1])

    def open_welcome_link(page, url):
        page.goto(url)
        page.wait_for_function("token => document.getElementById('enrollment-token')?.value === token", arg=url.split("#token=", 1)[1])

    def used_welcome_link(page):
        page.get_by_text("This link has already been used.").wait_for()
        assert page.get_by_role("link", name="Sign in", exact=True).is_visible()
        assert page.get_by_role("link", name="Forgot password", exact=True).is_visible()
        assert not page.get_by_role("button", name="Continue").is_visible()

    def link(message):
        links = re.findall(r"https?://[^\s<>]+#token=[A-Za-z0-9_-]{43}", message["body"])
        assert len(links) == 1
        assert links[0].startswith(public + "/")
        return links[0]

    def login(page, username, password, status=303):
        page.goto(public + "/login")
        page.get_by_label("Username", exact=True).fill(username)
        page.get_by_label("Password", exact=True).fill(password)
        assert submit(page, "/login") == status
        if status == 303:
            page.wait_for_url(public + "/account")

    with sync_playwright() as p:
        options = {"args": ["--no-sandbox"]}
        if os.environ.get("GRANT_BROWSER_EXECUTABLE"):
            options["executable_path"] = os.environ["GRANT_BROWSER_EXECUTABLE"]
        browser = p.chromium.launch(**options)
        try:
            context = browser.new_context()
            page = context.new_page()
            login(page, "alice", INITIAL)
            second_context = browser.new_context()
            second = second_context.new_page()
            login(second, "alice", INITIAL)
            assert second.get_by_role("heading", name="Profile", exact=True).count() == 1

            page.goto(public + "/account/email")
            assert submit(page, "/email/verify") == 200
            verification = message("alice@example.test", "Confirm your email address")
            restart()
            assert 'class="badge good">Confirmed<' not in context.request.get(public + "/account").text()
            # Opening the link changes nothing, so a mail scanner confirms nothing.
            # Its button verifies, even in a browser that is not signed in.
            anonymous = browser.new_context()
            fresh = anonymous.new_page()
            fresh.goto(link(verification))
            fresh.wait_for_load_state("networkidle")
            assert 'class="badge good">Confirmed<' not in context.request.get(public + "/account").text()
            fresh.locator("#mail-confirm").click()
            fresh.get_by_text("Email address confirmed").wait_for()
            assert fresh.get_by_role("link", name="Sign in", exact=True).is_visible()
            anonymous.close()
            assert 'class="badge good">Confirmed<' in context.request.get(public + "/account").text()
            print("PASS: verification link survives restart, does nothing when opened, and verifies from its button without signing in.", flush=True)

            # Keep the production one-minute mail limit intact in this journey.
            print("Waiting for the normal one-minute email-change allowance.", flush=True)
            time.sleep(61)
            page.goto(public + "/account/email")
            page.locator('[name="proposed_email"]').fill("alice-new@example.test")
            page.locator('[name="current_password"]').fill("wrong fixture password")
            assert submit(page, "/email/change") == 401
            page.goto(public + "/account/email")
            page.locator('[name="proposed_email"]').fill("alice-new@example.test")
            page.locator('[name="current_password"]').fill(INITIAL)
            assert submit(page, "/email/change") == 200
            proposed = message("alice-new@example.test", "Confirm your new email address")
            previous = message("alice@example.test", "Approve your email change")
            page.goto(link(proposed))
            page.locator("#mail-confirm").click()
            page.locator('form[action="/email/confirm"]').wait_for()
            assert submit(page, "/email/confirm") == 200
            assert api("/users/alice")["email"] == "alice@example.test"
            # Saving after only the new address's confirmation must be refused.
            assert page.locator('form[action="/email/change/activate"]').count() == 0
            old_context = browser.new_context()
            old_page = old_context.new_page()
            old_page.goto(link(previous))
            assert api("/users/alice")["email"] == "alice@example.test"
            assert submit(old_page, "/email/cancel-link", "Yes, I asked for this") == 200
            old_context.close()
            page.goto(public + "/account/email")
            assert submit(page, "/email/change/activate") == 200
            assert api("/users/alice")["email"] == "alice-new@example.test"
            assert second.goto(public + "/account").url.endswith("/login")
            login(page, "alice", INITIAL)
            login(second, "alice", INITIAL)
            print("PASS: current password and both mailbox approvals required; save revokes browser sessions.", flush=True)

            page.goto(public + "/account/password")
            page.locator('[name="current_password"]').fill(INITIAL)
            page.locator('[name="new_password"]').fill(CHANGED)
            page.locator('[name="confirmation"]').fill(CHANGED)
            assert submit(page, "/account/password") == 200
            second.goto(public + "/account")
            assert second.url.endswith("/login")
            login(page, "alice", INITIAL, 401)
            login(page, "alice", CHANGED)
            assert submit(page, "/logout") == 303
            print("PASS: actual 389 DS password change; old password refused, exact Unicode/space password usable.", flush=True)

            page.goto(public + "/forgot-password")
            page.locator('[name="username"]').fill("alice")
            assert submit(page, "/forgot-password") == 202
            assert page.get_by_role("link", name="Back to sign in", exact=True).count() == 1
            assert page.get_by_text("Ask for a new link").count() == 0
            recovery = message("alice-new@example.test", "Reset your password")
            open_reset_link(page, link(recovery))
            assert submit(page, "/reset-password/prove") == 303
            page.locator('[name="new_password"]').fill(RESET)
            page.locator('[name="confirmation"]').fill(RESET)
            assert submit(page, "/reset-password/complete") == 200
            assert page.get_by_role("link", name="Sign in", exact=True).count() == 1
            assert page.get_by_text("Ask for a new link").count() == 0
            open_reset_link(page, link(recovery))
            page.get_by_text("This reset link has already been used.").wait_for()
            assert not page.get_by_role("button", name="Continue").is_visible()
            login(page, "alice", CHANGED, 401)
            login(page, "alice", RESET)
            assert submit(page, "/logout") == 303
            print("PASS: forgotten-password request, captured mail, browser proof, actual LDAP reset, one sign-in step, used-link notice, and subsequent login.", flush=True)

            # An administrator's Reset password sends a set-password link; only alice chooses the password.
            # Alice just got her own reset email, so first wait out the one-minute email limit.
            try:
                api("/users/alice/password-resets", method="POST")
                raise AssertionError("a second email to alice within a minute")
            except urllib.error.HTTPError as refused:
                assert refused.code == 409
            print("Waiting for the normal one-minute email allowance.", flush=True)
            time.sleep(61)
            assert api("/users/alice/password-resets", method="POST")["email"] == "alice-new@example.test"
            sent = message("alice-new@example.test", "Set your password")
            assert "Do not open the link" in sent["body"]
            assert "/reset-password#token=" in link(sent)
            open_reset_link(page, link(sent))
            assert submit(page, "/reset-password/prove") == 303
            page.locator('[name="new_password"]').fill(ADMIN_RESET)
            page.locator('[name="confirmation"]').fill(ADMIN_RESET)
            assert submit(page, "/reset-password/complete") == 200
            login(page, "alice", RESET, 401)
            login(page, "alice", ADMIN_RESET)
            assert submit(page, "/logout") == 303
            print("PASS: an administrator's Reset password sends a set-password link; only the person chooses the password.", flush=True)

            api("/users", {"type": "user", "username": "newcomer", "display_name": "New person", "email": "newcomer@example.test", "send_password_link": True})
            welcome = message("newcomer@example.test", "Set your password")
            # Someone who has never chosen a password gets the welcome page.
            assert "/enroll#token=" in link(welcome)
            assert "Using it also confirms this email address" in welcome["body"]
            wait_for(lambda: in_directory("newcomer"), "new person's real LDAP projection")
            restart()
            open_welcome_link(page, link(welcome))
            assert page.locator('[name="new_password"]').count() == 0
            assert submit(page, "/enroll/prove") == 303
            assert page.get_by_role("heading", name="Choose your password").count() == 1
            assert page.locator('[name="current_password"]').count() == 0
            # The character rules are off unless an administrator turns them on.
            for invalid in ("short7!", "Password1!", "Aa7!" + "x" * 61, "Aa7!" + "🔑" * 61, "Aa7!" + "x" * 1025):
                page.locator('[name="new_password"]').fill(invalid)
                page.locator('[name="confirmation"]').fill(invalid)
                save = page.locator('form[action="/enroll/complete"] button[type=submit]')
                # The live rules catch everything but a common password.
                assert save.is_disabled() == (invalid != "Password1!")
                # The server checks again, for a browser without the script.
                save.evaluate("button => { button.disabled = false; }")
                assert submit(page, "/enroll/complete") == 422
                if len(invalid) > 64:
                    assert "no more than 64 characters" in page.locator("main").inner_text()
                assert invalid not in page.content()
                page.goto(public + "/enroll")
            first_password = "lower case words " + "🔑" * 47
            page.locator('[name="new_password"]').fill(first_password)
            page.locator('[name="confirmation"]').fill(first_password)
            assert submit(page, "/enroll/complete") == 200
            login(page, "newcomer", first_password)
            assert 'class="badge good">Confirmed<' in context.request.get(public + "/account").text()
            assert submit(page, "/logout") == 303
            # The link works once; opened again, it says so and offers Sign in and Forgot password.
            open_welcome_link(page, link(welcome))
            used_welcome_link(page)
            print("PASS: new-person creation sends a welcome link when asked; the welcome page verifies email, enforces the length and common-password rules and the 64-character boundary, sets the first password, and rejects replay.", flush=True)

            # An administrator asks bob to verify his address; he confirms with his current password.
            assert api("/users/bob/email-verifications", method="POST")["email"] == "bob@example.test"
            check = message("bob@example.test", "Confirm your email address")
            assert "Do not open the link" in check["body"]
            try:
                api("/users/bob/email-verifications", method="POST")
                raise AssertionError("a second verification email while one waits")
            except urllib.error.HTTPError as refused:
                assert refused.code == 409
            page.goto(link(check))
            page.locator("#mail-confirm").click()
            page.get_by_text("Email address confirmed").wait_for()
            login(page, "bob", INITIAL)
            assert 'class="badge good">Confirmed<' in context.request.get(public + "/account").text()
            assert submit(page, "/logout") == 303
            print("PASS: an administrator's verification email waits once; bob's link verifies from its button and his password stays.", flush=True)

            print("Waiting for the normal one-minute email allowance.", flush=True)
            time.sleep(61)
            assert capture.message("bob@example.test", "Set your password") is None
            api("/users/bob/password-resets", method="POST")
            invitation = message("bob@example.test", "Set your password")
            # bob's password was put in the directory, not chosen in Grant,
            # so his link opens the welcome page; alice's opened the reset page.
            assert "/enroll#token=" in link(invitation)
            open_welcome_link(page, link(invitation))
            assert submit(page, "/enroll/prove") == 303
            page.locator('[name="new_password"]').fill(INVITED)
            page.locator('[name="confirmation"]').fill(INVITED)
            assert submit(page, "/enroll/complete") == 200
            login(page, "bob", INITIAL, 401)
            login(page, "bob", INVITED)
            assert 'class="badge good">Confirmed<' in context.request.get(public + "/account").text()
            assert submit(page, "/logout") == 303
            open_welcome_link(page, link(invitation))
            used_welcome_link(page)
            print("PASS: an administrator's set-password link works once, keeps the mailbox verified, and enables LDAP login.", flush=True)

            # A person requests a role a service offers from My account; the usual approvers decide.
            api("/roles", {"type": "role", "name": "r_browser_user", "display_name": "Browser user", "description": "Uses the browser fixture."})
            api("/services", {"type": "service", "name": "browser", "display_name": "Browser service", "description": "A service for this test.", "url": "https://browser.example.test"})
            api("/services/browser/roles/r_browser_user", method="PUT")
            login(page, "bob", INVITED)
            page.get_by_role("link", name="Services", exact=True).click()
            page.wait_for_url(public + "/account/services")
            main = page.locator("main").inner_text()
            assert "Browser service" in main and "Browser user" in main and "A service for this test." in main
            def service_status(status):
                revision = api("/services/browser")["revision"]
                api("/services/browser", {"status": status}, method="PATCH",
                    headers={"Content-Type": "application/merge-patch+json", "If-Match": '"service-%d"' % revision})

            page.locator("details.asking > summary").first.click()
            assert submit(page, "/account/services/request") == 200
            page.get_by_text("Request sent. You get access once it is approved.").wait_for()
            # The request stays in Your requests, and can be withdrawn, after its service is disabled.
            service_status("disabled")
            page.goto(public + "/account/services")
            page.get_by_text("No services yet.").wait_for()
            page.goto(public + "/account/requests")
            assert "Browser user" in page.locator("section", has=page.get_by_role("heading", name="Waiting for approval")).inner_text()
            page.get_by_role("link", name="Browser user").click()
            page.get_by_role("heading", name="Browser user", exact=True).wait_for()
            assert submit(page, page.url.removeprefix(public) + "/withdraw") == 303
            page.get_by_text("Request withdrawn.").wait_for()
            page.get_by_text("Cancelled").first.wait_for()
            service_status("active")
            page.goto(public + "/account/services")
            page.locator("details.asking > summary").first.click()
            assert submit(page, "/account/services/request") == 200
            pending = [r for r in api("/access-requests")["access_requests"]
                       if r["subject"] == "bob" and r["target"]["name"] == "r_browser_user" and r["status"] == "pending"]
            assert len(pending) == 1 and pending[0]["requester"] == "bob"
            api("/access-requests/" + pending[0]["uid"] + "/decisions", {"type": "approval_decision", "decision": "approve"})
            page.goto(public + "/account/services")
            page.get_by_text("You have this").wait_for()
            # A role held until a day can be kept longer, not asked for again.
            asks = [t.strip() for t in page.locator("details.asking > summary").all_inner_texts()]
            assert all(t == "Ask to keep it longer" for t in asks), asks
            assert submit(page, "/logout") == 303
            print("PASS: My account lists services and the person's requests; they request a role, withdraw it on its page after the service is disabled, and an approval grants it.", flush=True)

            # A group turns self-service password reset off for bob: Forgot
            # password emails him why instead of a link, My account says so,
            # an emailed reset is refused, and a reset link the administrator
            # is shown once lets him back in.
            # Another visitor: the journeys above used up most of 127.0.0.1's
            # sign-in pages for these 10 minutes.
            VISITOR["address"] = "127.0.0.2"
            api("/groups", {"type": "group", "name": "g_browser_admins", "display_name": "Browser administrators", "description": ""})
            revision = api("/groups/g_browser_admins")["revision"]
            api("/groups/g_browser_admins", {"self_service_password_reset": False}, method="PATCH",
                headers={"Content-Type": "application/merge-patch+json", "If-Match": '"group-%d"' % revision})
            api("/groups/g_browser_admins/memberships/bob", method="PUT")
            reason = "Browser administrators (g_browser_admins) — directly"
            page.goto(public + "/forgot-password")
            page.locator('[name="username"]').fill("bob")
            assert submit(page, "/forgot-password") == 202
            notice = message("bob@example.test", "Your password was not reset")
            assert reason in notice["body"] and "#token=" not in notice["body"]
            login(page, "bob", INVITED)
            page.goto(public + "/account/password")
            assert reason in page.locator("main").inner_text()
            assert submit(page, "/logout") == 303
            try:
                api("/users/bob/password-resets", method="POST")
                raise AssertionError("an emailed reset for someone whose self-service reset is off")
            except urllib.error.HTTPError as refused:
                assert refused.code == 409
            handed = api("/users/bob/reset-links", method="POST")
            assert handed["notified"] and handed["link"].startswith(public + "/reset-password#token=")
            open_reset_link(page, handed["link"])
            assert submit(page, "/reset-password/prove") == 303
            page.locator('[name="new_password"]').fill(HANDED)
            page.locator('[name="confirmation"]').fill(HANDED)
            assert submit(page, "/reset-password/complete") == 200
            login(page, "bob", INVITED, 401)
            login(page, "bob", HANDED)
            assert submit(page, "/logout") == 303
            made = message("bob@example.test", "A password reset link was made for your account")
            assert "#token=" not in made["body"] and "administrator" in made["body"]
            open_reset_link(page, handed["link"])
            page.get_by_text("This link has already been used.").wait_for()
            print("PASS: with self-service reset off, Forgot password emails the reason, not a link; the administrator's one-time reset link sets the password.", flush=True)
        finally:
            browser.close()


def main():
    os.chdir(ROOT)
    containers = []
    process = None
    # Do not inherit any production Grant configuration or mail settings.
    environment = {k: v for k, v in os.environ.items() if not k.startswith("GRANT_")}
    with tempfile.TemporaryDirectory(prefix="grant-account-browser-") as directory, contextlib.ExitStack() as cleanup:
        work = Path(directory)

        def container(image, *args):
            name = "grant-browser-" + uuid.uuid4().hex[:12]
            cid = command("docker", "run", "--pull=never", "--rm", "-d", "--name", name, *args, image)
            containers.append(cid)
            cleanup.callback(lambda: subprocess.run(["docker", "rm", "-f", "-v", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            return cid

        postgres = container("postgres:18", "-e", "POSTGRES_DB=grant_account_browser_test", "-e", "POSTGRES_USER=grant_test",
                             "-e", "POSTGRES_PASSWORD=grant_test_only", "-p", "127.0.0.1::5432")
        native = container(DIRECTORY_IMAGE, "--user", "0:0", "--volume", "/data", "--hostname", "localhost", "-e", "DS_DM_PASSWORD=grant-spike-directory-manager-only",
                           "-e", "DS_SUFFIX_NAME=dc=account-spike,dc=test", "-e", "DS_MEMORY_PERCENTAGE=5", "-p", "127.0.0.1::3636")
        wait_for(lambda: subprocess.run(["docker", "exec", postgres, "pg_isready", "-U", "grant_test"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0, "PostgreSQL")
        native_ready = "import ldap; c=ldap.initialize('ldaps://localhost:3636'); c.set_option(ldap.OPT_NETWORK_TIMEOUT,1); c.set_option(ldap.OPT_X_TLS_CACERTFILE,'/data/config/ca.crt'); c.set_option(ldap.OPT_X_TLS_REQUIRE_CERT,ldap.OPT_X_TLS_DEMAND); c.set_option(ldap.OPT_X_TLS_NEWCTX,0); c.simple_bind_s('cn=Directory Manager','grant-spike-directory-manager-only'); c.unbind_s()"
        wait_for(lambda: subprocess.run(["docker", "exec", native, "python3", "-c", native_ready], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0, "389 DS")

        def in_directory(username):
            probe = native_ready.replace("c.unbind_s()", "") + ("found=c.search_s('ou=people,dc=account-spike,dc=test', ldap.SCOPE_ONELEVEL, "
                                                                 f"'(uid={username})', ['uid']); c.unbind_s(); raise SystemExit(0 if found else 1)")
            return subprocess.run(["docker", "exec", native, "python3", "-c", probe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

        def directory(script):
            return subprocess.run(["docker", "exec", native, "python3", "-c", native_ready.replace("c.unbind_s()", "") + script + "; c.unbind_s()"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        setup = command("docker", "exec", "-i", "-e", "GRANT_389DS_FIXTURE=disposable", native, "python3", "-", input=(ROOT / "test/fixtures/389ds-setup.py").read_text())
        policy_dn = next(line.split("=", 1)[1] for line in setup.splitlines() if line.startswith("POLICY_DN="))
        command("docker", "cp", native + ":/data/config/ca.crt", str(work / "ldap-ca.crt"))
        native_port = command("docker", "port", native, "3636/tcp").rsplit(":", 1)[1]
        pg_port = command("docker", "port", postgres, "5432/tcp").rsplit(":", 1)[1]
        command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", str(work / "smtp-key.pem"), "-out", str(work / "smtp-cert.pem"), stderr=subprocess.DEVNULL)
        capture = Capture(work / "smtp-cert.pem", work / "smtp-key.pem")
        cleanup.callback(capture.server_close)
        cleanup.callback(capture.shutdown)
        threading.Thread(target=capture.serve_forever, daemon=True).start()
        proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        proxy.backend = port()
        proxy.public_host = "127.0.0.1:" + str(proxy.server_port)
        public = "http://" + proxy.public_host
        cleanup.callback(proxy.server_close)
        cleanup.callback(proxy.shutdown)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        management_port = port()
        management = "http://localhost:" + str(management_port)
        environment["SSL_CERT_FILE"] = str(work / "smtp-cert.pem")
        q = json.dumps  # a JSON string is a valid double-quoted YAML string
        settings = f"""
database:
  url: {q(f"postgres://grant_test:grant_test_only@127.0.0.1:{pg_port}/grant_account_browser_test?sslmode=disable")}
ldap:
  url: {q(f"ldaps://localhost:{native_port}")}
  ca_file: {q(str(work / "ldap-ca.crt"))}
  bind_dn: uid=grant,ou=system,dc=account-spike,dc=test
  bind_password: fixture grant cedar bridge 46
  users_base_dn: ou=people,dc=account-spike,dc=test
  service_accounts_base_dn: ou=services,dc=account-spike,dc=test
  groups_base_dn: ou=groups,dc=account-spike,dc=test
  password_policy_dn: {q(policy_dn)}
  sync:
    interval: 10s
management_ui:
  public_url: {q(management)}
  listen:
    port: {management_port}
  admin_password: grant-admin-browser-fixture
  sign_in:
    method: ldap
"""
        selfservice_ui = f"""selfservice_ui:
  public_url: {q(public)}
  listen:
    port: {proxy.backend}
  trusted_proxies:
    - 127.0.0.1/32
  sign_in:
    method: ldap
  mail:
    from: grant@example.test
    smtp: {q(f"localhost:{capture.server_address[1]}")}
    tls: implicit
"""
        config = work / "grant.yaml"
        binary = work / "grant"
        command("go", "build", "-o", str(binary), "./cmd/grant")

        def grant(*args):
            return command(str(binary), "--config", str(config), *args, env=environment, stderr=subprocess.STDOUT)

        log = cleanup.enter_context((work / "grant.log").open("w+"))

        def stop():
            nonlocal process
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    assert process.wait(timeout=15) == 0
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise

        cleanup.callback(stop)

        def restart():
            nonlocal process
            stop()
            process = subprocess.Popen([str(binary), "--config", str(config), "serve"], env=environment, stdout=log, stderr=log)
            wait_for(lambda: urllib.request.urlopen(management + "/api/v1/health", timeout=1).status == 200, "Grant startup")

        def api(path, body=None, method=None, headers=None):
            data = json.dumps(body).encode() if body is not None else None
            request = urllib.request.Request(management + "/api/v1" + path, data=data, method=method,
                                             headers={"Authorization": "Bearer " + token, "Content-Type": "application/json", "Idempotency-Key": "browser-" + uuid.uuid4().hex, **(headers or {})})
            with urllib.request.urlopen(request, timeout=10) as response:
                data = response.read()
                return json.loads(data) if data else None

        try:
            # Creating alice and bob sends no email; the journeys start from
            # their directory passwords.
            config.write_text(settings)
            restart()
            # Grant creates its administrator on first start.
            token_output = grant("admin", "create-token")
            token = next(line.split("=", 1)[1] for line in token_output.splitlines() if line.startswith("GRANT_API_TOKEN="))
            for username in ("alice", "bob"):
                api("/users", {"type": "user", "username": username, "display_name": username, "email": username + "@example.test"})
            # The fixture's alice and bob are not Grant's entries, whatever
            # they are called. Grant makes its own, which start without a
            # password; the journeys' starting passwords are set on those.
            take_over(management, "grant-admin-browser-fixture")
            people = "ou=people,dc=account-spike,dc=test"
            for username in ("alice", "bob"):
                wait_for(lambda: directory(f"found=c.search_s('{people}', ldap.SCOPE_ONELEVEL, '(&(uid={username})(uidNumber=*))', ['uid']); assert found"),
                         "Grant's own entry for " + username)
                assert directory(f"c.modify_s('uid={username},{people}', [(ldap.MOD_REPLACE, 'userPassword', [{INITIAL!r}.encode()])])")
            assert not directory("found=c.search_s('dc=account-spike,dc=test', ldap.SCOPE_SUBTREE, '(|(uid=service-fixture)(cn=fixture-group))', ['dn']); assert found")
            config.write_text(settings + selfservice_ui)
            restart()
            journeys(public, capture, grant, restart, api, in_directory)
            grant("admin", "revoke-token")
            print("PASS: all account browser journeys used the actual Grant process, verified TLS LDAP/SMTP, and local-only synthetic mail.", flush=True)
        except Exception:
            log.flush()
            print((work / "grant.log").read_text())
            raise


if __name__ == "__main__":
    main()
