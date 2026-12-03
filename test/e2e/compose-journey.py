#!/usr/bin/env python3
"""Checks a running copy of the example stack; test/compose.sh runs it.

It drives both sites over HTTP, reads the database through docker exec, and
sends one test email, only to that copy's Mailpit and only after checking
Mailpit cannot forward it.
"""
import email.message
import html.parser
import http.client
import http.cookiejar
import json
from pathlib import Path
import re
import smtplib
import subprocess
import sys
import time
import urllib.parse
import urllib.request

# MODE is fresh, preserved, reseeded or empty; the rest are container IDs,
# published host:port addresses.
MODE, PROJECT, POSTGRES, MAILPIT, CORE, MANAGEMENT, PUBLIC, SMTP, INBOX = sys.argv[1:]
ORIGIN = "http://localhost:" + MANAGEMENT.rsplit(":", 1)[1]
PUBLIC_ORIGIN = "http://127.0.0.1:" + PUBLIC.rsplit(":", 1)[1]
MAIL_URL = "http://" + INBOX
PASSWORD = "Compose synthetic cedar tree 84!"
SUBJECT = "Grant disposable Compose capture"


def run(args, text=None):
    result = subprocess.run(args, input=text, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError("Compose fixture command failed: " + result.stderr.strip())
    return result.stdout.strip()


def sql(statement):
    return run(["docker", "exec", "-i", POSTGRES, "psql", "-XAt", "-v", "ON_ERROR_STOP=1",
                "-U", "grant_dev", "-d", "grant_dev"], statement)


def mailbox():
    with urllib.request.urlopen(MAIL_URL + "/api/v1/messages", timeout=5) as response:
        return json.load(response)


class Forms(html.parser.HTMLParser):
    def __init__(self, body):
        super().__init__()
        self.forms, self.current = {}, None
        self.feed(body)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.current = {}
            self.forms[attrs["action"]] = self.current
        if tag == "input" and self.current is not None and "name" in attrs:
            self.current[attrs["name"]] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


def make_browser(origin):
    cookies = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cookies))

    def request(path, values=None, headers=None):
        payload = urllib.parse.urlencode(values).encode() if values is not None else None
        req = urllib.request.Request(origin + path, data=payload, headers=headers or {})
        if payload is not None:
            req.add_header("Origin", origin)
        with opener.open(req, timeout=10) as response:
            assert response.status == 200
            return response.read().decode()
    return request, cookies


def probe(address, path, host=None, headers=None):
    url = urllib.parse.urlsplit(address)
    connection = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
    connection.request("GET", path, headers={"Host": host or url.netloc, **(headers or {})})
    response = connection.getresponse()
    body = response.read().decode()
    status = response.status
    connection.close()
    return status, body


def browser():
    request, cookies = make_browser(ORIGIN)
    login = Forms(request("/login?next=/groups")).forms["/login"]
    login.update(username="alice", password=PASSWORD)
    groups = request("/login", login)
    assert 'href="/my-account"' not in groups and "Sign out" in groups
    assert cookies and all(not cookie.secure for cookie in cookies), "Loopback HTTP must support management cookies"

    public, public_cookies = make_browser(PUBLIC_ORIGIN)
    login = Forms(public("/login")).forms["/login"]
    login.update(username="alice", password=PASSWORD)
    body = public("/login", login)
    assert 'href="/account/profile"' in body
    body = public("/account/profile")
    assert "/account/profile" in Forms(body).forms
    assert public_cookies and all(not cookie.secure for cookie in public_cookies)
    profile = Forms(body).forms["/account/profile"]
    profile["display_name"] = "Compose public profile"
    public("/account/profile", profile)
    assert sql("SELECT display_name FROM users WHERE username='alice'") == "Compose public profile"

    # alice owns root in the demo. That role still cannot expose management
    # routes through the selfservice listener or expand its session audience.
    assert sql("SELECT count(*) FROM domain_owners o JOIN users u ON u.id=o.user_id "
               "JOIN domains d ON d.id=o.domain_id WHERE u.username='alice' AND d.parent_id IS NULL") == "1"
    public_cookie = "; ".join(cookie.name + "=" + cookie.value for cookie in public_cookies)
    management_cookie = "; ".join(cookie.name + "=" + cookie.value for cookie in cookies)
    for path in ("/users", "/ldap", "/api/v1/users", "/login/break-glass", "/my-account"):
        assert probe(PUBLIC_ORIGIN, path, headers={"Cookie": public_cookie})[0] == 404
    assert probe(PUBLIC_ORIGIN, "/account", headers={"Cookie": management_cookie})[0] == 303
    assert probe(ORIGIN, "/my-account", headers={"Cookie": public_cookie})[0] == 404

    body = public("/account/profile")
    profile = Forms(body).forms["/account/profile"]
    profile["display_name"] = "Compose saved profile"
    body = public("/account/profile", profile)
    assert "Compose saved profile" in body
    assert sql("SELECT display_name FROM users WHERE username='alice'") == "Compose saved profile"
    for path in ("/my-account", "/forgot-password", "/reset-password", "/enroll"):
        assert probe(ORIGIN,path,headers={"Cookie":management_cookie})[0] == 404

    recovery,recovery_cookies=make_browser(ORIGIN)
    login=Forms(recovery("/login/break-glass?next=/groups")).forms["/login/break-glass"]
    login.update(username="administrator",password="grant-admin-dev-only")
    body=recovery("/login/break-glass",login)
    assert "administrator" in body and 'href="/my-account"' not in body
    assert recovery_cookies and all(not cookie.secure for cookie in recovery_cookies)


# Verify capture configuration before any SMTP transaction: no relay/forwarding
# environment, command-line flags or supplied config files. Mailpit can forward
# only with an explicitly supplied relay/forward configuration.
inspection = json.loads(run(["docker", "inspect", MAILPIT]))[0]
env = dict(item.split("=", 1) for item in inspection["Config"]["Env"])
assert env.get("MP_SMTP_RELAY_ALL") == "false"
assert not any((key.startswith("MP_SMTP_RELAY_") and key != "MP_SMTP_RELAY_ALL")
               or key.startswith("MP_SMTP_FORWARD_") for key in env)
assert all(mount["Destination"] == "/data" for mount in inspection["Mounts"])
assert "--smtp-allowed-recipients=^[^@]+@example[.]test$" in inspection["Args"]
assert not any("tls" in arg for arg in inspection["Args"])
assert not any("relay" in arg or "forward" in arg for arg in inspection["Args"])
for network in inspection["NetworkSettings"]["Networks"]:
    info = json.loads(run(["docker", "network", "inspect", network]))[0]
    assert info["Labels"]["com.docker.compose.project"] == PROJECT

for attempt in range(40):
    try:
        if probe(ORIGIN, "/api/v1/health")[0] == 200 and probe(PUBLIC_ORIGIN, "/ready")[0] == 204:
            break
    except (OSError, http.client.HTTPException):
        pass
    time.sleep(0.5)
else:
    raise AssertionError("HTTP interfaces did not become ready")

# Another host name on the selfservice port is sent to 127.0.0.1, and can't
# reach management routes there. Without a proxy, Grant ignores forwarding
# headers a browser sends, so they can't fake a client address.
status, _ = probe(PUBLIC_ORIGIN, "/login/break-glass", host="localhost:" + PUBLIC.rsplit(":", 1)[1])
assert status == 302
assert probe(PUBLIC_ORIGIN, "/ready", headers={"X-Forwarded-For": "198.51.100.1, 198.51.100.2",
             "X-Forwarded-Proto": "http", "X-Forwarded-Host": "untrusted.example.test"})[0] == 204
assert probe(PUBLIC_ORIGIN, "/api/v1/health")[0] == 404
core_inspection = json.loads(run(["docker", "inspect", CORE]))[0]
# Grant reads its settings from the example's grant.yaml, which it can't change.
settings = [mount for mount in core_inspection["Mounts"] if mount["Destination"] == "/etc/grant/grant.yaml"]
assert len(settings) == 1 and not settings[0]["RW"] and settings[0]["Source"].endswith("/examples/grant.yaml")
# Only management and selfservice are published, and only on loopback.
ports = {port: bindings for port, bindings in core_inspection["NetworkSettings"]["Ports"].items() if bindings}
assert set(ports) == {"8080/tcp", "8081/tcp"}
assert all(binding["HostIp"] == "127.0.0.1" for bindings in ports.values() for binding in bindings)
# One unprivileged Grant process serves both interfaces.
host_config = core_inspection["HostConfig"]
assert core_inspection["Config"]["User"] == "65532:65532"
assert not host_config.get("CapAdd")
processes = [line.split() for line in run(["docker", "top", CORE, "-eo", "pid,uid,comm"]).splitlines()[1:]]
matches = [row for row in processes if row[2] == "grant"]
assert len(matches) == 1 and matches[0][1] == "65532", "Expected one unprivileged grant process"
status = dict(line.split(":", 1) for line in Path("/proc", matches[0][0], "status").read_text().splitlines() if ":" in line)
for capability in ("CapEff", "CapPrm"):
    assert int(status[capability].strip(), 16) == 0

assert sql("SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL AND expires_at > now()") == "0"
if MODE == "empty":
    assert sql("SELECT count(*) FROM users") == "1"
    assert mailbox()["total"] == 0
    print("PASS: without the seed, Grant starts empty with only its administrator and no email")
    sys.exit(0)

assert sql("SELECT count(*) FROM users") == "3"
# One demo group; the primary and reader groups are built in.
assert sql("SELECT count(*) FROM groups WHERE NOT builtin AND NOT protected") == "1"
assert sql("SELECT count(*) FROM groups WHERE protected AND name='g_ldap_reader'") == "1"
# Dave's chat request waits for Alice to approve in management.
assert sql("SELECT count(*) FROM access_requests WHERE status='pending'") == "1"
assert sql("SELECT count(*) FROM approval_decisions") == "0"
assert sql("SELECT count(*) FROM users WHERE kind='person' AND NOT is_break_glass AND email NOT LIKE '%@example.test'") == "0"

def welcome_messages():
    messages = mailbox()["messages"]
    return [m for m in messages if m["Subject"] == "Set your Grant password"]

for attempt in range(60):
    if len(welcome_messages()) == 2:
        break
    time.sleep(.5)
else:
    raise AssertionError("Expected the seed's two set-password emails")
assert {r["Address"] for m in welcome_messages() for r in m["To"]} == {
    name + "@example.test" for name in ("alice", "dave")}

if MODE == "fresh":
    # Wait for real LDAP projection, then set the first password through the
    # welcome link using actual Grant forms, without pre-setting a shared secret.
    for attempt in range(60):
        if sql("SELECT p.state FROM account_directory_projection p JOIN users u ON u.id=p.user_id WHERE u.username='alice'") == "applied":
            break
        time.sleep(.5)
    else:
        raise AssertionError("Seeded user was not projected to LDAP")
    message = next(m for m in welcome_messages() if any(r["Address"] == "alice@example.test" for r in m["To"]))
    with urllib.request.urlopen(MAIL_URL + "/api/v1/message/" + message["ID"], timeout=5) as response:
        body = json.load(response)["Text"]
    assert "(username alice)" in body and "Do not open the link" in body
    links = re.findall(r"http://[^\s<>]+/reset-password#token=([A-Za-z0-9_-]{43})", body)
    assert len(links) == 1
    signup, _cookies = make_browser(PUBLIC_ORIGIN)
    proof = Forms(signup("/reset-password")).forms["/reset-password/prove"]
    proof["token"] = links[0]
    setup = Forms(signup("/reset-password/prove", proof)).forms["/reset-password/complete"]
    setup["new_password"] = setup["confirmation"] = PASSWORD
    signup("/reset-password/complete", setup)
    assert sql("SELECT verified_email_version=email_version FROM account_security_state s JOIN users u ON u.id=s.user_id WHERE u.username='alice'") == "t"
    browser()
    assert mailbox()["total"] == 2
    host, port = SMTP.rsplit(":", 1)
    message = email.message.EmailMessage()
    message["From"] = "grant@example.test"
    message["To"] = "capture@example.test"
    message["Subject"] = SUBJECT
    message.set_content("Stored only in the isolated Mailpit fixture.")
    with smtplib.SMTP(host, int(port), timeout=5) as smtp:
        smtp.send_message(message)
    captured = mailbox()
    assert captured["total"] == 3 and captured["messages"][0]["Subject"] == SUBJECT
    print("PASS: fresh seed, LDAP/HTTP management and selfservice profiles, signup from the seed's set-password links, credential boundaries and synthetic plaintext SMTP capture")
elif MODE == "preserved":
    assert sql("SELECT display_name FROM users WHERE username='alice'") == "Compose saved profile"
    assert mailbox()["total"] == 3
    print("PASS: profile, requests and captured mail preserved")
elif MODE == "reseeded":
    assert sql("SELECT display_name FROM users WHERE username='alice'") == "Alice"
    assert mailbox()["total"] == 2
    print("PASS: a clean database seeded again")
else:
    raise AssertionError("Unknown check mode")
