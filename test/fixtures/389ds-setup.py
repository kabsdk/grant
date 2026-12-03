#!/usr/bin/env python3
"""Sets up a throwaway 389 DS container for the native-password tests.

test/account-password.sh and test/e2e/account-browser.py pipe this into
`docker exec ... python3 -` on a fresh container they own. It creates the
tree, the people alice and bob, a service account, a group, Grant's one
directory account, and a password policy for people, then prints the policy's
DN as POLICY_DN=... for the test to use.
"""

import os
import subprocess
import sys

import ldap


BASE = "dc=account-spike,dc=test"
PEOPLE = "ou=people," + BASE
GRANT = "uid=grant,ou=system," + BASE
ALICE = "uid=alice," + PEOPLE
BOB = "uid=bob," + PEOPLE
SERVICE = "uid=service-fixture,ou=services," + BASE
GROUP = "cn=fixture-group,ou=groups," + BASE
INITIAL = "original orbit fern harbor 19"
GRANT_PASSWORD = "fixture grant cedar bridge 46"


def connect(dn, password):
    conn = ldap.initialize("ldaps://localhost:3636")
    conn.set_option(ldap.OPT_X_TLS_CACERTFILE, "/data/config/ca.crt")
    conn.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_DEMAND)
    conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 5)
    conn.set_option(ldap.OPT_TIMEOUT, 5)
    conn.set_option(ldap.OPT_X_TLS_NEWCTX, 0)
    try:
        conn.simple_bind_s(dn, password)
    except Exception:
        conn.unbind_s()
        raise
    return conn


def dsconf(*args):
    result = subprocess.run(["dsconf", "localhost", *args], capture_output=True, timeout=20)
    if result.returncode:
        raise RuntimeError("dsconf " + " ".join(args[:2]) + " failed")


def add(conn, dn, attributes):
    conn.add_s(dn, [(name, [value.encode() for value in values]) for name, values in attributes.items()])


def person(conn, dn, uid, password):
    add(conn, dn, {"objectClass": ["top", "person", "organizationalPerson", "inetOrgPerson"],
                   "uid": [uid], "cn": [uid], "sn": [uid], "userPassword": [password]})


def main():
    if os.environ.get("GRANT_389DS_FIXTURE") != "disposable":
        raise RuntimeError("only for a throwaway container: set GRANT_389DS_FIXTURE=disposable")
    root = connect("cn=Directory Manager", os.environ["DS_DM_PASSWORD"])
    try:
        dsconf("backend", "create", "--suffix", BASE, "--be-name", "account-spike")
        add(root, BASE, {"objectClass": ["top", "domain"], "dc": ["account-spike"]})
        for branch in ("people", "system", "services", "groups"):
            add(root, "ou=" + branch + "," + BASE, {"objectClass": ["top", "organizationalUnit"], "ou": [branch]})
        person(root, ALICE, "alice", INITIAL)
        person(root, BOB, "bob", INITIAL)
        person(root, SERVICE, "service-fixture", INITIAL)
        person(root, GRANT, "grant", GRANT_PASSWORD)
        add(root, GROUP, {"objectClass": ["top", "groupOfNames"], "cn": ["fixture-group"], "member": [BOB]})

        # Grant's account is an ordinary entry, so 389 DS applies the password
        # policy to what it writes. It manages people, service accounts and
        # groups; people can't write their own password directly.
        for branch in ("people", "services", "groups"):
            rule = ('(targetattr="*")(version 3.0; acl "Grant manages ' + branch + '"; '
                    'allow (all) userdn="ldap:///' + GRANT + '";)')
            root.modify_s("ou=" + branch + "," + BASE, [(ldap.MOD_ADD, "aci", [rule.encode()])])
        rule = '(targetattr="userPassword")(version 3.0; acl "No direct self writes"; deny (write) userdn="ldap:///self";)'
        root.modify_s(PEOPLE, [(ldap.MOD_ADD, "aci", [rule.encode()])])

        dsconf("pwpolicy", "set", "--pwdlocal", "on", "--pwpinheritglobal", "off")
        dsconf("localpwp", "addsubtree", PEOPLE,
               "--pwdminlen", "15", "--pwdchecksyntax", "on",
               "--pwdmincatagories", "0", "--pwdmindigits", "0",
               "--pwdminuppers", "0", "--pwdminlowers", "0", "--pwdminspecials", "0",
               "--pwdhistory", "on", "--pwdhistorycount", "3", "--pwdminage", "0",
               "--pwdmustchange", "off", "--pwdexpire", "off", "--pwdlockout", "off")
        policy = root.search_s(ALICE, ldap.SCOPE_BASE, attrlist=["pwdPolicySubentry"])[0][1]["pwdPolicySubentry"][0]
        print("POLICY_DN=" + policy.decode(), flush=True)
    finally:
        root.unbind_s()


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        # Never print LDAP error details: they can carry passwords.
        message = str(err) if isinstance(err, RuntimeError) else type(err).__name__
        print("FAIL " + message, file=sys.stderr)
        sys.exit(1)
