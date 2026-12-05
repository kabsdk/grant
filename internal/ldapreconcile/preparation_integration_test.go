package ldapreconcile

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	ldap "github.com/go-ldap/ldap/v3"

	"grant/internal/personpassword"
)

// readerAttributes is everything a member of g_ldap_reader may read, in the
// order the preparation script names them in its access rule.
var readerAttributes = []string{"objectClass", "cn", "sn", "givenName", "displayName", "uid", "mail", "description",
	"uidNumber", "gidNumber", "homeDirectory", "loginShell", "gecos", "member", "memberOf",
	"ou", "dc", "o", "nsAccountLock", "entryUUID", "nsUniqueId", "entryDN",
	"createTimestamp", "modifyTimestamp"}

func TestPreparedDirectoryAndAccountLock389DS(t *testing.T) {
	if os.Getenv("GRANT_NATIVE_PASSWORD_FIXTURE") != "disposable" {
		t.Skip("run test/account-password.sh")
	}
	ctx := context.Background()
	c := DefaultConfig()
	c.URL, c.CAFile = os.Getenv("GRANT_NATIVE_TEST_LDAP_URL"), os.Getenv("GRANT_NATIVE_TEST_CA")
	c.BindDN, c.BindPassword = "CN=grant,ou=setup-system,dc=account-spike,dc=test", "  Setup bind $:# É cedar 46!\nnot LDIF: safe  "
	c.UsersBaseDN = "ou=setup-people,dc=account-spike,dc=test"
	c.ServiceAccountsBaseDN = "ou=setup-services,dc=account-spike,dc=test"
	c.GroupsBaseDN = "ou=setup-groups,dc=account-spike,dc=test"
	c.AccountLockAttribute, c.AllowEmptyGroups = "nsAccountLock", true
	adminPassword := "grant-spike-directory-manager-only"
	// Run the shipped Bash script in a client container sharing the directory socket, with
	// the same embedded LDIF used by operators. An unmapped OS user can
	// prepare the directory using explicit administrator credentials over
	// LDAPI, independently of Grant's TCP LDAP transport below.
	prepare := func(apply bool, environment ...string) (string, error) {
		args := []string{"exec", "--user", "65534:65534", "-e", "GRANT_LDAP_PASSWORD=" + c.BindPassword,
			"-e", "LDAP_ADMIN_PASSWORD=" + adminPassword,
			"-e", "LDAP_ADMIN_DN=cn=Directory Manager",
			"-e", "DS_DM_PASSWORD=", "-e", "LDAP_SUFFIX=dc=account-spike,dc=test",
			"-e", "LDAP_SOCKET=/data/run/slapd-localhost.socket", "-e", "LDAP_BIND_DN=" + c.BindDN,
			"-e", "LDAP_USERS_BASE_DN=" + c.UsersBaseDN,
			"-e", "LDAP_SERVICE_ACCOUNTS_BASE_DN=" + c.ServiceAccountsBaseDN,
			"-e", "LDAP_GROUPS_BASE_DN=" + c.GroupsBaseDN}
		for _, variable := range environment {
			args = append(args, "-e", variable)
		}
		args = append(args, os.Getenv("GRANT_NATIVE_PREPARE_CONTAINER"), "bash", "/prepare-389ds.sh")
		if apply {
			args = append(args, "--apply")
		} else {
			args = append(args, "--dry-run")
		}
		output, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		return string(output), err
	}
	report, err := prepare(false)
	if err != nil || !strings.Contains(report, "Create ") {
		t.Fatalf("dry run: %v %v", report, err)
	}
	if strings.Contains(report, c.BindPassword) || strings.Contains(report, adminPassword) {
		t.Fatal("setup report exposed a credential")
	}
	root, err := Dial(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.Bind("cn=Directory Manager", "grant-spike-directory-manager-only"); err != nil {
		t.Fatal(err)
	}
	if entry, err := setupRead(root, c.UsersBaseDN); err != nil || entry != nil {
		t.Fatal("dry run created the subtree", err)
	}
	wrongAdminPassword := "Synthetic wrong administrator password 86!"
	for _, variable := range []string{"LDAP_SUFFIX=", "GRANT_LDAP_PASSWORD=", "LDAP_ADMIN_PASSWORD=",
		"LDAP_SOCKET=", "LDAP_ADMIN_DN=", "LDAP_BIND_DN=", "LDAP_USERS_BASE_DN=",
		"LDAP_SERVICE_ACCOUNTS_BASE_DN=", "LDAP_GROUPS_BASE_DN=",
		"LDAP_ADMIN_PASSWORD=" + wrongAdminPassword, "LDAP_ADMIN_DN=uid=not-the-administrator",
		"LDAP_SOCKET=ldap://localhost:3389"} {
		if report, err := prepare(true, variable); err == nil || strings.Contains(report, c.BindPassword) ||
			strings.Contains(report, adminPassword) || strings.Contains(report, wrongAdminPassword) {
			t.Fatal("invalid input or credentials were accepted, or a credential was exposed", report, err)
		}
	}
	if entry, err := setupRead(root, c.UsersBaseDN); err != nil || entry != nil {
		t.Fatal("invalid input created the subtree", err)
	}
	if report, err := prepare(true); err != nil {
		t.Fatal("apply", report, err)
	}
	if report, err := prepare(false); err != nil || strings.Contains(report, "Create ") || strings.Contains(report, "Modify ") {
		t.Fatalf("repeat setup: %v %v", report, err)
	}
	// Grant's own searches return every person and group.
	if entry, err := personEntry(root, c.BindDN, []string{"nsSizeLimit", "nsLookThroughLimit", "nsPagedSizeLimit", "nsPagedLookThroughLimit"}); err != nil ||
		len(entry.Attributes) != 4 || slices.ContainsFunc(entry.Attributes, func(a *ldap.EntryAttribute) bool { return !slices.Equal(a.Values, []string{"-1"}) }) {
		t.Fatalf("Grant's search limits: %+v %v", entry, err)
	}
	// A rule that lets anyone read is reported and left alone.
	open := `(targetattr="cn || mail")(version 3.0; acl "Synthetic anyone read"; allow (read, search) userdn="ldap:///anyone";)`
	openRule := func(change func(*ldap.ModifyRequest)) {
		t.Helper()
		request := ldap.NewModifyRequest(c.UsersBaseDN, nil)
		change(request)
		if err := root.Modify(request); err != nil {
			t.Fatal(err)
		}
	}
	openRule(func(r *ldap.ModifyRequest) { r.Add("aci", []string{open}) })
	report, err = prepare(false)
	if err != nil || !strings.Contains(report, `Note: Any client, signed in or not, can read below `+c.UsersBaseDN+` through the rule "Synthetic anyone read".`) ||
		strings.Contains(report, "Modify ") {
		t.Fatalf("an open rule was not reported, or changed: %v %v", report, err)
	}
	openRule(func(r *ldap.ModifyRequest) { r.Delete("aci", []string{open}) })
	validPassword := c.BindPassword
	c.BindPassword = "A different password that preparation must never apply 83!"
	if report, err := prepare(true); err == nil || strings.Contains(report, c.BindPassword) {
		t.Fatal("preparation accepted or exposed a changed existing credential", report, err)
	}
	c.BindPassword = validPassword
	directory, err := Connect(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	// 389 DS makes posixGroup AUXILIARY, so Grant's classes fit as shipped.
	if err := checkSchema(ctx, directory); err != nil {
		t.Fatal("schema:", err)
	}
	reader := person("setup-reader", 55002)
	reader.Kind = "service"
	alice := person("setup-alice", 55001)
	alice.Email = "setup-alice@example.test"
	desired := DesiredState{Users: []DesiredUser{alice, reader}, Groups: []DesiredGroup{
		primaryGroup(), {Name: "g_ldap_reader", GIDNumber: 2001, Usernames: []string{reader.Username}},
	}}
	if result, err := Reconcile(ctx, c, desired, directory, false); err != nil || len(result.Errors) != 0 {
		t.Fatal("create with ordinary account", result.Errors, err)
	}
	password := "Setup user password river 73!"
	dn := "uid=setup-alice," + c.UsersBaseDN
	if err := directory.SetPassword(ctx, dn, password); err != nil {
		t.Fatal("ordinary account password write", err)
	}
	bind := func() bool {
		conn, err := Dial(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.Bind(dn, password) == nil
	}
	if !bind() {
		t.Fatal("new account cannot bind")
	}
	// The sign-in timing entry is in the people subtree, so the people's local
	// password policy, and with it their storage scheme, applies to it too: a
	// wrong password for it costs the same hash comparison as for a person.
	hashScheme := func(entryDN string) string {
		t.Helper()
		entry, err := personEntry(root, entryDN, []string{"userPassword", "pwdPolicySubentry"})
		if err != nil {
			t.Fatal("read", entryDN, err)
		}
		if !equalDN(entry.GetAttributeValue("pwdPolicySubentry"), DefaultPasswordPolicyDN(c.UsersBaseDN)) {
			t.Fatal(entryDN, "is not under the people's password policy")
		}
		hash := entry.GetAttributeValue("userPassword")
		if end := strings.Index(hash, "}"); strings.HasPrefix(hash, "{") && end > 1 {
			return hash[:end+1]
		}
		t.Fatal(entryDN, "has no hashed password")
		return ""
	}
	if timing, person := hashScheme(SignInTimingDN(c.UsersBaseDN)), hashScheme(dn); timing != person {
		t.Fatalf("the sign-in timing entry's password is hashed with %s, a person's with %s", timing, person)
	}
	timingBind, err := Dial(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer timingBind.Close()
	if err := timingBind.Bind(SignInTimingDN(c.UsersBaseDN), password); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		t.Fatal("a wrong password for the sign-in timing entry was not refused as invalid credentials", err)
	}
	readerDN := "uid=setup-reader," + c.ServiceAccountsBaseDN
	readerPassword := "Setup reader password delta 58!"
	if err := directory.SetPassword(ctx, readerDN, readerPassword); err != nil {
		t.Fatal("reader password", err)
	}
	consumer, err := Dial(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer consumer.Close()
	if err := consumer.Bind(readerDN, readerPassword); err != nil {
		t.Fatal("reader bind", err)
	}
	visible, err := consumer.Search(ldap.NewSearchRequest(c.UsersBaseDN, ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases, 0, 5, false, "(uid=setup-alice)", []string{"uid", "memberOf", "userPassword"}, nil))
	if err != nil || len(visible.Entries) != 1 {
		t.Fatal("reader cannot find people", err)
	}
	if len(visible.Entries[0].GetEqualFoldAttributeValues("userPassword")) != 0 {
		t.Fatal("reader can read password hashes")
	}
	entry, err := setupRead(root, dn)
	if err != nil || !setupContains(entry.GetEqualFoldAttributeValues("memberOf"), "cn=g_iam_user,"+c.GroupsBaseDN) {
		t.Fatal("MemberOf was not enabled", err)
	}
	// Prove the local policy is effective and manageable without the setup
	// administrator, then prove setup keeps the runtime policy on a repeat run.
	native, err := NewNativePersonConfig(c, DefaultPasswordPolicyDN(c.UsersBaseDN))
	if err != nil {
		t.Fatal(err)
	}
	writer := NewNativePersonPasswordWriter(native)
	policy := personpassword.Policy{MinimumLength: 12, HistoryCount: 3}
	if err := writer.ProjectPolicy(ctx, policy); err != nil {
		t.Fatal("project policy after setup", err)
	}
	if err := writer.ObservePolicy(ctx, policy); err != nil {
		t.Fatal("observe policy after setup", err)
	}
	if report, err := prepare(true); err != nil {
		t.Fatal("repeat after policy change", report, err)
	}
	if err := writer.ObservePolicy(ctx, policy); err != nil {
		t.Fatal("setup reset the runtime password policy", err)
	}
	// Readers get named attributes only. With history on, the directory keeps
	// the hashes of earlier passwords in passwordHistory: an operational
	// attribute that a rule for everything except userPassword hands to readers.
	for _, next := range []string{"Setup user password delta 74!", "Setup user password ocean 75!"} {
		if err := directory.SetPassword(ctx, dn, next); err != nil {
			t.Fatal("password change with history", err)
		}
		password = next
	}
	if kept, err := personEntry(root, dn, []string{"passwordHistory"}); err != nil || len(kept.GetEqualFoldAttributeValues("passwordHistory")) == 0 {
		t.Fatal("the directory kept no password history to protect", err)
	}
	// Each reader search uses a connection of its own, so the directory
	// evaluates the access rules as they are at that moment.
	readerSearch := func(base, filter string, attributes ...string) []*ldap.Entry {
		t.Helper()
		conn, err := Dial(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.Bind(readerDN, readerPassword); err != nil {
			t.Fatal("reader bind", err)
		}
		result, err := conn.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			0, 5, false, filter, attributes, nil))
		if err != nil {
			t.Fatal("reader search", filter, err)
		}
		return result.Entries
	}
	suffix := "dc=account-spike,dc=test"
	everything := "(|(objectClass=*)(objectClass=ldapsubentry))"
	readerSees := func(stage string) {
		t.Helper()
		// Applications find a person with the filter in connecting-services.md,
		// then read the person's and the group's attributes.
		memberOf := func(group string) string {
			return "(&(objectClass=inetOrgPerson)(uid=setup-alice)(memberOf=cn=" + group + "," + c.GroupsBaseDN + "))"
		}
		needed := []string{"uid", "cn", "mail", "uidNumber", "gidNumber", "memberOf"}
		found := readerSearch(c.UsersBaseDN, memberOf("g_iam_user"), needed...)
		if len(found) != 1 || !equalDN(found[0].DN, dn) {
			t.Fatal(stage, "reader cannot find a group's member with a memberOf filter")
		}
		for _, name := range needed {
			if len(found[0].GetEqualFoldAttributeValues(name)) == 0 {
				t.Fatal(stage, "reader cannot read", name)
			}
		}
		if len(readerSearch(c.UsersBaseDN, memberOf("g_ldap_reader"), "uid")) != 0 {
			t.Fatal(stage, "reader's memberOf filter matched a person outside the group")
		}
		group := readerSearch(c.GroupsBaseDN, "(&(objectClass=groupOfNames)(cn=g_iam_user))", "cn", "member")
		if len(group) != 1 || group[0].GetAttributeValue("cn") != "g_iam_user" ||
			!setupContains(group[0].GetEqualFoldAttributeValues("member"), dn) {
			t.Fatal(stage, "reader cannot read a group's name and members")
		}
		// Password hashes, current and earlier, can be neither read nor found.
		for _, entry := range readerSearch(suffix, everything, "userPassword", "passwordHistory") {
			if len(entry.Attributes) != 0 {
				t.Fatal(stage, "reader can read password hashes on", entry.DN)
			}
		}
		if len(readerSearch(suffix, "(|(userPassword=*)(passwordHistory=*))", "1.1")) != 0 {
			t.Fatal(stage, "reader can search for password hashes")
		}
		// A request for every user and operational attribute returns named ones only.
		operational := false
		for _, entry := range readerSearch(suffix, everything, "*", "+") {
			for _, attribute := range entry.Attributes {
				if !slices.ContainsFunc(readerAttributes, func(name string) bool { return strings.EqualFold(name, attribute.Name) }) {
					t.Fatal(stage, "reader can read", attribute.Name, "on", entry.DN)
				}
				operational = operational || strings.EqualFold(attribute.Name, "createTimestamp")
			}
		}
		if !operational {
			t.Fatal(stage, "reader's search returned no operational attributes at all")
		}
	}
	readers := `(version 3.0; acl "Grant LDAP readers"; allow (read, search, compare) groupdn="ldap:///cn=g_ldap_reader,` + c.GroupsBaseDN + `";)`
	readerRule := `(targetattr="` + strings.Join(readerAttributes, " || ") + `")` + readers
	earlierRule := `(targetattr!="userPassword")` + readers
	otherRule := `(targetattr="description")(version 3.0; acl "Kept by preparation"; allow (read) userdn="ldap:///uid=another-application,ou=setup-system,` + suffix + `";)`
	prepared := setupRules(t, root, suffix)
	if !slices.Contains(prepared, readerRule) || slices.Contains(prepared, earlierRule) {
		t.Fatal("preparation installed another reader rule", prepared)
	}
	readerSees("after preparation")
	// A directory prepared by the earlier script has the earlier rule, and one
	// set up from the v0.1.3 or v0.1.4 guide has the same rule under the name
	// those guides gave it. A rerun replaces exactly those values and keeps
	// the suffix's other access rules.
	handRule := strings.Replace(earlierRule, "Grant LDAP readers", "LDAP readers read the directory", 1)
	install := ldap.NewModifyRequest(suffix, nil)
	install.Delete("aci", []string{readerRule})
	install.Add("aci", []string{earlierRule, handRule, otherRule})
	if err := root.Modify(install); err != nil {
		t.Fatal("install the earlier reader rule", err)
	}
	earlier := setupRules(t, root, suffix)
	if exposed := readerSearch(dn, "(objectClass=*)", "passwordHistory"); len(exposed) != 1 ||
		len(exposed[0].GetEqualFoldAttributeValues("passwordHistory")) == 0 {
		t.Fatal("the earlier rule hid the password history, so the checks on its replacement prove nothing")
	}
	report, err = prepare(false)
	if err != nil || strings.Count(report, "Modify ") != 3 || strings.Contains(report, "Create ") ||
		!strings.Contains(report, "Modify "+suffix+": aci\n") ||
		strings.Count(report, "Modify "+suffix+": aci (remove an earlier value)\n") != 2 {
		t.Fatalf("dry run over the earlier reader rule: %v %v", report, err)
	}
	if !slices.Equal(setupRules(t, root, suffix), earlier) {
		t.Fatal("dry run changed the suffix's access rules")
	}
	if report, err := prepare(true); err != nil || !strings.Contains(report, "Changed: yes\n") {
		t.Fatal("replace the earlier reader rule", report, err)
	}
	want := append(slices.Clone(prepared), otherRule)
	slices.Sort(want)
	if replaced := setupRules(t, root, suffix); !slices.Equal(replaced, want) {
		t.Fatal("a rerun did not leave a fresh preparation's rules beside the other rule", replaced)
	}
	if report, err := prepare(true); err != nil || !strings.Contains(report, "Changed: no\n") {
		t.Fatal("repeat after replacing the earlier reader rule", report, err)
	}
	readerSees("after replacing the earlier rule")
	desired.Users[0].Status = "disabled"
	if result, err := Reconcile(ctx, c, desired, directory, false); err != nil || len(result.Errors) != 0 || bind() {
		t.Fatal("disabled account still binds", result.Errors, err)
	}
	desired.Users[0].Status = "active"
	if result, err := Reconcile(ctx, c, desired, directory, false); err != nil || len(result.Errors) != 0 || !bind() {
		t.Fatal("enabled account cannot bind", result.Errors, err)
	}
	// An existing incompatible association must be reported before applying
	// any new configuration, rather than overwritten by setup.
	request := ldap.NewModifyRequest("cn=nsPwPolicy_CoS,"+c.UsersBaseDN, nil)
	request.Replace("cosTemplateDn", []string{"cn=other," + c.UsersBaseDN})
	if err := root.Modify(request); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(true); err == nil {
		t.Fatal("setup accepted an incompatible policy association")
	}
}

func setupRead(conn *ldap.Conn, dn string) (*ldap.Entry, error) {
	result, err := conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 10, false, "(objectClass=*)", []string{"*"}, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return result.Entries[0], nil
}

// setupRules returns the access rules stored on one entry, sorted.
func setupRules(t *testing.T, conn *ldap.Conn, dn string) []string {
	t.Helper()
	entry, err := personEntry(conn, dn, []string{"aci"})
	if err != nil {
		t.Fatal("read access rules", dn, err)
	}
	rules := entry.GetEqualFoldAttributeValues("aci")
	slices.Sort(rules)
	return rules
}

func setupContains(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(value, want) || equalDN(value, want) {
			return true
		}
	}
	return false
}
