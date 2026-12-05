package ldapreconcile

import (
	"context"
	"fmt"
	"sort"
	"strings"

	ldap "github.com/go-ldap/ldap/v3"
)

type LDAPDirectory struct {
	config Config
	conn   *ldap.Conn
}

func Connect(ctx context.Context, config Config) (Directory, error) {
	conn, err := Dial(ctx, config)
	if err != nil {
		return nil, err
	}
	if err := conn.Bind(config.BindDN, config.BindPassword); err != nil {
		conn.Close()
		return nil, fmt.Errorf("bind: %w", err)
	}
	return &LDAPDirectory{config: config, conn: conn}, nil
}

func (d *LDAPDirectory) Close() {
	if d != nil && d.conn != nil {
		d.conn.Close()
	}
}

// ListUsers returns every entry below the people and service-account bases
// that the user filter matches, whoever made it. An entry without exactly one
// username has none here, and so can never be taken for one of Grant's.
// EntryID is an entry's entryUUID, or 389 DS's nsUniqueId, which stay with
// the entry until it is deleted; "missing" when there is no entry.
func (d *LDAPDirectory) EntryID(ctx context.Context, dn string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	result, err := d.conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1,
		int(d.config.OperationTimeout.Seconds()), false, "(objectClass=*)", []string{"entryUUID", "nsUniqueId"}, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return "missing", nil
	}
	if err != nil || len(result.Entries) != 1 {
		return "", fmt.Errorf("read %s: %v", dn, err)
	}
	if id := result.Entries[0].GetAttributeValue("entryUUID"); id != "" {
		return id, nil
	}
	return result.Entries[0].GetAttributeValue("nsUniqueId"), nil
}

func (d *LDAPDirectory) ListUsers(ctx context.Context) ([]ObservedUser, error) {
	bases := []string{d.config.UsersBaseDN}
	if !d.config.sharedUserBase() {
		bases = append(bases, d.config.ServiceAccountsBaseDN)
	}
	managed := d.managedAttributes()
	attributes := append([]string{"objectClass", d.config.UsernameAttribute}, managed...)
	var users []ObservedUser
	seen := map[string]bool{}
	for _, base := range bases {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		request := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			0, int(d.config.OperationTimeout.Seconds()), false, d.config.UserFilter, attributes, nil)
		result, err := d.conn.SearchWithPaging(request, d.config.PageSize)
		if err != nil {
			return nil, fmt.Errorf("search users below %s: %w", base, err)
		}
		for _, entry := range result.Entries {
			if seen[normalizeDN(entry.DN)] {
				continue
			}
			seen[normalizeDN(entry.DN)] = true
			users = append(users, d.observeUser(entry, managed))
		}
	}
	return users, nil
}

// ReadUser returns the entry at dn as ListUsers would, but whether or not the
// user filter matches it.
func (d *LDAPDirectory) ReadUser(ctx context.Context, dn string) (ObservedUser, bool, error) {
	if err := ctx.Err(); err != nil {
		return ObservedUser{}, false, err
	}
	managed := d.managedAttributes()
	request := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, int(d.config.OperationTimeout.Seconds()),
		false, "(objectClass=*)", append([]string{"objectClass", d.config.UsernameAttribute}, managed...), nil)
	result, err := d.conn.Search(request)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return ObservedUser{}, false, nil
	}
	if err != nil {
		return ObservedUser{}, false, fmt.Errorf("read %s: %w", dn, err)
	}
	if len(result.Entries) != 1 {
		return ObservedUser{}, false, nil
	}
	return d.observeUser(result.Entries[0], managed), true, nil
}

// ReadDescription returns the description values of the entry at dn, and
// false when there is no entry.
func (d *LDAPDirectory) ReadDescription(ctx context.Context, dn string) ([]string, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	request := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, int(d.config.OperationTimeout.Seconds()),
		false, "(objectClass=*)", []string{"description"}, nil)
	result, err := d.conn.Search(request)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", dn, err)
	}
	if len(result.Entries) != 1 {
		return nil, false, nil
	}
	return result.Entries[0].GetAttributeValues("description"), true, nil
}

// managedAttributes are the attributes Grant compares on user entries,
// with the configured account lock.
func (d *LDAPDirectory) managedAttributes() []string {
	managed := append([]string(nil), managedUserAttributes...)
	if d.config.AccountLockAttribute != "" {
		managed = append(managed, d.config.AccountLockAttribute)
	}
	return managed
}

func (d *LDAPDirectory) observeUser(entry *ldap.Entry, managed []string) ObservedUser {
	user := ObservedUser{DN: entry.DN, ObjectClasses: entry.GetAttributeValues("objectClass"), Attributes: lowerAttributes(entry, managed)}
	if values := entry.GetEqualFoldAttributeValues(d.config.UsernameAttribute); len(values) == 1 {
		user.Username = values[0]
	}
	return user
}

// ListGroups returns every entry below the groups base that the group filter
// matches, whoever made it and whatever it is called.
func (d *LDAPDirectory) ListGroups(ctx context.Context) ([]ObservedGroup, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	attributes := append([]string{"objectClass", d.config.GroupNameAttribute, d.config.GroupMemberAttribute}, managedGroupAttributes...)
	request := ldap.NewSearchRequest(d.config.GroupsBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, int(d.config.OperationTimeout.Seconds()), false, d.config.GroupFilter, attributes, nil)
	result, err := d.conn.SearchWithPaging(request, d.config.PageSize)
	if err != nil {
		return nil, fmt.Errorf("search groups: %w", err)
	}
	groups := make([]ObservedGroup, 0, len(result.Entries))
	for _, entry := range result.Entries {
		members := entry.GetEqualFoldAttributeValues(d.config.GroupMemberAttribute)
		sort.Strings(members)
		group := ObservedGroup{DN: entry.DN, Members: members,
			ObjectClasses: entry.GetAttributeValues("objectClass"), Attributes: lowerAttributes(entry, managedGroupAttributes)}
		if values := entry.GetEqualFoldAttributeValues(d.config.GroupNameAttribute); len(values) == 1 {
			group.Name = values[0]
		}
		groups = append(groups, group)
	}
	return groups, nil
}

// lowerAttributes returns the wanted attributes keyed by lower-case name.
func lowerAttributes(entry *ldap.Entry, wanted []string) map[string][]string {
	out := map[string][]string{}
	for _, name := range wanted {
		if values := entry.GetEqualFoldAttributeValues(name); len(values) > 0 {
			out[strings.ToLower(name)] = values
		}
	}
	return out
}

func (d *LDAPDirectory) AddEntry(ctx context.Context, dn string, objectClasses []string, attributes map[string][]string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	request := ldap.NewAddRequest(dn, nil)
	request.Attribute("objectClass", objectClasses)
	for _, name := range sortedKeys(attributes) {
		if len(attributes[name]) > 0 {
			request.Attribute(name, attributes[name])
		}
	}
	return d.conn.Add(request)
}

func (d *LDAPDirectory) ModifyEntry(ctx context.Context, dn string, addObjectClasses []string, replace map[string][]string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	request := ldap.NewModifyRequest(dn, nil)
	if len(addObjectClasses) > 0 {
		request.Add("objectClass", addObjectClasses)
	}
	for _, name := range sortedKeys(replace) {
		request.Replace(name, replace[name])
	}
	return d.conn.Modify(request)
}

func (d *LDAPDirectory) DeleteEntry(ctx context.Context, dn string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return d.conn.Del(ldap.NewDelRequest(dn, nil))
}

func (d *LDAPDirectory) AddMembers(ctx context.Context, group ObservedGroup, members []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	request := ldap.NewModifyRequest(group.DN, nil)
	request.Add(d.config.GroupMemberAttribute, members)
	return d.conn.Modify(request)
}

func (d *LDAPDirectory) RemoveMembers(ctx context.Context, group ObservedGroup, members []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	request := ldap.NewModifyRequest(group.DN, nil)
	request.Delete(d.config.GroupMemberAttribute, members)
	return d.conn.Modify(request)
}

// SetPassword sets an entry's password and lets the directory hash it.
func (d *LDAPDirectory) SetPassword(ctx context.Context, dn, password string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return writeDirectoryPassword(d.conn, d.config, dn, "", password)
}

// writeDirectoryPassword chooses the operation before writing; a failed write
// is never retried with a different operation. 389 DS requires TLS for the
// Password Modify extension, but also hashes userPassword on ordinary Modify
// requests and enforces the local password policy for Grant's ordinary account.
func writeDirectoryPassword(conn *ldap.Conn, config Config, dn, current, next string) error {
	if config.StartTLS || strings.HasPrefix(config.URL, "ldaps://") {
		_, err := conn.PasswordModify(ldap.NewPasswordModifyRequest(dn, current, next))
		return err
	}
	request := ldap.NewModifyRequest(dn, nil)
	request.Replace("userPassword", []string{next})
	return conn.Modify(request)
}

// HasPassword binds as the entry on a second connection, so Grant's own
// connection keeps its identity. A refused password is not an error.
func (d *LDAPDirectory) HasPassword(ctx context.Context, dn, password string) (bool, error) {
	conn, err := Dial(ctx, d.config)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	err = conn.Bind(dn, password)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		return false, nil
	}
	return err == nil, err
}
