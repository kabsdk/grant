package ldapreconcile

import (
	"context"
	"fmt"
	"sort"

	ldap "github.com/go-ldap/ldap/v3"
)

// AccountEntry is what the directory holds for one account, for its page in
// Management: whether the entry is there, the groups below the groups base
// that list it, and whether the account lock attribute is set.
type AccountEntry struct {
	DN     string
	Found  bool
	Groups []string
	Locked bool
	// LockAttribute is the configured account lock, nsAccountLock or
	// pwdAccountLockedTime; empty when Grant locks no entries.
	LockAttribute string
}

// AccountDN is where the sync writes an account: people below the users
// base, service accounts below theirs.
func (c Config) AccountDN(kind, username string) string {
	return c.userDN(DesiredUser{Username: username, Kind: kind})
}

// ReadAccount reads one account's entry and groups on a short-lived
// connection, like ReadExplorer. It reads nothing else of the entry.
func ReadAccount(ctx context.Context, config Config, kind, username string) (AccountEntry, error) {
	out := AccountEntry{DN: config.AccountDN(kind, username), LockAttribute: config.AccountLockAttribute}
	directory, err := Connect(ctx, config)
	if err != nil {
		return out, err
	}
	defer directory.Close()
	concrete, ok := directory.(*LDAPDirectory)
	if !ok {
		return out, fmt.Errorf("reading an account requires the LDAP directory adapter")
	}
	return concrete.readAccount(ctx, out)
}

func (d *LDAPDirectory) readAccount(ctx context.Context, out AccountEntry) (AccountEntry, error) {
	if err := ctx.Err(); err != nil {
		return out, err
	}
	attributes := []string{d.config.UsernameAttribute}
	if d.config.AccountLockAttribute != "" {
		attributes = append(attributes, d.config.AccountLockAttribute)
	}
	timeout := int(d.config.OperationTimeout.Seconds())
	result, err := d.conn.Search(ldap.NewSearchRequest(out.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, timeout,
		false, "(objectClass=*)", attributes, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return out, nil
	}
	if err != nil {
		return out, fmt.Errorf("read %s: %w", out.DN, err)
	}
	if len(result.Entries) != 1 {
		return out, nil
	}
	out.Found = true
	if d.config.AccountLockAttribute != "" {
		out.Locked = d.config.Locks(result.Entries[0].GetEqualFoldAttributeValue(d.config.AccountLockAttribute))
	}
	filter := "(&" + d.config.GroupFilter + "(" + d.config.GroupMemberAttribute + "=" + ldap.EscapeFilter(out.DN) + "))"
	groups, err := d.conn.SearchWithPaging(ldap.NewSearchRequest(d.config.GroupsBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, timeout, false, filter, []string{d.config.GroupNameAttribute}, nil), d.config.PageSize)
	if err != nil {
		return out, fmt.Errorf("read the groups of %s: %w", out.DN, err)
	}
	for _, entry := range groups.Entries {
		if name := entry.GetEqualFoldAttributeValue(d.config.GroupNameAttribute); name != "" {
			out.Groups = append(out.Groups, name)
		}
	}
	sort.Strings(out.Groups)
	return out, nil
}
