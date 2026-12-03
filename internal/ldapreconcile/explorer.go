package ldapreconcile

import (
	"context"
	"fmt"
	"sort"
	"strings"

	ldap "github.com/go-ldap/ldap/v3"
)

// ExplorerSnapshot is a deliberately read-only, allow-listed view of the
// configured LDAP user and group subtrees. It never returns credentials or
// arbitrary attributes.
type ExplorerSnapshot struct {
	Endpoint              string
	UsersBaseDN           string
	ServiceAccountsBaseDN string
	GroupsBaseDN          string
	UsernameAttribute     string
	GroupNameAttribute    string
	GroupMemberAttribute  string
	Users                 []ExplorerUser
	Groups                []ExplorerGroup
}

type ExplorerUser struct {
	DN, Username, CommonName, DisplayName, Email string
	Surname, UIDNumber, GIDNumber                string
	HomeDirectory, LoginShell                    string
	// MemberOf is maintained by the directory server, not by Grant.
	MemberOf []string
}

type ExplorerGroup struct {
	DN, Name, GIDNumber, Description string
	Members                          []string
	Managed                          bool
}

// ReadExplorer opens a short-lived LDAP connection and reads the configured
// people and group trees. Keeping this separate from the worker connection
// avoids sharing an LDAP socket between HTTP requests and reconciliation.
func ReadExplorer(ctx context.Context, config Config) (ExplorerSnapshot, error) {
	directory, err := Connect(ctx, config)
	if err != nil {
		return ExplorerSnapshot{}, err
	}
	defer directory.Close()

	concrete, ok := directory.(*LDAPDirectory)
	if !ok {
		return ExplorerSnapshot{}, fmt.Errorf("LDAP explorer requires the LDAP directory adapter")
	}
	return concrete.readExplorer(ctx)
}

func (d *LDAPDirectory) readExplorer(ctx context.Context) (ExplorerSnapshot, error) {
	out := ExplorerSnapshot{
		Endpoint: d.config.URL, UsersBaseDN: d.config.UsersBaseDN, ServiceAccountsBaseDN: d.config.ServiceAccountsBaseDN,
		GroupsBaseDN:      d.config.GroupsBaseDN,
		UsernameAttribute: d.config.UsernameAttribute, GroupNameAttribute: d.config.GroupNameAttribute,
		GroupMemberAttribute: d.config.GroupMemberAttribute,
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	bases := []string{d.config.UsersBaseDN}
	if !d.config.sharedUserBase() {
		bases = append(bases, d.config.ServiceAccountsBaseDN)
	}
	seen := map[string]bool{}
	for _, base := range bases {
		usersRequest := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			0, int(d.config.OperationTimeout.Seconds()), false, d.config.UserFilter,
			[]string{d.config.UsernameAttribute, "cn", "sn", "displayName", "mail", "uidNumber", "gidNumber",
				"homeDirectory", "loginShell", "memberOf"}, nil)
		users, err := d.conn.SearchWithPaging(usersRequest, d.config.PageSize)
		if err != nil {
			return out, fmt.Errorf("explore users: %w", err)
		}
		for _, entry := range users.Entries {
			if seen[normalizeDN(entry.DN)] {
				continue
			}
			seen[normalizeDN(entry.DN)] = true
			memberOf := append([]string(nil), entry.GetEqualFoldAttributeValues("memberOf")...)
			sort.Strings(memberOf)
			out.Users = append(out.Users, ExplorerUser{
				DN: entry.DN, Username: entry.GetAttributeValue(d.config.UsernameAttribute),
				CommonName: entry.GetAttributeValue("cn"), DisplayName: entry.GetAttributeValue("displayName"),
				Email: entry.GetAttributeValue("mail"), Surname: entry.GetAttributeValue("sn"),
				UIDNumber: entry.GetAttributeValue("uidNumber"), GIDNumber: entry.GetAttributeValue("gidNumber"),
				HomeDirectory: entry.GetAttributeValue("homeDirectory"), LoginShell: entry.GetAttributeValue("loginShell"),
				MemberOf: memberOf,
			})
		}
	}

	if err := ctx.Err(); err != nil {
		return out, err
	}
	groupsRequest := ldap.NewSearchRequest(d.config.GroupsBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, int(d.config.OperationTimeout.Seconds()), false, d.config.GroupFilter,
		[]string{d.config.GroupNameAttribute, d.config.GroupMemberAttribute, "gidNumber", "description"}, nil)
	groups, err := d.conn.SearchWithPaging(groupsRequest, d.config.PageSize)
	if err != nil {
		return out, fmt.Errorf("explore groups: %w", err)
	}
	for _, entry := range groups.Entries {
		name := entry.GetAttributeValue(d.config.GroupNameAttribute)
		members := append([]string(nil), entry.GetAttributeValues(d.config.GroupMemberAttribute)...)
		sort.Strings(members)
		out.Groups = append(out.Groups, ExplorerGroup{DN: entry.DN, Name: name, Members: members, Managed: strings.HasPrefix(name, "g_"),
			GIDNumber: entry.GetAttributeValue("gidNumber"), Description: entry.GetAttributeValue("description")})
	}

	sort.Slice(out.Users, func(i, j int) bool { return strings.ToLower(out.Users[i].DN) < strings.ToLower(out.Users[j].DN) })
	sort.Slice(out.Groups, func(i, j int) bool { return strings.ToLower(out.Groups[i].DN) < strings.ToLower(out.Groups[j].DN) })
	return out, nil
}
