package httpui

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"grant/internal/ldapreconcile"

	ldap "github.com/go-ldap/ldap/v3"
)

type ldapExplorerData struct {
	Available bool
	Snapshot  ldapreconcile.ExplorerSnapshot
	Tree      []*ldapTreeNode
	Entries   []*ldapTreeNode
}

type ldapTreeNode struct {
	PanelID string
	Label   string
	DN      string
	Kind    string
	Managed bool
	// GrantURL is the account or group in Grant that the entry is written from.
	GrantURL, GrantName string
	Attributes          []ldapExplorerAttribute
	Children            []*ldapTreeNode
}

type ldapExplorerAttribute struct {
	Name   string
	Values []string
}

func (u *UI) ldapExplorerPage(w http.ResponseWriter, r *http.Request) {
	data := ldapExplorerData{Available: u.ldapExplorer != nil}
	if u.ldapExplorer == nil {
		u.render(w, r, http.StatusOK, "ldap_explorer", page{Title: "Directory explorer", Data: data})
		return
	}
	snapshot, err := u.ldapExplorer(r.Context())
	if err != nil {
		u.render(w, r, http.StatusBadGateway, "ldap_explorer", page{
			Title: "Directory explorer", Error: "Could not read LDAP: " + err.Error(), Data: data,
		})
		return
	}
	data.Snapshot = snapshot
	data.Tree, data.Entries = buildLDAPTree(snapshot)
	u.render(w, r, http.StatusOK, "ldap_explorer", page{Title: "Directory explorer", Data: data})
}

func buildLDAPTree(snapshot ldapreconcile.ExplorerSnapshot) ([]*ldapTreeNode, []*ldapTreeNode) {
	var roots []*ldapTreeNode
	byDN := make(map[string]*ldapTreeNode)

	ensureDN := func(rawDN string) *ldapTreeNode {
		parsed, err := ldap.ParseDN(rawDN)
		if err != nil || len(parsed.RDNs) == 0 {
			key := strings.ToLower(rawDN)
			if node := byDN[key]; node != nil {
				return node
			}
			node := newLDAPTreeNode(rawDN, rawDN)
			byDN[key] = node
			roots = append(roots, node)
			return node
		}

		var parent *ldapTreeNode
		var node *ldapTreeNode
		for i := len(parsed.RDNs) - 1; i >= 0; i-- {
			parts := make([]string, 0, len(parsed.RDNs)-i)
			for _, rdn := range parsed.RDNs[i:] {
				parts = append(parts, rdn.String())
			}
			dn := strings.Join(parts, ",")
			key := strings.ToLower(dn)
			node = byDN[key]
			if node == nil {
				node = newLDAPTreeNode(parsed.RDNs[i].String(), dn)
				byDN[key] = node
				if parent == nil {
					roots = append(roots, node)
				} else {
					parent.Children = append(parent.Children, node)
				}
			}
			parent = node
		}
		return node
	}

	ensureDN(snapshot.UsersBaseDN)
	if snapshot.ServiceAccountsBaseDN != "" {
		ensureDN(snapshot.ServiceAccountsBaseDN)
	}
	ensureDN(snapshot.GroupsBaseDN)
	usernameAttribute := attributeName(snapshot.UsernameAttribute, "uid")
	groupNameAttribute := attributeName(snapshot.GroupNameAttribute, "cn")
	groupMemberAttribute := attributeName(snapshot.GroupMemberAttribute, "member")

	for _, user := range snapshot.Users {
		node := ensureDN(user.DN)
		node.Kind = "person"
		node.DN = user.DN
		if user.Username != "" {
			node.GrantURL, node.GrantName = "/users/"+url.PathEscape(user.Username), user.Username
		}
		node.Attributes = compactLDAPAttributes(
			ldapExplorerAttribute{Name: usernameAttribute, Values: values(user.Username)},
			ldapExplorerAttribute{Name: "cn", Values: values(user.CommonName)},
			ldapExplorerAttribute{Name: "sn", Values: values(user.Surname)},
			ldapExplorerAttribute{Name: "displayName", Values: values(user.DisplayName)},
			ldapExplorerAttribute{Name: "mail", Values: values(user.Email)},
			ldapExplorerAttribute{Name: "uidNumber", Values: values(user.UIDNumber)},
			ldapExplorerAttribute{Name: "gidNumber", Values: values(user.GIDNumber)},
			ldapExplorerAttribute{Name: "homeDirectory", Values: values(user.HomeDirectory)},
			ldapExplorerAttribute{Name: "loginShell", Values: values(user.LoginShell)},
			ldapExplorerAttribute{Name: "memberOf", Values: user.MemberOf},
		)
	}
	for _, group := range snapshot.Groups {
		node := ensureDN(group.DN)
		node.Kind = "group"
		node.DN = group.DN
		node.Managed = group.Managed
		if group.Managed {
			node.GrantURL, node.GrantName = "/groups/"+url.PathEscape(group.Name), group.Name
		}
		node.Attributes = compactLDAPAttributes(
			ldapExplorerAttribute{Name: groupNameAttribute, Values: values(group.Name)},
			ldapExplorerAttribute{Name: "gidNumber", Values: values(group.GIDNumber)},
			ldapExplorerAttribute{Name: "description", Values: values(group.Description)},
			ldapExplorerAttribute{Name: groupMemberAttribute, Values: group.Members},
		)
	}

	var entries []*ldapTreeNode
	var sortTree func([]*ldapTreeNode)
	sortTree = func(nodes []*ldapTreeNode) {
		sort.Slice(nodes, func(i, j int) bool {
			if nodes[i].Kind == "container" && nodes[j].Kind != "container" {
				return true
			}
			if nodes[i].Kind != "container" && nodes[j].Kind == "container" {
				return false
			}
			return strings.ToLower(nodes[i].Label) < strings.ToLower(nodes[j].Label)
		})
		for _, node := range nodes {
			entries = append(entries, node)
			sortTree(node.Children)
		}
	}
	sortTree(roots)
	return roots, entries
}

func newLDAPTreeNode(label, dn string) *ldapTreeNode {
	return &ldapTreeNode{PanelID: ldapPanelID(dn), Label: label, DN: dn, Kind: "container"}
}

// ldapPanelID names an entry's panel in the explorer, so other pages can
// link to it as /operations/ldap/explorer#<id>.
func ldapPanelID(dn string) string {
	digest := sha256.Sum256([]byte(strings.ToLower(dn)))
	return fmt.Sprintf("ldap-node-%x-details", digest[:8])
}

func attributeName(configured, fallback string) string {
	if configured != "" {
		return configured
	}
	return fallback
}

func values(value string) []string {
	if value == "" {
		return nil
	}
	return []string{value}
}

func compactLDAPAttributes(attributes ...ldapExplorerAttribute) []ldapExplorerAttribute {
	result := make([]ldapExplorerAttribute, 0, len(attributes))
	positions := make(map[string]int)
	for _, attribute := range attributes {
		if len(attribute.Values) == 0 {
			continue
		}
		key := strings.ToLower(attribute.Name)
		if position, exists := positions[key]; exists {
			result[position].Values = append(result[position].Values, attribute.Values...)
			continue
		}
		positions[key] = len(result)
		attribute.Values = append([]string(nil), attribute.Values...)
		result = append(result, attribute)
	}
	return result
}
