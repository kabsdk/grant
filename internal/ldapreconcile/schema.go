package ldapreconcile

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	ldap "github.com/go-ldap/ldap/v3"
)

// Grant writes fixed attributes with the object classes grant.yaml names.
// Before a run writes anything, it reads the directory's schema and refuses
// classes that can't hold those attributes, or that can't share one entry:
// RFC 2307 makes posixGroup STRUCTURAL, so a group can't also be a
// groupOfNames there. rfc2307bis, and 389 DS, make it AUXILIARY.

// schemaClass is an object class as the directory defines it, with its
// attributes as canonical attribute OIDs.
type schemaClass struct {
	name, kind string
	sup        []string
	must, may  []string
}

// directorySchema holds the object classes by lower-case name and OID, each
// attribute name and OID's canonical OID, and each attribute's first name.
type directorySchema struct {
	classes    map[string]schemaClass
	attributes map[string]string
	names      map[string]string
}

// CheckSchema reads the directory's schema and checks Grant's user and group
// classes against what Grant writes.
func (d *LDAPDirectory) CheckSchema(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := d.conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"subschemaSubentry"}, nil))
	if err != nil || len(root.Entries) != 1 {
		return fmt.Errorf("read the directory's root entry for its schema: %v", err)
	}
	at := root.Entries[0].GetAttributeValue("subschemaSubentry")
	if at == "" {
		return fmt.Errorf("the directory doesn't say where its schema is (subschemaSubentry)")
	}
	found, err := d.conn.Search(ldap.NewSearchRequest(at, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=subschema)", []string{"objectClasses", "attributeTypes"}, nil))
	if err != nil || len(found.Entries) != 1 {
		return fmt.Errorf("read the directory's schema at %s: %v", at, err)
	}
	schema := parseSchema(found.Entries[0].GetAttributeValues("attributeTypes"), found.Entries[0].GetAttributeValues("objectClasses"))
	return schema.check(d.config)
}

// check refuses classes that can't hold what Grant writes.
func (s directorySchema) check(config Config) error {
	users := []string{config.UsernameAttribute, "cn", "sn", "mail", "displayName", "uidNumber", "gidNumber",
		"homeDirectory", "loginShell", "userPassword"}
	if err := s.checkEntry("user", config.UserObjectClasses, users); err != nil {
		return err
	}
	groups := []string{config.GroupNameAttribute, config.GroupMemberAttribute, "gidNumber", "description"}
	return s.checkEntry("group", config.GroupObjectClasses, groups)
}

func (s directorySchema) checkEntry(kind string, names, written []string) error {
	setting := "ldap." + kind + "_object_classes"
	var structural []schemaClass
	allowed, required := map[string]bool{}, map[string]string{}
	for _, name := range names {
		class, ok := s.classes[strings.ToLower(name)]
		if !ok {
			return fmt.Errorf("the directory has no object class %s, which %s names", name, setting)
		}
		if class.kind == "STRUCTURAL" {
			structural = append(structural, class)
		}
		for _, c := range s.lineage(class) {
			for _, attribute := range c.may {
				allowed[attribute] = true
			}
			for _, attribute := range c.must {
				allowed[attribute] = true
				required[attribute] = c.name
			}
		}
	}
	for i, a := range structural {
		for _, b := range structural[i+1:] {
			if s.descends(a, b) || s.descends(b, a) {
				continue
			}
			if other := a.name; strings.EqualFold(b.name, "posixGroup") || strings.EqualFold(other, "posixGroup") {
				if strings.EqualFold(other, "posixGroup") {
					other = b.name
				}
				return fmt.Errorf("the directory's posixGroup is STRUCTURAL (RFC 2307), so a group entry can't also be %s; "+
					"load the rfc2307bis schema, which makes posixGroup AUXILIARY", other)
			}
			return fmt.Errorf("%s names two unrelated STRUCTURAL classes, %s and %s, which can't share an entry", setting, a.name, b.name)
		}
	}
	writes := map[string]bool{s.canonical("objectClass"): true}
	for _, attribute := range written {
		id := s.canonical(attribute)
		writes[id] = true
		if !allowed[id] {
			return fmt.Errorf("%s doesn't allow %s, which Grant writes on %s entries; add a class that allows it", setting, attribute, kind)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(required)) {
		if !writes[id] {
			return fmt.Errorf("%s needs %s, which Grant doesn't write; leave %s out of %s", required[id], s.name(id), required[id], setting)
		}
	}
	return nil
}

// lineage is a class and every class above it.
func (s directorySchema) lineage(class schemaClass) []schemaClass {
	out, seen := []schemaClass{}, map[string]bool{}
	var walk func(schemaClass)
	walk = func(c schemaClass) {
		if seen[strings.ToLower(c.name)] {
			return
		}
		seen[strings.ToLower(c.name)] = true
		out = append(out, c)
		for _, sup := range c.sup {
			if parent, ok := s.classes[strings.ToLower(sup)]; ok {
				walk(parent)
			}
		}
	}
	walk(class)
	return out
}

// descends says whether child is parent or below it.
func (s directorySchema) descends(child, parent schemaClass) bool {
	for _, c := range s.lineage(child) {
		if strings.EqualFold(c.name, parent.name) {
			return true
		}
	}
	return false
}

func (s directorySchema) canonical(attribute string) string {
	if id, ok := s.attributes[strings.ToLower(attribute)]; ok {
		return id
	}
	return strings.ToLower(attribute)
}

// name is an attribute's first name, for messages.
func (s directorySchema) name(id string) string {
	if name, ok := s.names[id]; ok {
		return name
	}
	return id
}

// parseSchema reads RFC 4512 attribute type and object class descriptions.
func parseSchema(attributeTypes, objectClasses []string) directorySchema {
	s := directorySchema{classes: map[string]schemaClass{}, attributes: map[string]string{}, names: map[string]string{}}
	for _, value := range attributeTypes {
		oid, fields := parseDescription(value)
		if oid == "" {
			continue
		}
		s.attributes[strings.ToLower(oid)] = strings.ToLower(oid)
		if len(fields["NAME"]) > 0 {
			s.names[strings.ToLower(oid)] = fields["NAME"][0]
		}
		for _, name := range fields["NAME"] {
			s.attributes[strings.ToLower(name)] = strings.ToLower(oid)
		}
	}
	for _, value := range objectClasses {
		oid, fields := parseDescription(value)
		if oid == "" || len(fields["NAME"]) == 0 {
			continue
		}
		class := schemaClass{name: fields["NAME"][0], sup: fields["SUP"], kind: "STRUCTURAL"}
		for _, kind := range []string{"ABSTRACT", "AUXILIARY"} {
			if _, ok := fields[kind]; ok {
				class.kind = kind
			}
		}
		for _, attribute := range fields["MUST"] {
			class.must = append(class.must, s.canonical(attribute))
		}
		for _, attribute := range fields["MAY"] {
			class.may = append(class.may, s.canonical(attribute))
		}
		s.classes[strings.ToLower(oid)] = class
		for _, name := range fields["NAME"] {
			s.classes[strings.ToLower(name)] = class
		}
	}
	return s
}

// schemaFlags are the keywords that take no value.
var schemaFlags = map[string]bool{"OBSOLETE": true, "ABSTRACT": true, "STRUCTURAL": true, "AUXILIARY": true,
	"SINGLE-VALUE": true, "COLLECTIVE": true, "NO-USER-MODIFICATION": true}

// parseDescription splits "( oid KEYWORD value KEYWORD ( a $ b ) ... )" into
// its OID and each keyword's values, unquoted.
func parseDescription(value string) (string, map[string][]string) {
	tokens := schemaTokens(value)
	fields := map[string][]string{}
	if len(tokens) < 3 || tokens[0] != "(" {
		return "", fields
	}
	oid := strings.Trim(tokens[1], "'")
	for i := 2; i < len(tokens); i++ {
		keyword := tokens[i]
		if keyword == ")" {
			break
		}
		if schemaFlags[keyword] {
			fields[keyword] = nil
			continue
		}
		if i+1 >= len(tokens) {
			break
		}
		i++
		if tokens[i] != "(" {
			fields[keyword] = append(fields[keyword], strings.Trim(tokens[i], "'"))
			continue
		}
		for i++; i < len(tokens) && tokens[i] != ")"; i++ {
			if tokens[i] != "$" {
				fields[keyword] = append(fields[keyword], strings.Trim(tokens[i], "'"))
			}
		}
	}
	return oid, fields
}

// schemaTokens splits a description into parentheses, dollars, quoted
// strings and words.
func schemaTokens(value string) []string {
	var tokens []string
	for i := 0; i < len(value); {
		switch c := value[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(' || c == ')' || c == '$':
			tokens = append(tokens, string(c))
			i++
		case c == '\'':
			end := strings.IndexByte(value[i+1:], '\'')
			if end < 0 {
				return append(tokens, value[i:])
			}
			tokens = append(tokens, value[i:i+end+2])
			i += end + 2
		default:
			end := strings.IndexAny(value[i:], " \t\n\r()$")
			if end < 0 {
				end = len(value) - i
			}
			tokens = append(tokens, value[i:i+end])
			i += end
		}
	}
	return tokens
}
