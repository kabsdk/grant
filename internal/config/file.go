package config

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// file is grant.yaml as written. Every key is listed here; any other key
// stops Grant.
type file struct {
	Database                    database      `yaml:"database"`
	ServiceAccountEncryptionKey string        `yaml:"service_account_encryption_key"`
	POSIXIDs                    posixIDs      `yaml:"posix_ids"`
	POSIXDefaults               posixDefaults `yaml:"posix_defaults"`
	ReservedUsernames           []string      `yaml:"reserved_usernames"`
	LDAP                        *ldapSection  `yaml:"ldap"`
	Management                  management    `yaml:"management_ui"`
	SelfService                 *selfService  `yaml:"selfservice_ui"`
	History                     history       `yaml:"history"`
	TimeZone                    string        `yaml:"time_zone"`
}

type history struct {
	SignInDays int `yaml:"sign_in_days"`
}

type database struct {
	URL                    string `yaml:"url"`
	ManagementConnections  int    `yaml:"management_connections"`
	SelfServiceConnections int    `yaml:"selfservice_connections"`
}

type posixIDs struct {
	Min int `yaml:"min"`
	Max int `yaml:"max"`
}

type posixDefaults struct {
	HomeBase     string `yaml:"home_base"`
	Shell        string `yaml:"shell"`
	ServiceShell string `yaml:"service_shell"`
}

type ldapSection struct {
	AccountLockAttribute  string      `yaml:"account_lock_attribute"`
	URL                   string      `yaml:"url"`
	StartTLS              *bool       `yaml:"start_tls"`
	CAFile                string      `yaml:"ca_file"`
	BindDN                string      `yaml:"bind_dn"`
	BindPassword          string      `yaml:"bind_password"`
	UsersBaseDN           string      `yaml:"users_base_dn"`
	ServiceAccountsBaseDN string      `yaml:"service_accounts_base_dn"`
	GroupsBaseDN          string      `yaml:"groups_base_dn"`
	UsernameAttribute     string      `yaml:"username_attribute"`
	UserFilter            string      `yaml:"user_filter"`
	UserObjectClasses     []string    `yaml:"user_object_classes"`
	GroupNameAttribute    string      `yaml:"group_name_attribute"`
	GroupMemberAttribute  string      `yaml:"group_member_attribute"`
	GroupFilter           string      `yaml:"group_filter"`
	GroupObjectClasses    []string    `yaml:"group_object_classes"`
	AllowEmptyGroups      bool        `yaml:"allow_empty_groups"`
	PageSize              int         `yaml:"page_size"`
	OperationTimeout      string      `yaml:"operation_timeout"`
	PasswordPolicyDN      string      `yaml:"password_policy_dn"`
	Sync                  syncSection `yaml:"sync"`
}

type syncSection struct {
	Interval   string `yaml:"interval"`
	RunTimeout string `yaml:"run_timeout"`
}

type listenSection struct {
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

type tlsSection struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type signInSection struct {
	Method string       `yaml:"method"`
	OIDC   *oidcSection `yaml:"oidc"`
}

type oidcSection struct {
	Issuer        string `yaml:"issuer"`
	ClientID      string `yaml:"client_id"`
	ClientSecret  string `yaml:"client_secret"`
	ProviderName  string `yaml:"provider_name"`
	UsernameClaim string `yaml:"username_claim"`
	ForceLogin    bool   `yaml:"force_login"`
	// RequiredACR lists the authentication context classes, such as one
	// that means the provider asked for a second factor, of which an ID
	// token must carry one.
	RequiredACR []string `yaml:"required_acr"`
}

type management struct {
	PublicURL              string         `yaml:"public_url"`
	Listen                 listenSection  `yaml:"listen"`
	TLS                    *tlsSection    `yaml:"tls"`
	AdminPassword          string         `yaml:"admin_password"`
	AdminPasswordMinLength int            `yaml:"admin_password_min_length"`
	AdminPasswordBlocklist *bool          `yaml:"admin_password_blocklist"`
	SignIn                 *signInSection `yaml:"sign_in"`
	TrustedProxies         []string       `yaml:"trusted_proxies"`
}

type selfService struct {
	PublicURL      string        `yaml:"public_url"`
	Listen         listenSection `yaml:"listen"`
	TLS            *tlsSection   `yaml:"tls"`
	TrustedProxies []string      `yaml:"trusted_proxies"`
	SignIn         signInSection `yaml:"sign_in"`
	Mail           mailSection   `yaml:"mail"`
	Concurrency    int           `yaml:"concurrency"`
	MaxConnections int           `yaml:"max_connections"`
}

type mailSection struct {
	From         string `yaml:"from"`
	SMTP         string `yaml:"smtp"`
	TLS          string `yaml:"tls"`
	Username     string `yaml:"username"`
	Password     string `yaml:"password"`
	Organization string `yaml:"organization"`
}

// decode reads data into a file. Before decoding, it checks every key against
// file, expands environment variables in every value and checks that numbers
// and true/false settings hold one, so each mistake is reported with its line
// and setting.
func decode(data []byte, getenv func(string) (string, bool)) (file, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return file{}, err
	}
	if root.Kind == 0 || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return file{}, errors.New("the file must hold the settings as a YAML mapping")
	}
	if err := prepare(root.Content[0], reflect.TypeOf(file{}), "", getenv, map[*yaml.Node]bool{}); err != nil {
		return file{}, err
	}
	var f file
	if err := root.Decode(&f); err != nil {
		return file{}, err
	}
	return f, nil
}

// removedSettings are settings earlier releases had. Each gets its own message,
// so an upgrade says what to do instead of calling the setting unknown.
var removedSettings = map[string]string{
	"ldap.sync.mode":                 "was removed: Grant now always corrects and deletes what it doesn't know in its LDAP subtrees. Delete this line",
	"ldap.sync.max_removals_per_run": "was removed: a run makes every change Grant's data calls for, however many. Delete this line",
}

func prepare(node *yaml.Node, t reflect.Type, path string, getenv func(string) (string, bool), seen map[*yaml.Node]bool) error {
	optional := t.Kind() == reflect.Pointer
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if seen[node] {
		return nil
	}
	seen[node] = true
	if node.Kind == yaml.ScalarNode && node.Tag == "!!null" {
		// A section that may be left out counts once its name is written, also
		// with nothing below it, so "selfservice_ui:" alone reports what it lacks.
		if optional && t.Kind() == reflect.Struct {
			node.Kind, node.Tag, node.Value = yaml.MappingNode, "!!map", ""
		}
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode {
			return fmt.Errorf("line %d: %s must be a section of settings", node.Line, path)
		}
		fields := map[string]reflect.Type{}
		for i := range t.NumField() {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
			fields[name] = t.Field(i).Type
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			name := key.Value
			if path != "" {
				name = path + "." + key.Value
			}
			field, known := fields[key.Value]
			if advice, removed := removedSettings[name]; removed && key.Kind == yaml.ScalarNode {
				return fmt.Errorf("line %d: %s %s", key.Line, name, advice)
			}
			if key.Kind != yaml.ScalarNode || !known {
				return fmt.Errorf("line %d: %s is not a setting Grant knows", key.Line, name)
			}
			if err := prepare(value, field, name, getenv, seen); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice:
		if node.Kind != yaml.SequenceNode {
			return fmt.Errorf("line %d: %s must be a list", node.Line, path)
		}
		for _, item := range node.Content {
			if err := prepare(item, t.Elem(), path, getenv, seen); err != nil {
				return err
			}
		}
		return nil
	}
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: %s must be a single value", node.Line, path)
	}
	value, err := expand(node.Value, getenv)
	if err != nil {
		return fmt.Errorf("line %d: %s: %w", node.Line, path, err)
	}
	node.Value = value
	switch t.Kind() {
	case reflect.Int:
		if _, err := strconv.Atoi(value); err != nil {
			return fmt.Errorf("line %d: %s must be a whole number", node.Line, path)
		}
		node.Tag = "!!int"
	case reflect.Bool:
		if value != "true" && value != "false" {
			return fmt.Errorf("line %d: %s must be true or false", node.Line, path)
		}
		node.Tag = "!!bool"
	default:
		node.Tag = "!!str"
	}
	return nil
}

var variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// expand replaces ${NAME} and ${NAME:-fallback} with environment variables and
// $$ with $. Any other $ is a mistake, so a value is never half-expanded.
func expand(value string, getenv func(string) (string, bool)) (string, error) {
	if !strings.Contains(value, "$") {
		return value, nil
	}
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '$' {
			b.WriteByte(value[i])
			continue
		}
		rest := value[i+1:]
		if strings.HasPrefix(rest, "$") {
			b.WriteByte('$')
			i++
			continue
		}
		end := strings.IndexByte(rest, '}')
		if !strings.HasPrefix(rest, "{") || end < 0 {
			return "", errors.New("a $ must start ${NAME}; write $$ for a literal $")
		}
		name, fallback, hasFallback := strings.Cut(rest[1:end], ":-")
		if !variableName.MatchString(name) {
			return "", fmt.Errorf("${%s} does not name an environment variable", name)
		}
		found, set := getenv(name)
		switch {
		case hasFallback && found == "":
			found = fallback
		case !set:
			return "", fmt.Errorf("environment variable %s is not set", name)
		}
		b.WriteString(found)
		i += end + 1
	}
	return b.String(), nil
}
