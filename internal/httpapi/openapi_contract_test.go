package httpapi

import (
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"grant/internal/application"

	"gopkg.in/yaml.v3"
)

// TestOpenAPIOperationsMatchRouter compares the documented operations with
// the routes the API registers: every path and method in one is in the other,
// and every GET also answers HEAD.
func TestOpenAPIOperationsMatchRouter(t *testing.T) {
	data, err := os.ReadFile("../../documentation/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		OpenAPI string                    `yaml:"openapi"`
		Paths   map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatalf("parse OpenAPI YAML: %v", err)
	}
	if document.OpenAPI != "3.1.0" {
		t.Fatalf("OpenAPI version = %q", document.OpenAPI)
	}
	var documented []string
	for path, item := range document.Paths {
		for method := range item {
			switch method {
			case "get", "post", "put", "patch", "delete":
				documented = append(documented, strings.ToUpper(method)+" "+path)
			}
		}
	}
	a := &API{}
	a.register()
	var routed []string
	for path, allow := range a.routes {
		methods := strings.Split(allow, ", ")
		if slices.Contains(methods, http.MethodGet) != slices.Contains(methods, http.MethodHead) {
			t.Errorf("%s allows %s: GET and HEAD go together", path, allow)
		}
		path = strings.Replace(strings.TrimPrefix(path, "/api/v1"), "{domain...}", "{domain}", 1)
		for _, method := range methods {
			if method != http.MethodHead {
				routed = append(routed, method+" "+path)
			}
		}
	}
	slices.Sort(documented)
	slices.Sort(routed)
	if !slices.Equal(documented, routed) {
		t.Fatalf("OpenAPI operations do not match the router\ndocumented: %v\nrouted:     %v", documented, routed)
	}
}

// TestOpenAPISchemasMatchResponses keeps the hand-written spec honest: every
// JSON field a response type writes is documented, and every documented
// property is written.
func TestOpenAPISchemasMatchResponses(t *testing.T) {
	data, err := os.ReadFile("../../documentation/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]interface{} `yaml:"properties"`
				Required   []string               `yaml:"required"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatalf("parse OpenAPI YAML: %v", err)
	}
	for schema, value := range map[string]interface{}{
		"User": userJSON{}, "Group": groupJSON{}, "Role": roleJSON{},
		"Member": memberJSON{}, "LinkEnd": linkEnd{}, "NamedReference": namedRefJSON{}, "PathNode": pathNodeJSON{},
		"AccessItem": accessJSON{}, "AccessRequest": accessRequestJSON{}, "AuditEvent": historyEventJSON{},
		"Delegation": delegationJSON{}, "Target": application.Target{}, "Impact": application.Impact{}, "Loss": application.Loss{},
		"Domain": application.Domain{}, "DomainDetail": application.DomainDetail{}, "DomainOwner": application.DomainOwner{},
		"DomainResource":  application.DomainResource{},
		"ServicePassword": servicePasswordJSON{}, "ServicePasswordReveal": servicePasswordRevealJSON{},
		"PasswordReset": passwordResetJSON{}, "EmailVerification": emailVerificationJSON{}, "PasswordResetLink": resetLinkJSON{},
		"Service": serviceJSON{}, "PasswordRules": passwordRulesJSON{},
	} {
		spec, ok := document.Components.Schemas[schema]
		if !ok {
			t.Errorf("schema %s is missing", schema)
			continue
		}
		var documented []string
		for name := range spec.Properties {
			documented = append(documented, name)
		}
		written := jsonFieldNames(reflect.TypeOf(value))
		slices.Sort(documented)
		if !slices.Equal(documented, written) {
			t.Errorf("schema %s documents %v but %T writes %v", schema, documented, value, written)
		}
	}
}

func jsonFieldNames(value reflect.Type) []string {
	var names []string
	for index := range value.NumField() {
		field := value.Field(index)
		if field.Anonymous && field.Tag.Get("json") == "" {
			names = append(names, jsonFieldNames(field.Type)...)
			continue
		}
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}
