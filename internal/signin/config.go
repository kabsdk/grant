package signin

const (
	MethodLDAP = "ldap"
	MethodOIDC = "oidc"
)

// Configuration is one site's sign_in section. Method is empty when only the
// built-in administrator signs in to management.
type Configuration struct {
	Method string
	OIDC   OIDCConfig
}

type OIDCConfig struct {
	Issuer        string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	UsernameClaim string
	ProviderName  string
	// ForceLogin makes the provider ask for the username and password on
	// every sign-in instead of reusing its session.
	ForceLogin bool
}
