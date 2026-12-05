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
	// RequiredACR, when set, asks the provider for one of these
	// authentication context classes (acr_values) and refuses an ID token
	// whose acr claim isn't one of them (OpenID Connect Core 1.0, 2 and
	// 3.1.2.1). With a class that means a second factor, Grant can require
	// one from the provider.
	RequiredACR []string
}
