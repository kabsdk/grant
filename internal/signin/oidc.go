package signin

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"grant/internal/application"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	providerHTTPTimeout = 10 * time.Second
	// A provider that is away delays startup by this much, once per site.
	oidcStartupTimeout = 5 * time.Second
	oidcRetryInterval  = 30 * time.Second
)

// ErrOIDCUnreachable means Grant hasn't reached the provider since it started.
var ErrOIDCUnreachable = errors.New("the OIDC provider has not been reached")

// authTimeSkew allows for clocks that differ between Grant and the provider
// when Grant checks that a sign-in is as recent as it asked for.
const authTimeSkew = 30 * time.Second

type OIDCProvider struct {
	config        OIDCConfig
	issuer        string
	usernameClaim string
	clientID      string
	httpClient    *http.Client
	forceLogin    bool
	// endpoints is nil until Grant has reached the provider.
	endpoints atomic.Pointer[oidcEndpoints]
}

// oidcEndpoints is what Grant learns from the provider.
type oidcEndpoints struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

func newOIDCProvider(config OIDCConfig) *OIDCProvider {
	return &OIDCProvider{config: config, issuer: config.Issuer, usernameClaim: config.UsernameClaim, clientID: config.ClientID,
		httpClient: &http.Client{Timeout: providerHTTPTimeout}, forceLogin: config.ForceLogin}
}

// NewOIDCProvider reaches the provider now, and fails if it can't.
func NewOIDCProvider(ctx context.Context, config OIDCConfig) (*OIDCProvider, error) {
	p := newOIDCProvider(config)
	if err := p.discover(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

// StartOIDCProvider doesn't let a provider that is away stop Grant: the
// recovery sign-in is needed most when it is. Signing in through the provider
// fails until Grant reaches it, which it keeps trying in the background.
func StartOIDCProvider(ctx context.Context, site string, config OIDCConfig) *OIDCProvider {
	return startOIDCProvider(ctx, site, config, oidcRetryInterval)
}

func startOIDCProvider(ctx context.Context, site string, config OIDCConfig, retry time.Duration) *OIDCProvider {
	p := newOIDCProvider(config)
	first, cancel := context.WithTimeout(ctx, oidcStartupTimeout)
	defer cancel()
	err := p.discover(first)
	if err == nil {
		return p
	}
	log.Printf("WARNING: %s: can't reach the OIDC provider %s, so signing in with it fails until Grant can; trying again every %s: %v", site, config.Issuer, retry, err)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(retry):
			}
			if p.discover(ctx) == nil {
				log.Printf("%s: reached the OIDC provider %s", site, config.Issuer)
				return
			}
		}
	}()
	return p
}

func (p *OIDCProvider) discover(ctx context.Context) error {
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, p.httpClient), p.config.Issuer)
	if err != nil {
		return fmt.Errorf("discover OIDC provider: %w", err)
	}
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	p.endpoints.Store(&oidcEndpoints{
		oauth: oauth2.Config{ClientID: p.config.ClientID, ClientSecret: p.config.ClientSecret, RedirectURL: p.config.RedirectURL,
			Endpoint: endpoint, Scopes: []string{oidc.ScopeOpenID, "profile"}},
		verifier: provider.Verifier(&oidc.Config{ClientID: p.config.ClientID}),
	})
	return nil
}

// AuthorizationURL sends the person to the provider. maxAge, unless 0, asks it
// to sign them in again if they last did longer ago than that; force_login asks
// it to whatever it remembers.
func (p *OIDCProvider) AuthorizationURL(state, nonce, codeChallenge string, maxAge time.Duration) (string, error) {
	endpoints := p.endpoints.Load()
	if endpoints == nil {
		return "", ErrOIDCUnreachable
	}
	options := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	}
	if len(p.config.RequiredACR) > 0 {
		options = append(options, oauth2.SetAuthURLParam("acr_values", strings.Join(p.config.RequiredACR, " ")))
	}
	// max_age also makes the provider report auth_time, which
	// ExchangeAndVerify checks.
	if p.forceLogin {
		options = append(options, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	} else if maxAge > 0 {
		options = append(options, oauth2.SetAuthURLParam("max_age", strconv.FormatInt(int64(maxAge/time.Second), 10)))
	}
	return endpoints.oauth.AuthCodeURL(state, options...), nil
}

// ExchangeAndVerify redeems code for the sign-in attempt started at
// startedAt and returns who signed in, and when. With maxAge, or force_login,
// it refuses an earlier sign-in than AuthorizationURL asked for.
func (p *OIDCProvider) ExchangeAndVerify(ctx context.Context, code, verifier, expectedNonce string, startedAt time.Time, maxAge time.Duration) (application.OIDCIdentity, error) {
	endpoints := p.endpoints.Load()
	if endpoints == nil {
		return application.OIDCIdentity{}, ErrOIDCUnreachable
	}
	providerContext := oidc.ClientContext(ctx, p.httpClient)
	token, err := endpoints.oauth.Exchange(providerContext, code, oauth2.VerifierOption(verifier))
	if err != nil {
		// oauth2 retrieval errors may include a provider response body. Do not
		// propagate it to logs because a broken provider might echo the code or
		// another credential.
		return application.OIDCIdentity{}, errors.New("authorization code exchange failed")
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return application.OIDCIdentity{}, errors.New("token response has no ID token")
	}
	idToken, err := endpoints.verifier.Verify(providerContext, rawIDToken)
	if err != nil {
		return application.OIDCIdentity{}, fmt.Errorf("verify ID token: %w", err)
	}
	if idToken.Issuer != p.issuer || idToken.Subject == "" {
		return application.OIDCIdentity{}, errors.New("ID token has an invalid issuer or subject")
	}
	var claims map[string]json.RawMessage
	if err := idToken.Claims(&claims); err != nil {
		return application.OIDCIdentity{}, fmt.Errorf("decode ID token claims: %w", err)
	}
	stringClaim := func(name string) (string, error) {
		raw, found := claims[name]
		if !found {
			return "", fmt.Errorf("ID token has no %s claim", name)
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil || value == "" {
			return "", fmt.Errorf("ID token %s claim is not a non-empty string", name)
		}
		return value, nil
	}
	nonce, err := stringClaim("nonce")
	if err != nil || len(nonce) != len(expectedNonce) || subtle.ConstantTimeCompare([]byte(nonce), []byte(expectedNonce)) != 1 {
		return application.OIDCIdentity{}, errors.New("ID token nonce does not match the sign-in attempt")
	}
	if rawAZP, found := claims["azp"]; found {
		var azp string
		if err := json.Unmarshal(rawAZP, &azp); err != nil || azp != p.clientID {
			return application.OIDCIdentity{}, errors.New("ID token authorized party does not match the client ID")
		}
	}
	// A provider need not say when the person signed in unless it was asked.
	var signedInAt time.Time
	if raw, found := claims["auth_time"]; found {
		var authTime int64
		if json.Unmarshal(raw, &authTime) == nil && authTime > 0 {
			signedInAt = time.Unix(authTime, 0)
		}
	}
	if p.forceLogin {
		maxAge = 0
	}
	if p.forceLogin || maxAge > 0 {
		// A provider may ignore prompt and max_age, so check what it did.
		if signedInAt.IsZero() {
			return application.OIDCIdentity{}, errors.New("ID token has no auth_time, so Grant can't tell when the person signed in")
		}
		if signedInAt.Before(startedAt.Add(-maxAge - authTimeSkew)) {
			return application.OIDCIdentity{}, errors.New("the provider reused an earlier sign-in although Grant asked for a recent one")
		}
	}
	if len(p.config.RequiredACR) > 0 {
		// acr_values is only a request; the ID token says what happened.
		acr, err := stringClaim("acr")
		if err != nil {
			return application.OIDCIdentity{}, fmt.Errorf("required_acr is set: %w", err)
		}
		if !slices.Contains(p.config.RequiredACR, acr) {
			return application.OIDCIdentity{}, fmt.Errorf("the provider signed the person in with acr %q, which required_acr doesn't list", acr)
		}
	}
	username, err := stringClaim(p.usernameClaim)
	if err != nil {
		return application.OIDCIdentity{}, err
	}
	return application.OIDCIdentity{Issuer: idToken.Issuer, Subject: idToken.Subject, Username: username, SignedInAt: signedInAt}, nil
}
