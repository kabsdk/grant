package signin

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOIDCProviderAuthorizationAndTokenVerification(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	var receivedVerifier string
	handler := http.NewServeMux()
	handler.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, map[string]any{
			"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize",
			"token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	handler.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
		}}})
	})
	handler.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse token form: %v", err)
		}
		receivedVerifier = r.PostForm.Get("code_verifier")
		code := r.PostForm.Get("code")
		claims := map[string]any{
			"iss": server.URL, "sub": "subject-1", "aud": "grant-client",
			"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
			"nonce": "expected-nonce", "preferred_username": "alice", "groups": []string{"g_sys_admin"},
		}
		switch code {
		case "wrong-nonce":
			claims["nonce"] = "another-nonce"
		case "wrong-audience":
			claims["aud"] = "another-client"
		case "wrong-issuer":
			claims["iss"] = "https://other.example.test"
		case "expired":
			claims["exp"] = time.Now().Add(-time.Minute).Unix()
		case "wrong-azp":
			claims["azp"] = "another-client"
		case "fresh-login":
			claims["auth_time"] = time.Now().Unix()
		case "recent-login":
			claims["auth_time"] = time.Now().Add(-5 * time.Minute).Unix()
		case "reused-login":
			claims["auth_time"] = time.Now().Add(-time.Hour).Unix()
		}
		var raw string
		if code == "unsigned" {
			raw = unsignedJWT(t, claims)
		} else {
			raw = signedJWT(t, key, claims)
		}
		writeJSON(t, w, map[string]any{"access_token": "not-logged", "token_type": "Bearer", "id_token": raw})
	})
	server = httptest.NewServer(handler)
	defer server.Close()

	redirect := "http://grant.example.test/login/oidc/callback"
	provider, err := NewOIDCProvider(context.Background(), OIDCConfig{
		Issuer: server.URL, ClientID: "grant-client", ClientSecret: "client-secret", RedirectURL: redirect,
		UsernameClaim: "preferred_username", ProviderName: "Test provider",
	})
	if err != nil {
		t.Fatal(err)
	}
	address, err := provider.AuthorizationURL("state-value", "expected-nonce", "challenge-value", 0)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	query := authorization.Query()
	for name, want := range map[string]string{
		"state": "state-value", "nonce": "expected-nonce", "code_challenge": "challenge-value",
		"code_challenge_method": "S256", "redirect_uri": redirect,
	} {
		if query.Get(name) != want {
			t.Fatalf("authorization %s=%q, want %q", name, query.Get(name), want)
		}
	}
	if scopes := strings.Fields(query.Get("scope")); len(scopes) != 2 || scopes[0] != "openid" || scopes[1] != "profile" {
		t.Fatalf("scopes=%v", scopes)
	}
	if query.Has("prompt") || query.Has("max_age") {
		t.Fatal("a fresh sign-in was asked for without force_login")
	}
	if _, err := provider.ExchangeAndVerify(context.Background(), "reused-login", "pkce-verifier", "expected-nonce", time.Now(), 0); err != nil {
		t.Fatal("an earlier provider sign-in was refused without force_login:", err)
	}
	// Confirming it's them in Management asks for a sign-in from the last ten
	// minutes, and takes nothing older.
	const maxAge = 10 * time.Minute
	confirming, err := provider.AuthorizationURL("state-value", "expected-nonce", "challenge-value", maxAge)
	if err != nil {
		t.Fatal(err)
	}
	if recent, err := url.Parse(confirming); err != nil || recent.Query().Has("prompt") || recent.Query().Get("max_age") != "600" {
		t.Fatalf("a confirmation didn't ask for a recent sign-in: %s %v", confirming, err)
	}
	for _, code := range []string{"reused-login", "valid"} {
		if _, err := provider.ExchangeAndVerify(context.Background(), code, "pkce-verifier", "expected-nonce", time.Now(), maxAge); err == nil {
			t.Fatalf("a confirmation took the %s sign-in, an hour old or of unknown age", code)
		}
	}
	for code, age := range map[string]time.Duration{"fresh-login": 0, "recent-login": 5 * time.Minute} {
		identity, err := provider.ExchangeAndVerify(context.Background(), code, "pkce-verifier", "expected-nonce", time.Now(), maxAge)
		if err != nil {
			t.Fatalf("a confirmation refused the %s: %v", code, err)
		}
		if got := time.Since(identity.SignedInAt); got < age || got > age+time.Minute {
			t.Fatalf("the %s was %s ago, want %s", code, got, age)
		}
	}

	identity, err := provider.ExchangeAndVerify(context.Background(), "valid", "pkce-verifier", "expected-nonce", time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Issuer != server.URL || identity.Subject != "subject-1" || identity.Username != "alice" || !identity.SignedInAt.IsZero() {
		t.Fatalf("identity=%+v", identity)
	}
	if receivedVerifier != "pkce-verifier" {
		t.Fatalf("token endpoint verifier=%q", receivedVerifier)
	}

	for _, code := range []string{"wrong-nonce", "wrong-audience", "wrong-issuer", "expired", "unsigned", "wrong-azp"} {
		t.Run(code, func(t *testing.T) {
			if _, err := provider.ExchangeAndVerify(context.Background(), code, "pkce-verifier", "expected-nonce", time.Now(), 0); err == nil {
				t.Fatalf("%s token was accepted", code)
			}
		})
	}
}

func signedJWT(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "test-key", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func unsignedJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
}

func writeJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Error(fmt.Errorf("write JSON: %w", err))
	}
}

func TestForceLoginRequiresAFreshProviderSignIn(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	handler := http.NewServeMux()
	handler.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, map[string]any{
			"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize",
			"token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	handler.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
		}}})
	})
	handler.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse token form: %v", err)
		}
		claims := map[string]any{
			"iss": server.URL, "sub": "subject-1", "aud": "grant-client", "nonce": "expected-nonce", "preferred_username": "alice",
			"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(),
		}
		switch r.PostForm.Get("code") {
		case "fresh":
			claims["auth_time"] = time.Now().Unix()
		case "reused":
			claims["auth_time"] = time.Now().Add(-time.Hour).Unix()
		}
		writeJSON(t, w, map[string]any{"access_token": "not-logged", "token_type": "Bearer", "id_token": signedJWT(t, key, claims)})
	})
	server = httptest.NewServer(handler)
	defer server.Close()

	provider, err := NewOIDCProvider(context.Background(), OIDCConfig{
		Issuer: server.URL, ClientID: "grant-client", ClientSecret: "client-secret",
		RedirectURL: "https://grant.example.test/login/oidc/callback", UsernameClaim: "preferred_username", ForceLogin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	address, err := provider.AuthorizationURL("state", "expected-nonce", "challenge", 0)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	if query := authorization.Query(); query.Get("prompt") != "login" || query.Get("max_age") != "0" {
		t.Fatalf("force_login did not ask for a fresh sign-in: %v", query)
	}
	started := time.Now()
	if _, err := provider.ExchangeAndVerify(context.Background(), "fresh", "verifier", "expected-nonce", started, 0); err != nil {
		t.Fatal("fresh sign-in refused:", err)
	}
	for _, code := range []string{"reused", "no-auth-time"} {
		if _, err := provider.ExchangeAndVerify(context.Background(), code, "verifier", "expected-nonce", started, 0); err == nil {
			t.Fatalf("%s sign-in accepted with force_login", code)
		}
	}
}

// With required_acr, Grant asks the provider for those classes and refuses an
// ID token that doesn't carry one of them, since a provider may ignore the
// request.
func TestRequiredACRRefusesOtherSignIns(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	handler := http.NewServeMux()
	handler.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, map[string]any{
			"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize",
			"token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	handler.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
		}}})
	})
	handler.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse token form: %v", err)
		}
		claims := map[string]any{
			"iss": server.URL, "sub": "subject-1", "aud": "grant-client", "nonce": "expected-nonce", "preferred_username": "alice",
			"exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(),
		}
		if code := r.PostForm.Get("code"); code != "none" {
			claims["acr"] = code
		}
		writeJSON(t, w, map[string]any{"access_token": "not-logged", "token_type": "Bearer", "id_token": signedJWT(t, key, claims)})
	})
	server = httptest.NewServer(handler)
	defer server.Close()

	provider, err := NewOIDCProvider(context.Background(), OIDCConfig{
		Issuer: server.URL, ClientID: "grant-client", ClientSecret: "client-secret",
		RedirectURL: "https://grant.example.test/login/oidc/callback", UsernameClaim: "preferred_username", RequiredACR: []string{"mfa", "phrh"},
	})
	if err != nil {
		t.Fatal(err)
	}
	address, err := provider.AuthorizationURL("state", "expected-nonce", "challenge", 0)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	if got := authorization.Query().Get("acr_values"); got != "mfa phrh" {
		t.Fatalf("acr_values = %q", got)
	}
	for _, code := range []string{"mfa", "phrh"} {
		if _, err := provider.ExchangeAndVerify(context.Background(), code, "verifier", "expected-nonce", time.Now(), 0); err != nil {
			t.Fatalf("acr %s refused: %v", code, err)
		}
	}
	for _, code := range []string{"pwd", "none"} {
		if _, err := provider.ExchangeAndVerify(context.Background(), code, "verifier", "expected-nonce", time.Now(), 0); err == nil {
			t.Fatalf("acr %s accepted", code)
		}
	}
}

// A provider that is away when Grant starts doesn't stop it. Signing in with
// the provider fails until Grant reaches it, then works without a restart.
func TestOIDCProviderCanComeBackAfterStartup(t *testing.T) {
	var reachable atomic.Bool
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !reachable.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize",
			"token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/keys"})
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	provider := startOIDCProvider(ctx, "management_ui", OIDCConfig{Issuer: server.URL, ClientID: "grant-client", ClientSecret: "client-secret",
		RedirectURL: "https://grant.example.test/login/oidc/callback"}, 10*time.Millisecond)
	if _, err := provider.AuthorizationURL("state", "nonce", "challenge", 0); !errors.Is(err, ErrOIDCUnreachable) {
		t.Fatalf("provider away: %v", err)
	}
	if _, err := provider.ExchangeAndVerify(ctx, "code", "verifier", "nonce", time.Now(), 0); !errors.Is(err, ErrOIDCUnreachable) {
		t.Fatalf("exchange with the provider away: %v", err)
	}
	reachable.Store(true)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		address, err := provider.AuthorizationURL("state", "nonce", "challenge", 0)
		if err == nil {
			if !strings.HasPrefix(address, server.URL+"/authorize?") {
				t.Fatal("authorization URL:", address)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("Grant never reached the provider:", err)
		}
	}
}
