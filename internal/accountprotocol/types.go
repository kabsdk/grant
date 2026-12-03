package accountprotocol

import "encoding/json"

type Secret string
type ID string
type Time string
type Password string
type Email string
type Username string
type Revision int64
type ClientIP string
type BrowserContext struct {
	Origin    string    `json:"origin"`
	CSRFToken Secret    `json:"csrf_token"`
	ClientIP  *ClientIP `json:"client_ip,omitempty"`
}
type PreauthRequest struct {
	Origin   string    `json:"origin"`
	ClientIP *ClientIP `json:"client_ip,omitempty"`
}
type EmptyMutation struct {
	BrowserContext BrowserContext `json:"browser_context"`
}
type PreauthIssued struct {
	Family    string `json:"family"`
	Token     Secret `json:"token"`
	CSRFToken Secret `json:"csrf_token"`
	ExpiresAt Time   `json:"expires_at"`
}
type AccountCredential struct {
	Family    string `json:"family"`
	Token     Secret `json:"token"`
	CSRFToken Secret `json:"csrf_token"`
	ExpiresAt Time   `json:"expires_at"`
	// KnownBrowser, after a password sign-in, is the browser's token to keep
	// until KnownBrowserExpiresAt (see LDAPSignIn.KnownBrowser).
	KnownBrowser          Secret `json:"known_browser,omitempty"`
	KnownBrowserExpiresAt Time   `json:"known_browser_expires_at,omitempty"`
}
type ResetCredential struct {
	Family    string `json:"family"`
	Token     Secret `json:"token"`
	CSRFToken Secret `json:"csrf_token"`
	ExpiresAt Time   `json:"expires_at"`
}
type EnrollmentCredential struct {
	Family    string `json:"family"`
	Token     Secret `json:"token"`
	CSRFToken Secret `json:"csrf_token"`
	ExpiresAt Time   `json:"expires_at"`
}
type Context struct {
	Family    string `json:"family"`
	CSRFToken Secret `json:"csrf_token"`
	ExpiresAt Time   `json:"expires_at"`
}
type Profile struct {
	DisplayName string   `json:"display_name"`
	Surname     string   `json:"surname"`
	Revision    Revision `json:"revision"`
}
type ProfileUpdate struct {
	DisplayName      string         `json:"display_name"`
	Surname          string         `json:"surname"`
	ExpectedRevision Revision       `json:"expected_revision"`
	BrowserContext   BrowserContext `json:"browser_context"`
}
type AcceptedEmail struct {
	Address  Email    `json:"address"`
	Version  Revision `json:"version"`
	Verified bool     `json:"verified"`
}
type Projection struct {
	State               string   `json:"state"`
	DesiredEmailVersion Revision `json:"desired_email_version"`
	AppliedEmailVersion *int64   `json:"applied_email_version"`
	ObservedAt          *Time    `json:"observed_at"`
	Error               string   `json:"error"`
}

// ServiceCatalog is what My account shows under Services: the services and
// the person's own requests.
type ServiceCatalog struct {
	Username Username         `json:"username"`
	Services []CatalogService `json:"services"`
	Requests []CatalogRequest `json:"requests"`
}

// CatalogService is an active service and the roles a person can request.
type CatalogService struct {
	ID          ID            `json:"id"`
	Name        string        `json:"name"`
	DisplayName string        `json:"display_name"`
	Description string        `json:"description"`
	URL         string        `json:"url"`
	Roles       []CatalogRole `json:"roles"`
}

// CatalogRole is an offered role and where the person stands with it: held,
// pending or available.
type CatalogRole struct {
	ID          ID     `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
	State       string `json:"state"`
}

// CatalogRequest is a request for the person's access: pending, approved,
// rejected or cancelled. Withdrawable is true for a pending request they made
// themselves.
type CatalogRequest struct {
	ID           ID     `json:"id"`
	Target       string `json:"target"`
	Status       string `json:"status"`
	CreatedAt    Time   `json:"created_at"`
	ResolvedAt   Time   `json:"resolved_at,omitempty"`
	Withdrawable bool   `json:"withdrawable"`
}

// ServiceRoleRequest asks for a role a service offers, for oneself.
type ServiceRoleRequest struct {
	ServiceID      ID             `json:"service_id"`
	RoleID         ID             `json:"role_id"`
	BrowserContext BrowserContext `json:"browser_context"`
}

// LinkStatus says whether an emailed reset or welcome link still works.
// Purpose is recovery or enrollment; State is valid, used, expired or invalid.
type LinkStatus struct {
	Purpose string `json:"purpose"`
	State   string `json:"state"`
}
type Workflow struct {
	RequestID            ID       `json:"request_id"`
	Purpose              string   `json:"purpose"`
	Address              Email    `json:"address"`
	State                string   `json:"state"`
	ExpiresAt            Time     `json:"expires_at"`
	MailStatus           string   `json:"mail_status"`
	RequiredProofs       []string `json:"required_proofs"`
	AcceptedEmailChanged bool     `json:"accepted_email_changed"`
}
type PasswordPolicy struct {
	Revision          Revision        `json:"revision"`
	MinimumLength     int64           `json:"minimum_length"`
	MaximumLength     int64           `json:"maximum_length"`
	MaximumUTF8Bytes  int64           `json:"maximum_utf8_bytes"`
	MaximumAgeSeconds json.RawMessage `json:"maximum_age_seconds"`
	HistoryCount      int64           `json:"history_count"`
	RequireSpecial    bool            `json:"require_special"`
	ProjectionState   string          `json:"projection_state"`
}
type Account struct {
	Username            Username       `json:"username"`
	Profile             Profile        `json:"profile"`
	Email               AcceptedEmail  `json:"email"`
	PendingEmail        *Workflow      `json:"pending_email"`
	DirectoryProjection Projection     `json:"directory_projection"`
	PasswordMode        string         `json:"password_mode"`
	PasswordPolicy      PasswordPolicy `json:"password_policy"`
	Actions             []string       `json:"actions"`
	// PasswordResetBlockedBy explains, one line per group, why
	// self-service password reset is off for the person; empty when they may
	// reset a forgotten password through their mailbox.
	PasswordResetBlockedBy []string `json:"password_reset_blocked_by"`
}
type LDAPSignIn struct {
	Username Username `json:"username"`
	Password Password `json:"password"`
	// KnownBrowser is the token this browser was given at an earlier
	// password sign-in, if any. A browser known for the account may still try
	// its password while the account is locked by others' guessing.
	KnownBrowser   Secret         `json:"known_browser,omitempty"`
	BrowserContext BrowserContext `json:"browser_context"`
}
type EmailChangeRequest struct {
	ProposedEmail   Email          `json:"proposed_email"`
	CurrentPassword Password       `json:"current_password"`
	BrowserContext  BrowserContext `json:"browser_context"`
}
type EmailProof struct {
	Token          Secret         `json:"token"`
	BrowserContext BrowserContext `json:"browser_context"`
}
type RecoveryRequest struct {
	Username       Username       `json:"username"`
	BrowserContext BrowserContext `json:"browser_context"`
}
type RecoveryAccepted struct {
	Message string `json:"message"`
}
type LimitedProof struct {
	Token          Secret         `json:"token"`
	BrowserContext BrowserContext `json:"browser_context"`
}
type PasswordChange struct {
	CurrentPassword        Password       `json:"current_password"`
	NewPassword            Password       `json:"new_password"`
	Confirmation           Password       `json:"confirmation"`
	ExpectedPolicyRevision Revision       `json:"expected_policy_revision"`
	BrowserContext         BrowserContext `json:"browser_context"`
}
type PasswordCompletion struct {
	NewPassword            Password       `json:"new_password"`
	Confirmation           Password       `json:"confirmation"`
	ExpectedPolicyRevision Revision       `json:"expected_policy_revision"`
	BrowserContext         BrowserContext `json:"browser_context"`
}
type PasswordOperation struct {
	OperationID            ID     `json:"operation_id"`
	State                  string `json:"state"`
	Source                 string `json:"source"`
	ClaimedAt              Time   `json:"claimed_at"`
	FinishedAt             *Time  `json:"finished_at"`
	Failure                string `json:"failure"`
	BrowserSessionsRevoked bool   `json:"browser_sessions_revoked"`
	APITokensChanged       bool   `json:"api_tokens_changed"`
}
