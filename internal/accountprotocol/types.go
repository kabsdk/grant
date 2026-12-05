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
// where the person stands with each role.
type ServiceCatalog struct {
	Username Username         `json:"username"`
	Services []CatalogService `json:"services"`
	// Access is every role and group the person holds directly, from
	// Services or not.
	Access []Holding `json:"access"`
}

// Holding is a role or group the person holds directly: Kind is role or
// group, EndsOn its last day, if it has one.
type Holding struct {
	Kind        string `json:"kind"`
	ID          ID     `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	EndsOn      string `json:"ends_on,omitempty"`
}

// CatalogService is an active service and the roles a person can request.
// CanAsk is false when the service lets only members of some groups ask and
// the person is in none: Services doesn't show it, and Roles are only those
// they hold.
type CatalogService struct {
	ID          ID            `json:"id"`
	Name        string        `json:"name"`
	DisplayName string        `json:"display_name"`
	Description string        `json:"description"`
	URL         string        `json:"url"`
	CanAsk      bool          `json:"can_ask"`
	Roles       []CatalogRole `json:"roles"`
}

// CatalogRole is an offered role and where the person stands with it: held,
// keeping (held, with a request to keep it longer waiting), pending or
// available; Request is the waiting request. EndsOn is the last day of their
// own assignment, if it has one, and TimeLimit the role's time limit in
// words, such as "6 months".
// Durations are the lengths they may ask for, shortest first, and Duration
// the one to offer first; for a held role, only lengths that keep it longer.
// Through names what they hold directly that gives everything a held role
// gives, when they have it that way, and ThroughEndsOn its last day.
type CatalogRole struct {
	ID            ID         `json:"id"`
	Name          string     `json:"name"`
	DisplayName   string     `json:"display_name"`
	Description   string     `json:"description"`
	State         string     `json:"state"`
	Request       ID         `json:"request,omitempty"`
	EndsOn        string     `json:"ends_on,omitempty"`
	TimeLimit     string     `json:"time_limit,omitempty"`
	Durations     []Duration `json:"durations"`
	Duration      string     `json:"duration"`
	Through       string     `json:"through,omitempty"`
	ThroughEndsOn string     `json:"through_ends_on,omitempty"`
}

// Duration is how long a request asks for, from approval: a code such as
// "3m" or "none", and its label. Ends, when set, is the last day it gives
// if approved today.
type Duration struct {
	Code  string `json:"code"`
	Label string `json:"label"`
	Ends  string `json:"ends,omitempty"`
}

// ServiceRoleRequest asks for a role a service offers, for oneself: for
// Duration from approval, a code from the role's Durations, with an
// optional Reason for whoever decides.
type ServiceRoleRequest struct {
	ServiceID      ID             `json:"service_id"`
	RoleID         ID             `json:"role_id"`
	Duration       string         `json:"duration"`
	Reason         string         `json:"reason"`
	BrowserContext BrowserContext `json:"browser_context"`
}

// RequestNav is what My account's menu shows: the person's username, Mine,
// their own requests that wait for approval, and Waiting, those that wait
// for their decision. Approver is true when they decide requests at all.
type RequestNav struct {
	Username Username `json:"username"`
	Mine     int      `json:"mine"`
	Waiting  int      `json:"waiting"`
	Approver bool     `json:"approver"`
}

// RequestQuery asks for one page of requests. View is pending or decided
// for requests for the person's own access, waiting or byme for those they
// decide; Query keeps those whose person, group, role or service contains it.
type RequestQuery struct {
	View   string `json:"view"`
	Query  string `json:"query"`
	Offset int    `json:"offset"`
}

// RequestPageSize is how many requests one page of a list holds.
const RequestPageSize = 50

// RequestList is a page of requests. Total is how many the view holds and
// Matched how many of those match the query; Waiting and ByMe count the
// two views of requests the person decides.
type RequestList struct {
	Requests []RequestSummary `json:"requests"`
	Total    int              `json:"total"`
	Matched  int              `json:"matched"`
	Waiting  int              `json:"waiting"`
	ByMe     int              `json:"by_me"`
}

// RequestSummary is a request as a list shows it. Target is the group or
// role's display name and TargetName its name; Service is where it was asked
// in My account, and ServiceGone true when that service no longer offers
// it. ForMe and ByMe say whether the person is who it is for and who asked.
// HowLong is what it gives, or what was asked once it gives nothing.
type RequestSummary struct {
	ID                ID     `json:"id"`
	Target            string `json:"target"`
	TargetName        string `json:"target_name"`
	Kind              string `json:"kind"`
	Service           string `json:"service,omitempty"`
	ServiceGone       bool   `json:"service_gone"`
	Subject           string `json:"subject"`
	SubjectUsername   string `json:"subject_username"`
	ForMe             bool   `json:"for_me"`
	Requester         string `json:"requester"`
	RequesterUsername string `json:"requester_username"`
	ByMe              bool   `json:"by_me"`
	Keep              bool   `json:"keep"`
	HowLong           string `json:"how_long"`
	Status            string `json:"status"`
	Approvals         int    `json:"approvals"`
	ApprovalsRequired int    `json:"approvals_required"`
	CreatedAt         Time   `json:"created_at"`
	EndsOn            string `json:"ends_on,omitempty"`
}

// RequestDetail is one request with everything its page shows. Asked is
// what was asked for, Gives the code of what it gives if approved now and
// GivesEnds that day; HasUntil, for a request to keep access, is its last
// day now. Choices are what the person may give when approving, Gives and
// shorter. DecidedByMe is true once the person approved or rejected it.
// NeedsPassword is true when approving gives rights in Grant, so the person
// confirms it with their password; PasswordUnavailable when that can't be
// done here.
type RequestDetail struct {
	Request             RequestSummary   `json:"request"`
	Reason              string           `json:"reason"`
	Asked               string           `json:"asked"`
	Gives               string           `json:"gives"`
	GivesLabel          string           `json:"gives_label"`
	GivesEnds           string           `json:"gives_ends,omitempty"`
	TimeLimit           string           `json:"time_limit,omitempty"`
	HasUntil            string           `json:"has_until,omitempty"`
	Decisions           []RequestVerdict `json:"decisions"`
	Brings              []BroughtGroup   `json:"brings"`
	Earlier             []RequestSummary `json:"earlier"`
	History             []RequestEvent   `json:"history"`
	Choices             []Duration       `json:"choices"`
	CanDecide           bool             `json:"can_decide"`
	CanWithdraw         bool             `json:"can_withdraw"`
	DecidedByMe         bool             `json:"decided_by_me"`
	NeedsPassword       bool             `json:"needs_password"`
	PasswordUnavailable bool             `json:"password_unavailable"`
	RequesterEmailed    bool             `json:"requester_emailed"`
}

// RequestVerdict is one approver's decision; HowLong is what an approval
// chose to give.
type RequestVerdict struct {
	Approver         string `json:"approver"`
	ApproverUsername string `json:"approver_username"`
	Decision         string `json:"decision"`
	Reason           string `json:"reason"`
	HowLong          string `json:"how_long"`
	At               Time   `json:"at"`
}

// BroughtGroup is a group a request brings; Has is true when the person it
// is for has it now, until Until, or with no end when Until is empty.
type BroughtGroup struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Has         bool   `json:"has"`
	Until       string `json:"until,omitempty"`
}

// RequestEvent is a line of a request's history; By is who did it, or
// Grant.
type RequestEvent struct {
	At   Time   `json:"at"`
	Text string `json:"text"`
	By   string `json:"by"`
}

// RequestDecision approves or rejects a request. An approval may give
// Duration, a code no longer than what the request gives, or "" for that;
// it needs the person's Password when the request needs one. A rejection
// needs a Reason.
type RequestDecision struct {
	Decision       string         `json:"decision"`
	Duration       string         `json:"duration"`
	Reason         string         `json:"reason"`
	Password       Password       `json:"password"`
	BrowserContext BrowserContext `json:"browser_context"`
}

// DecisionOutcome is the request after a decision, and the next request
// waiting for the person, if any.
type DecisionOutcome struct {
	Request RequestSummary `json:"request"`
	Next    ID             `json:"next,omitempty"`
	// Message says what the decision did.
	Message string `json:"message"`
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
	RequireMix        bool            `json:"require_mix"`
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
