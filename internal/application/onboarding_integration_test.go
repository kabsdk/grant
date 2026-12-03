package application_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"grant/internal/accountconfig"
	"grant/internal/accountmail"
	"grant/internal/accounts"
	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/personpassword"
)

type onboardingDirectory struct{}

func (onboardingDirectory) CheckEnrollmentTarget(context.Context, string, personpassword.Policy) error {
	return errors.New("new LDAP entry has not been projected yet")
}

type onboardingTransport func(context.Context, accountmail.Message) error

func (f onboardingTransport) Send(ctx context.Context, m accountmail.Message) error { return f(ctx, m) }

type failingOnboarding struct{}

func (failingOnboarding) QueueNewPersonInvitation(context.Context, pgx.Tx, string) error {
	return errors.New("fixture queue failure")
}
func (failingOnboarding) SendPasswordSetup(context.Context, string) error {
	return errors.New("fixture send failure")
}

type readyDirectory struct{}

func (readyDirectory) CheckEnrollmentTarget(context.Context, string, personpassword.Policy) error {
	return nil
}

// Creating a person emails them only when the creator asks, so a script or a
// rebuild from inventory sends nothing.
func TestPersonCreationEmailsOnlyWhenAsked(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	store, err := accountmail.NewStore(f.pool, "https://accounts.example.test")
	if err != nil {
		t.Fatal(err)
	}
	c := accountconfig.Config{}
	issuer, err := accounts.NewInvitationIssuer(ctx, f.pool, c, store, onboardingDirectory{}, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	f.app.ConfigurePersonOnboarding(issuer)
	quiet, err := f.app.CreateUser(ctx, application.CreateUser{Username: "quiet_person", DisplayName: "Quiet person", Email: "quiet@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	var queued int
	err = f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM account_workflows WHERE user_id=$1)+(SELECT count(*) FROM account_tokens WHERE user_id=$1)
		+(SELECT count(*) FROM account_mail_outbox WHERE user_id=$1)`, quiet.ID).Scan(&queued)
	if err != nil || queued != 0 {
		t.Fatal("a person created without asking got an email", queued, err)
	}
	_, err = f.app.CreateUser(ctx, application.CreateUser{Username: "linked_service", DisplayName: "Service", Kind: "service", SendPasswordLink: true})
	if !application.IsKind(err, application.KindValidation) {
		t.Fatal("a service account was offered a set-password link", err)
	}
}

func TestPersonCreationQueuesOneWelcomeAndReplaysWithoutSendingAgain(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	store, err := accountmail.NewStore(f.pool, "https://accounts.example.test")
	if err != nil {
		t.Fatal(err)
	}
	c := accountconfig.Config{}
	issuer, err := accounts.NewInvitationIssuer(ctx, f.pool, c, store, onboardingDirectory{}, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	f.app.ConfigurePersonOnboarding(issuer)
	cmd := application.CreateUser{Username: "welcome_person", DisplayName: "Welcome person", Email: "welcome@example.test", SendPasswordLink: true, IdempotencyKey: "welcome-once", RequestHash: strings.Repeat("a", 64)}
	user, err := f.app.CreateUser(ctx, cmd)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := f.app.CreateUser(ctx, cmd)
	if err != nil || replayed.ID != user.ID {
		t.Fatal("creation did not replay", err)
	}
	var workflows, tokens, messages, events int
	var verified bool
	err = f.pool.QueryRow(ctx, `SELECT
	 (SELECT count(*) FROM account_workflows WHERE user_id=$1 AND purpose='enrollment'),
	 (SELECT count(*) FROM account_tokens WHERE user_id=$1 AND purpose='enrollment'),
	 (SELECT count(*) FROM account_mail_outbox WHERE user_id=$1 AND purpose='enrollment'),
	 (SELECT count(*) FROM audit_events WHERE event_type='account_enrollment.invited'),
	 verified_email_version IS NOT NULL FROM account_security_state WHERE user_id=$1`, user.ID).Scan(&workflows, &tokens, &messages, &events, &verified)
	if err != nil || workflows != 1 || tokens != 1 || messages != 1 || events != 1 || verified {
		t.Fatalf("welcome not atomic/idempotent: %d %d %d %d %v %v", workflows, tokens, messages, events, verified, err)
	}
	// Only an in-memory fixture transport is used; no SMTP connection is made.
	did, err := store.Step(ctx, onboardingTransport(func(_ context.Context, m accountmail.Message) error {
		if m.Recipient != "welcome@example.test" || m.Username != "welcome_person" || m.Purpose != "enrollment" || !strings.HasPrefix(m.Link, "https://accounts.example.test/reset-password#token=") {
			t.Fatal("wrong welcome link or recipient")
		}
		return nil
	}))
	if err != nil || !did {
		t.Fatal("welcome dispatch", err)
	}
	service, err := f.app.CreateUser(ctx, application.CreateUser{Username: "welcome_service", DisplayName: "Service", Kind: "service"})
	if err != nil {
		t.Fatal(err)
	}
	err = f.pool.QueryRow(ctx, `SELECT count(*) FROM account_mail_outbox WHERE user_id=$1`, service.ID).Scan(&messages)
	if err != nil || messages != 0 {
		t.Fatal("service account got a welcome", err)
	}
}

func TestWelcomeQueueFailureRollsBackPersonAndIdempotencyClaim(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.app.ConfigurePersonOnboarding(failingOnboarding{})
	cmd := application.CreateUser{Username: "retry_welcome", DisplayName: "Retry", Email: "retry@example.test", SendPasswordLink: true, IdempotencyKey: "retry-welcome", RequestHash: strings.Repeat("b", 64)}
	leftBehind := func(why string) {
		t.Helper()
		var count int
		err := f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM users WHERE username='retry_welcome')+(SELECT count(*) FROM api_idempotency_keys WHERE idempotency_key='retry-welcome')`).Scan(&count)
		if err != nil || count != 0 {
			t.Fatal("partial account left behind:", why, err)
		}
	}
	if _, err := f.app.CreateUser(ctx, cmd); !application.IsKind(err, application.KindUnavailable) {
		t.Fatal("creation succeeded without welcome", err)
	}
	leftBehind("queue failure")
	// Without mail, asking for the link creates nobody rather than a person
	// who silently never hears from Grant.
	f.app.ConfigurePersonOnboarding(nil)
	if _, err := f.app.CreateUser(ctx, cmd); !application.IsKind(err, application.KindUnavailable) {
		t.Fatal("creation asked for a link Grant can't send", err)
	}
	leftBehind("mail disabled")
	cmd.SendPasswordLink, cmd.RequestHash = false, strings.Repeat("c", 64)
	if _, err := f.app.CreateUser(ctx, cmd); err != nil {
		t.Fatal("creation retry blocked", err)
	}
}

func TestPersonDetailShowsWhetherTheEmailIsVerified(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	user, err := f.app.CreateUser(ctx, application.CreateUser{Username: "verify_person", DisplayName: "Verify person", Email: "verify@example.test", IdempotencyKey: "verify-once", RequestHash: strings.Repeat("b", 64)})
	if err != nil {
		t.Fatal(err)
	}
	verified := func() bool {
		t.Helper()
		d, err := f.app.GetUserDetail(ctx, user.ID)
		if err != nil {
			t.Fatal(err)
		}
		return d.EmailVerified
	}
	if verified() {
		t.Fatal("new address shown as verified")
	}
	if _, err = f.pool.Exec(ctx, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, user.ID); err != nil {
		t.Fatal(err)
	}
	if !verified() {
		t.Fatal("verified address not shown as verified")
	}
	email := "changed@example.test"
	if _, err = f.app.PatchUser(ctx, application.UserPatch{ID: user.ID, Email: &email, ExpectedRevision: user.Revision}); err != nil {
		t.Fatal(err)
	}
	if verified() {
		t.Fatal("changed address still shown as verified")
	}
}

func TestAdministratorSendsPasswordAndVerificationLinks(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	uid := f.user("mail_person")
	other := f.user("mail_bystander")
	if _, err := f.app.SendPasswordReset(ctx, "mail_person"); !application.IsKind(err, application.KindUnavailable) {
		t.Fatal("password link sent while disabled:", err)
	}
	if _, err := f.app.SendEmailVerification(ctx, "mail_person"); !application.IsKind(err, application.KindUnavailable) {
		t.Fatal("verification sent while disabled:", err)
	}
	store, err := accountmail.NewStore(f.pool, "https://accounts.example.test")
	if err != nil {
		t.Fatal(err)
	}
	c := accountconfig.Config{}
	mail, err := accounts.NewInvitationIssuer(ctx, f.pool, c, store, readyDirectory{}, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	f.app.ConfigurePersonOnboarding(mail)
	f.app.ConfigurePersonVerification(mail)
	sql := func(query string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	queued := func(purpose string) int {
		t.Helper()
		var count int
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM account_mail_outbox mail JOIN account_workflows workflow ON workflow.id=mail.workflow_id
			WHERE mail.user_id=$1 AND workflow.purpose=$2`, uid, purpose).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	allowMail := func() { sql(`UPDATE account_mail_outbox SET created_at=clock_timestamp()-interval '61 seconds'`) }
	sql(`UPDATE person_password_policy SET projection_status='applied',applied_revision=revision`)

	// Only someone who manages the person, and only for active people.
	if _, err := f.app.SendPasswordReset(as(other), "mail_person"); !application.IsKind(err, application.KindForbidden) {
		t.Fatal("a person emailed someone else:", err)
	}
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "mail_service", DisplayName: "Service", Kind: "service"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.SendPasswordReset(ctx, "mail_service"); !application.IsKind(err, application.KindConflict) {
		t.Fatal("password link for a service account:", err)
	}

	// An unverified person gets a set-password link, which also verifies.
	sent, err := f.app.SendPasswordReset(ctx, "mail_person")
	if err != nil || sent.Email != "mail_person@example.test" || queued("enrollment") != 1 {
		t.Fatal("password link not queued:", sent, err)
	}
	if _, err := f.app.SendPasswordReset(ctx, "mail_person"); !application.IsKind(err, application.KindConflict) {
		t.Fatal("a second email within a minute:", err)
	}

	// One verification email at a time; the page shows it is waiting.
	allowMail()
	if _, err := f.app.SendEmailVerification(ctx, "mail_person"); err != nil || queued("current_verification") != 1 {
		t.Fatal("verification not queued:", err)
	}
	detail, err := f.app.GetUserDetail(ctx, uid)
	if err != nil || detail.VerificationSentAt == nil || detail.EmailVerified {
		t.Fatal("waiting verification not shown:", detail.VerificationSentAt, err)
	}
	allowMail()
	if _, err := f.app.SendEmailVerification(ctx, "mail_person"); !application.IsKind(err, application.KindConflict) || queued("current_verification") != 1 {
		t.Fatal("second verification while one waits:", err)
	}

	// A verified address needs no verification; a password link still works.
	sql(`UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, uid)
	if _, err := f.app.SendEmailVerification(ctx, "mail_person"); !application.IsKind(err, application.KindConflict) {
		t.Fatal("verification for a verified address:", err)
	}
	if _, err := f.app.SendPasswordReset(ctx, "mail_person"); err != nil || queued("enrollment") != 2 {
		t.Fatal("password link for a verified person:", err)
	}
	disabled := "disabled"
	if _, err := f.app.PatchUser(ctx, application.UserPatch{Username: "mail_person", Status: &disabled, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	allowMail()
	if _, err := f.app.SendPasswordReset(ctx, "mail_person"); !application.IsKind(err, application.KindConflict) {
		t.Fatal("password link for a disabled person:", err)
	}
}
