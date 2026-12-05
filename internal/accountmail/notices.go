package accountmail

import (
	"context"
	"errors"
	"fmt"
	"grant/internal/clock"
	"time"

	"grant/internal/accountstate"

	"github.com/jackc/pgx/v5"
)

// Notices tell a person about their account and carry no link. Each belongs
// to a finished workflow of purpose notice, made with it, whose
// previous_email is the recipient; a link's own workflow would cancel the
// notice when the link is used or replaced.
const (
	// NoticeResetBlocked answers Forgot password for a person whose
	// self-service password reset is off: why, and whom to ask.
	NoticeResetBlocked = "reset_blocked_notice"
	// NoticeResetLink tells a person that an administrator made them a
	// reset link to hand over, which Grant never emails.
	NoticeResetLink = "reset_link_notice"
	// NoticeAccessEnding reminds a person that a group or role given to them
	// ends, from management's access_reminders.
	NoticeAccessEnding = "access_ending_notice"
	// NoticeRequestWaiting asks an approver to decide a request, and
	// NoticeRequestDecided tells the requester the decision, from
	// management's request_notices. Both link to My account.
	NoticeRequestWaiting = "request_waiting_notice"
	NoticeRequestDecided = "request_decided_notice"
	// NoticeEmailChanged tells a person's previous confirmed address that an
	// administrator changed it. It doesn't name the new one: the change may
	// be because the old mailbox is no longer theirs.
	NoticeEmailChanged = "email_changed_notice"
	// NoticeOIDCLinked tells a person that single sign-on was linked to their
	// account, so someone whose name another provider account took can tell.
	NoticeOIDCLinked = "oidc_linked_notice"
)

func notice(purpose string) bool {
	switch purpose {
	case NoticeResetBlocked, NoticeResetLink, NoticeAccessEnding, NoticeRequestWaiting, NoticeRequestDecided, NoticeEmailChanged, NoticeOIDCLinked:
		return true
	}
	return false
}

// AccessEnding is what an access reminder says: the group or role, its last
// day, the groups that end with it, and whether My account can ask to keep it.
type AccessEnding struct {
	Name, DisplayName string
	EndsOn            time.Time
	EndsWith          []string
	KeepInMyAccount   bool
	// KeepAsked is true while a request to keep it longer waits for approval.
	KeepAsked bool
}

// noticeDetails checks that the job's workflow is a notice and fills in
// what the message says. The reasons are read when the message is sent, from
// the same source as everything else; a person no longer blocked gets
// nothing, since asking again now sends them a link.
func noticeDetails(ctx context.Context, tx pgx.Tx, j *job) (bool, error) {
	var isNotice bool
	if err := tx.QueryRow(ctx, `SELECT purpose='notice' FROM account_workflows WHERE id=$1 AND user_id=$2`, j.WorkflowID, j.UserID).Scan(&isNotice); err != nil || !isNotice {
		return false, err
	}
	if j.Purpose == NoticeResetBlocked {
		blockers, err := accountstate.ResetBlockers(ctx, tx, j.UserID)
		if err != nil {
			return false, err
		}
		j.BlockedBy = accountstate.DescribeResetBlockers(blockers)
		return len(j.BlockedBy) > 0, nil
	}
	if j.Purpose == NoticeAccessEnding {
		return accessEndingDetails(ctx, tx, j)
	}
	if j.Purpose == NoticeRequestWaiting || j.Purpose == NoticeRequestDecided {
		return requestDetails(ctx, tx, j)
	}
	if j.Purpose == NoticeResetLink || j.Purpose == NoticeEmailChanged {
		var display, username string
		if err := tx.QueryRow(ctx, `SELECT COALESCE(maker.display_name,''),COALESCE(maker.username,'') FROM account_workflows workflow
			LEFT JOIN users maker ON maker.id=workflow.made_by WHERE workflow.id=$1`, j.WorkflowID).Scan(&display, &username); err != nil {
			return false, err
		}
		j.MadeBy = username
		if display != "" && display != username {
			j.MadeBy = display + ", " + username
		}
	}
	return true, nil
}

// resetBlockedText says that Forgot password sent no link, why, and what to
// do instead. It has no link, so it is safe for whoever reads the mailbox.
func resetBlockedText(m Message, org string) (string, string) {
	account := your(org, "account")
	if m.Username != "" {
		account += " (username " + m.Username + ")"
	}
	body := "Someone asked to reset the password of " + account + ". Forgot password won't work for you, because you are a member of:\r\n\r\n"
	for _, line := range m.BlockedBy {
		body += "  " + line + "\r\n"
	}
	body += "\r\nSo this email has no reset link, and your password stays the same. If you forgot your password, ask your administrator for a reset link.\r\n\r\n" +
		"Didn't ask for this? Ignore this email; nothing changes.\r\n"
	return capital(your(org, "password")) + " was not reset", body
}

// resetLinkText tells the person that an administrator made them a reset
// link, so someone who didn't ask can raise it. The link itself is never
// emailed.
func resetLinkText(m Message, org string) (string, string) {
	account := your(org, "account")
	if m.Username != "" {
		account += " (username " + m.Username + ")"
	}
	who := "An administrator"
	if m.MadeBy != "" {
		who += " (" + m.MadeBy + ")"
	}
	made := m.CreatedAt.In(clock.Zone()).Format("2 January 2006 at 15:04 MST")
	return "A password reset link was made for " + your(org, "account"), who + " made a password reset link for " + account + " on " + made +
		". Administrators hand such a link over themselves; it is never emailed. It works once, within 30 minutes.\r\n\r\n" +
		"If you didn't ask for it, tell your administrator.\r\n"
}

// emailChangedText tells the previous address that an administrator changed
// it, so a person who didn't expect that can raise it.
func emailChangedText(m Message, org string) (string, string) {
	account := your(org, "account")
	if m.Username != "" {
		account += " (username " + m.Username + ")"
	}
	who := "An administrator"
	if m.MadeBy != "" {
		who += " (" + m.MadeBy + ")"
	}
	made := m.CreatedAt.In(clock.Zone()).Format("2 January 2006 at 15:04 MST")
	return "The email address of " + your(org, "account") + " changed", who + " changed the email address of " + account + " on " + made +
		". This address no longer gets mail about your account.\r\n\r\n" +
		"If you didn't expect this, tell your administrator.\r\n"
}

// oidcLinkedText tells a person that their account was linked to a single
// sign-on account, which signs in to it from now on.
func oidcLinkedText(m Message, org string) (string, string) {
	account := your(org, "account")
	if m.Username != "" {
		account += " (username " + m.Username + ")"
	}
	made := m.CreatedAt.In(clock.Zone()).Format("2 January 2006 at 15:04 MST")
	return "Single sign-on was linked to " + your(org, "account"), capital(account) + " was linked to a single sign-on account on " + made +
		", which signs in to it from now on.\r\n\r\nIf you didn't just sign in with single sign-on for the first time, tell your administrator.\r\n"
}

// accessEndingDetails reads the reminder. Access that ended or got another
// last day since it was queued gets no email.
func accessEndingDetails(ctx context.Context, tx pgx.Tx, j *job) (bool, error) {
	a := AccessEnding{}
	var still bool
	err := tx.QueryRow(ctx, `SELECT COALESCE(grp.name,role.name),COALESCE(grp.display_name,role.display_name),reminder.ends_on,
		reminder.ends_with,reminder.keep_in_my_account,
		COALESCE(membership.ended_at IS NULL AND membership.ends_on=reminder.ends_on,assignment.ended_at IS NULL AND assignment.ends_on=reminder.ends_on,false),
		EXISTS (SELECT 1 FROM access_requests request WHERE request.subject_user_id=reminder.user_id AND request.status='pending'
			AND (request.target_group_id=membership.group_id OR request.target_role_id=assignment.role_id))
		FROM access_reminders reminder
		LEFT JOIN user_group_memberships membership ON membership.id=reminder.membership_id
		LEFT JOIN groups grp ON grp.id=membership.group_id
		LEFT JOIN user_role_assignments assignment ON assignment.id=reminder.assignment_id
		LEFT JOIN roles role ON role.id=assignment.role_id
		WHERE reminder.workflow_id=$1 AND reminder.user_id=$2`, j.WorkflowID, j.UserID).
		Scan(&a.Name, &a.DisplayName, &a.EndsOn, &a.EndsWith, &a.KeepInMyAccount, &still, &a.KeepAsked)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || !still {
		return false, err
	}
	j.Access = &a
	return true, nil
}

// accessEndingText says what ends and when, and how to keep it: in My
// account for a role a service there offers, through an administrator
// otherwise, or that a request to keep it is waiting. Link is My account's
// services page, which needs a sign-in.
func accessEndingText(m Message) (string, string) {
	a := m.Access
	what := a.DisplayName
	if a.DisplayName != a.Name {
		what += " (" + a.Name + ")"
	}
	until := a.EndsOn.Format("2 January 2006")
	body := "You have " + what + " until " + until + ", its last day."
	if len(a.EndsWith) > 0 {
		body += " These groups end with it:\r\n\r\n"
		for i, name := range a.EndsWith {
			if i == 10 {
				body += fmt.Sprintf("  and %d more\r\n", len(a.EndsWith)-10)
				break
			}
			body += "  " + name + "\r\n"
		}
	} else {
		body += "\r\n"
	}
	switch {
	case a.KeepAsked:
		body += "\r\nYour request to keep it longer is waiting for approval.\r\n"
	case a.KeepInMyAccount && m.Link != "":
		body += "\r\nTo keep it longer, sign in to My account, open Services and choose Ask to keep it longer:\r\n\r\n" + m.Link + "\r\n"
	default:
		body += "\r\nTo keep it longer, ask your administrator.\r\n"
	}
	body += "\r\nDon't need it anymore? Ignore this email; it ends by itself.\r\n"
	return "Your access to " + a.DisplayName + " lasts until " + until, body
}
