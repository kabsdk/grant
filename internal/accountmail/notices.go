package accountmail

import (
	"context"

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
)

func notice(purpose string) bool { return purpose == NoticeResetBlocked || purpose == NoticeResetLink }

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
	if j.Purpose == NoticeResetLink {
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
func resetBlockedText(m Message) (string, string) {
	account := "your Grant account"
	if m.Username != "" {
		account += " (username " + m.Username + ")"
	}
	body := "Someone asked to reset the password of " + account + ". Self-service password reset is turned off for your account, because you are a member of:\r\n\r\n"
	for _, line := range m.BlockedBy {
		body += "  " + line + "\r\n"
	}
	body += "\r\nSo this email has no reset link, and your password stays the same. If you forgot your password, ask a Grant administrator for a reset link.\r\n\r\n" +
		"Didn't ask for this? Ignore this email; nothing changes.\r\n"
	return "Your Grant password was not reset", body
}

// resetLinkText tells the person that an administrator made them a reset
// link, so someone who didn't ask can raise it. The link itself is never
// emailed.
func resetLinkText(m Message) (string, string) {
	account := "your Grant account"
	if m.Username != "" {
		account += " (username " + m.Username + ")"
	}
	who := "An administrator"
	if m.MadeBy != "" {
		who += " (" + m.MadeBy + ")"
	}
	made := m.CreatedAt.In(mailZone).Format("2 January 2006 at 15:04 MST")
	return "A password reset link was made for your Grant account", who + " made a password reset link for " + account + " on " + made +
		". Administrators hand such a link over themselves; Grant never emails it. It works once, within 30 minutes.\r\n\r\n" +
		"If you didn't ask for it, tell your Grant administrator.\r\n"
}
