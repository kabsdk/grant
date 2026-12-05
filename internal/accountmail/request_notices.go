package accountmail

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// RequestNotice is what a request email says. A waiting one goes to an
// approver; a decided one to the requester, once it is approved or rejected.
type RequestNotice struct {
	ID string
	// Subject is who the access is for, by name and username; Requester who
	// asked, when that is someone else.
	Subject, SubjectUsername, Requester string
	// Target is the role or group by its display name.
	Target, Kind string
	// Service is the My account service it was asked through, if any.
	Service string
	Keep    bool
	// Duration is what was asked for, as a code; Reason the requester's.
	Duration, Reason string
	// Status is approved or rejected for a decided email. DecidedBy names
	// who decided last, Answer is their reason for a rejection, EndsOn is the
	// last day an approval gave, and Shortened is true when an approver
	// gave less than was asked.
	Status, DecidedBy, Answer string
	EndsOn                    *time.Time
	Shortened                 bool
}

// requestDetails reads a request email's request. A waiting email is
// dropped once the request is decided or the approver has decided it; a
// decided email waits for nothing.
func requestDetails(ctx context.Context, tx pgx.Tx, j *job) (bool, error) {
	n := RequestNotice{}
	var kind string
	var decidedByRecipient bool
	err := tx.QueryRow(ctx, `SELECT notice.kind,request.id::text,subject.display_name,subject.username,
			CASE WHEN requester.id<>subject.id THEN requester.display_name ELSE '' END,
			COALESCE(role.display_name,grp.display_name),CASE WHEN role.id IS NOT NULL THEN 'role' ELSE 'group' END,
			COALESCE(service.display_name,''),request.keep_longer,request.duration,request.reason,request.status,request.ends_on,
			COALESCE((SELECT decider.display_name FROM approval_decisions decision JOIN users decider ON decider.id=decision.approver_user_id
				WHERE decision.access_request_id=request.id ORDER BY decision.created_at DESC,decision.id DESC LIMIT 1),''),
			COALESCE((SELECT decision.reason FROM approval_decisions decision WHERE decision.access_request_id=request.id AND decision.decision='reject' LIMIT 1),''),
			EXISTS (SELECT 1 FROM approval_decisions decision WHERE decision.access_request_id=request.id AND decision.decision='approve'
				AND decision.duration<>request.duration),
			EXISTS (SELECT 1 FROM approval_decisions decision WHERE decision.access_request_id=request.id AND decision.approver_user_id=notice.user_id)
		FROM request_notices notice JOIN access_requests request ON request.id=notice.access_request_id
		JOIN users subject ON subject.id=request.subject_user_id JOIN users requester ON requester.id=request.requester_user_id
		LEFT JOIN roles role ON role.id=request.target_role_id LEFT JOIN groups grp ON grp.id=request.target_group_id
		LEFT JOIN services service ON service.id=request.service_id
		WHERE notice.workflow_id=$1 AND notice.user_id=$2`, j.WorkflowID, j.UserID).
		Scan(&kind, &n.ID, &n.Subject, &n.SubjectUsername, &n.Requester, &n.Target, &n.Kind, &n.Service, &n.Keep,
			&n.Duration, &n.Reason, &n.Status, &n.EndsOn, &n.DecidedBy, &n.Answer, &n.Shortened, &decidedByRecipient)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch {
	case j.Purpose == NoticeRequestWaiting && (kind != "waiting" || n.Status != "pending" || decidedByRecipient):
		return false, nil
	case j.Purpose == NoticeRequestDecided && (kind != "decided" || n.Status != "approved" && n.Status != "rejected"):
		return false, nil
	}
	j.Request = &n
	return true, nil
}

// durationWords are request durations in words, as management shows them.
var durationWords = map[string]string{"1w": "1 week", "1m": "1 month", "3m": "3 months", "6m": "6 months", "1y": "1 year", "none": "no end"}

// indented keeps a reason's later lines under its first.
func indented(text string) string {
	return strings.ReplaceAll(text, "\n", "\r\n  ")
}

// requestWaitingText asks an approver to decide, in My account. Nothing is
// decided from the email; Link is the request's page there.
func requestWaitingText(m Message) (string, string) {
	n := m.Request
	verb := "asks for"
	if n.Keep {
		verb = "asks to keep"
	}
	body := n.Subject + " (" + n.SubjectUsername + ") " + verb + " " + n.Target
	if n.Keep {
		body += " longer"
	}
	if n.Service != "" {
		body += ", in " + n.Service
	}
	body += ".\r\n"
	if n.Requester != "" {
		body += n.Requester + " asked for them.\r\n"
	}
	if n.Duration == "none" {
		body += "\r\nHow long: with no end.\r\n"
	} else {
		body += "\r\nHow long: " + durationWords[n.Duration] + ", counted from approval.\r\n"
	}
	if n.Reason != "" {
		body += "Reason: " + indented(n.Reason) + "\r\n"
	} else {
		body += "No reason given.\r\n"
	}
	body += "\r\nSign in to My account to decide. Nothing is approved from this email.\r\n\r\n" + m.Link + "\r\n\r\n" +
		"You get this because you decide requests for " + n.Target + ".\r\n"
	title := n.Subject + " " + verb + " " + n.Target
	if n.Keep {
		title += " longer"
	}
	return title, body
}

// requestDecidedText tells the requester what was decided, by whom, and
// for a rejection why. Link is the request's page in My account.
func requestDecidedText(m Message) (string, string) {
	n := m.Request
	forWhom := "you"
	if n.Requester != "" {
		forWhom = n.Subject
	}
	var title, body string
	if n.Status == "rejected" {
		title = "Your request for " + n.Target + " was rejected"
		body = n.DecidedBy + " rejected your request for " + n.Target
		if n.Requester != "" {
			body += " for " + n.Subject
		}
		body += ":\r\n\r\n  " + indented(n.Answer) + "\r\n"
	} else {
		until := ", with no end"
		if n.EndsOn != nil {
			until = ", until " + n.EndsOn.Format("2 January 2006")
		}
		switch {
		case n.Keep && n.Requester == "":
			title = "You keep " + n.Target + " longer"
		case n.Keep:
			title = n.Subject + " keeps " + n.Target + " longer"
		case n.Requester == "":
			title = "You have " + n.Target
		default:
			title = n.Subject + " has " + n.Target
		}
		if n.Keep {
			body = n.DecidedBy + " approved keeping " + n.Target + " for " + forWhom + until + ".\r\n"
		} else {
			body = n.DecidedBy + " approved " + n.Target + " for " + forWhom + until + ".\r\n"
		}
		if n.Shortened && n.Duration == "none" {
			body += "You asked for it with no end.\r\n"
		} else if n.Shortened {
			body += "You asked for " + durationWords[n.Duration] + ".\r\n"
		}
		body += "It can take a few minutes to reach every service.\r\n"
	}
	return title, body + "\r\nThe request in My account:\r\n\r\n" + m.Link + "\r\n"
}
