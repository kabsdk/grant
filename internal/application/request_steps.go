package application

import (
	"strings"
	"time"
)

// RequestStep is a line of a request's history as the request's own page in
// My account says it: about "it", the request's group or role, without names
// or IDs the page already shows. Anything else keeps its history summary.
func RequestStep(event HistoryEvent) string {
	d := event.Details
	switch event.EventType {
	case "access_request.created":
		switch {
		case d["keep_longer"] == "true" && d["duration"] != "":
			return "Asked to keep it longer, " + durationPhrase(d["duration"]) + " from approval."
		case d["keep_longer"] == "true":
			return "Asked to keep it longer."
		case d["duration"] != "":
			return "Asked for it " + durationPhrase(d["duration"]) + "."
		}
		return "Asked for it."
	case "approval_decision.recorded":
		switch d["decision"] {
		case "reject":
			if reason := strings.TrimSpace(d["reason"]); reason != "" {
				return "Rejected it: " + reason
			}
			return "Rejected it."
		case "approve":
			text := "Approved it"
			if d["duration"] != "" {
				text += " " + durationPhrase(d["duration"])
				if asked := d["asked"]; asked != "" && asked != d["duration"] {
					text += "; asked " + durationPhrase(asked)
				}
			}
			return text + "."
		}
	case "access_request.approved":
		if day := longDay(d["ends_on"]); day != "" {
			return "Access given until " + day + "."
		}
		if _, ok := d["ends_on"]; ok {
			return "Access given with no end."
		}
		return "Approved."
	case "membership.added", "role_assignment.added":
		if day := longDay(d["ends_on"]); day != "" {
			return "Given until " + day + "."
		}
		return "Given with no end."
	case "membership.end_changed", "role_assignment.end_changed":
		if day := longDay(d["ends_on"]); day != "" {
			return "Last day moved to " + day + "."
		}
		return "Last day removed: no end."
	case "membership.expired", "role_assignment.expired":
		return "Ended after its last day."
	case "membership.removed", "role_assignment.removed":
		return "Taken away."
	case "access_request.rejected":
		return "Rejected."
	case "access_request.cancelled":
		switch d["reason"] {
		case "withdrawn":
			return "Withdrawn."
		case "subject_unavailable":
			return "Cancelled: the account it was for is no longer active."
		case "target_unavailable":
			return "Cancelled: it is no longer active or takes no requests."
		}
		return "Cancelled."
	}
	return event.Summary
}

// longDay is a last day such as 4 Mar 2027, or "" for none.
func longDay(value string) string {
	day, err := time.Parse(time.DateOnly, strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	return day.Format("2 Jan 2006")
}
