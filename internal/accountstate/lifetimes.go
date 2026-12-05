package accountstate

import "time"

// Lifetimes both sites share, passed to SQL as make_interval(secs=>…).
const (
	SessionIdle     = 30 * time.Minute // a session ends after this long unused,
	SessionAbsolute = 8 * time.Hour    // and this long after sign-in at most
	LinkLifetime    = 24 * time.Hour   // an emailed link works this long
	StepLifetime    = 10 * time.Minute // a step begun from a link or a sign-in form
	MailInterval    = time.Minute      // at most one account email per person per interval
)
