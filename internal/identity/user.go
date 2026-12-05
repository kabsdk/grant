package identity

import "time"

type User struct {
	ID          string
	Username    string
	DisplayName string
	Email       string
	Status      string
	Revision    int64
	CreatedAt   time.Time
	UpdatedAt   time.Time
	// Kind is "person" or "service"; it decides where the directory entry
	// lives and never changes.
	Kind    string
	Surname string
	// UIDNumber is the Linux UID. It is zero only for the break-glass
	// account, which never becomes a directory account.
	UIDNumber     int
	HomeDirectory string
	LoginShell    string
	// Domain is the path of the domain whose administrators manage the user;
	// empty for the root domain.
	Domain string
	// Withheld says Email, UIDNumber, HomeDirectory and LoginShell were left
	// out because the reader may not read them.
	Withheld bool
}

func (u User) Active() bool { return u.Status == "active" }

// IsBreakGlass reports Grant's own recovery account, the only user without a
// UID number.
func (u User) IsBreakGlass() bool { return u.UIDNumber == 0 && !u.Withheld }
