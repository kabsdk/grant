package services

import "time"

// Service is something people use, such as Matrix. My account shows active
// services with the roles people can request for them. Its name is unique and
// never changes. Domain is the path of the domain that manages it; empty for
// the root domain.
type Service struct {
	ID          string
	Name        string
	Domain      string
	DisplayName string
	Description string
	// URL is where people use it; empty when there is no single address.
	URL       string
	Status    string
	Revision  int64
	CreatedAt time.Time
	UpdatedAt time.Time
	// Roles are the names of the roles it offers.
	Roles []string
	// Audience are the names of the groups whose members may ask for its
	// roles in My account; none means everyone may.
	Audience []string
}

func (s Service) Active() bool { return s.Status == "active" }
