package application

import (
	"context"

	"grant/internal/accountstate"
	"grant/internal/personpassword"
)

type PersonPasswordPolicy = personpassword.Policy

func (s *Service) PersonPasswordPolicy(ctx context.Context) (PersonPasswordPolicy, error) {
	return personpassword.Read(ctx, s.pool)
}
func readPersonPasswordPolicy(ctx context.Context, db accountstate.DB) (PersonPasswordPolicy, error) {
	return personpassword.Read(ctx, db)
}
