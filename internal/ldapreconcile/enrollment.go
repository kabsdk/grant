package ldapreconcile

import (
	"context"

	"grant/internal/personpassword"
)

// CheckEnrollmentTarget observes the same exact native target and effective
// policy as a password write without requiring an existing password.
func (w *NativePersonPasswordWriter) CheckEnrollmentTarget(ctx context.Context, username string, p personpassword.Policy) error {
	conn, err := w.observer(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_, err = w.target(conn, username, p)
	return err
}
