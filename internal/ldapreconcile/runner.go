package ldapreconcile

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"grant/internal/application"
)

type Connector func(context.Context, Config) (Directory, error)

type Runner struct {
	app       *application.Service
	config    Config
	connector Connector
	// signInTiming lives as long as the process, so the first run after a
	// start gives the sign-in timing entry a new password.
	signInTiming SignInTiming
}

func NewRunner(app *application.Service, config Config) *Runner {
	return &Runner{app: app, config: config, connector: Connect}
}

func (r *Runner) Run(ctx context.Context) {
	trigger := "startup"
	for {
		r.runOnce(ctx, trigger)
		trigger = "periodic"
		timer := time.NewTimer(r.config.Interval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-timer.C:
		case <-r.app.LDAPSyncWake():
			// A root owner agreed to start: don't make them wait an interval.
			if !timer.Stop() {
				<-timer.C
			}
		}
	}
}

func (r *Runner) runOnce(parent context.Context, trigger string) {
	ctx, cancel := context.WithTimeout(parent, r.config.RunTimeout)
	defer cancel()
	lease, acquired, err := r.app.TryAcquireLDAPReconciliation(ctx)
	if err != nil {
		log.Printf("LDAP reconciliation could not acquire worker lock: %v", err)
		return
	}
	if !acquired {
		return
	}
	defer lease.Close()
	run, err := r.app.BeginLDAPReconciliation(ctx, trigger)
	if err != nil {
		log.Printf("LDAP reconciliation could not record start: %v", err)
		return
	}
	counts := application.LDAPReconciliationCounts{}
	fail := func(runErr error) {
		counts.ErrorCount++
		finishCtx, finishCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer finishCancel()
		if err := r.app.FinishLDAPReconciliation(finishCtx, run.ID, "failed", counts, runErr.Error()); err != nil {
			log.Printf("LDAP reconciliation failed and its status could not be recorded: run=%s error=%v status_error=%v", run.ID, runErr, err)
			return
		}
		log.Printf("LDAP reconciliation failed: run=%s error=%v", run.ID, runErr)
	}

	desired, err := ReadDesiredState(ctx, r.app)
	if err != nil {
		fail(fmt.Errorf("read desired state: %w", err))
		return
	}
	counts.DesiredGroups = len(desired.Groups)
	desired.SignInTiming = &r.signInTiming
	directory, err := r.connector(ctx, r.config)
	if err != nil {
		r.recordProjectionFailure(desired)
		fail(fmt.Errorf("connect to LDAP: %w", err))
		return
	}
	defer directory.Close()
	stopCloseWatch := make(chan struct{})
	closeWatchDone := make(chan struct{})
	defer func() {
		close(stopCloseWatch)
		<-closeWatchDone
	}()
	go func() {
		defer close(closeWatchDone)
		select {
		case <-ctx.Done():
			directory.Close()
		case <-stopCloseWatch:
		}
	}()
	cleared, proceed := r.takeOver(ctx, run.ID, directory, fail)
	if !proceed {
		return
	}
	result, err := Reconcile(ctx, r.config, desired, directory, false)
	counts = application.LDAPReconciliationCounts{
		DesiredGroups: result.DesiredGroups, DesiredMemberships: result.DesiredMemberships,
		ObservedGroups: result.ObservedGroups, GroupsCreated: result.GroupsCreated,
		GroupsUpdated: result.GroupsUpdated, GroupsDeleted: result.GroupsDeleted + cleared.GroupsDeleted,
		MembershipsAdded: result.MembershipsAdded, MembershipsRemoved: result.MembershipsRemoved,
		UsersCreated: result.UsersCreated, UsersUpdated: result.UsersUpdated, UsersDeleted: result.UsersDeleted + cleared.UsersDeleted,
		PasswordsWritten: result.PasswordsWritten, ErrorCount: len(result.Errors),
	}
	if err != nil {
		r.recordProjectionFailure(desired)
		fail(err)
		return
	}
	if err := r.app.RecordLDAPEmailProjections(ctx, result.EmailProjections); err != nil {
		log.Printf("LDAP account email display status could not be recorded: run=%s error=%v", run.ID, err)
	}
	status := "succeeded"
	if len(result.Errors) > 0 {
		status = "degraded"
	}
	errorSummary := summarizeErrors(result.Errors)
	finishCtx, finishCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer finishCancel()
	if err := r.app.FinishLDAPReconciliation(finishCtx, run.ID, status, counts, errorSummary); err != nil {
		log.Printf("LDAP reconciliation status could not be recorded: run=%s error=%v", run.ID, err)
		return
	}
	log.Printf("LDAP reconciliation %s: run=%s users_created=%d users_updated=%d users_deleted=%d groups_created=%d groups_updated=%d groups_deleted=%d memberships_added=%d memberships_removed=%d passwords_written=%d errors=%d",
		status, run.ID, counts.UsersCreated, counts.UsersUpdated, counts.UsersDeleted, counts.GroupsCreated, counts.GroupsUpdated,
		counts.GroupsDeleted, counts.MembershipsAdded, counts.MembershipsRemoved, counts.PasswordsWritten, counts.ErrorCount)
	if status == "degraded" {
		log.Printf("LDAP reconciliation problems: %s", errorSummary)
	}
}

// takeOver handles a Grant that has never synced, and reports whether the run
// may go on to reconcile. Such a Grant made nothing in the directory, so
// whatever it finds below its bases is somebody else's. It never deletes that
// on its own: a wrong or empty database looks exactly the same. With empty
// bases it starts at once. Otherwise it writes nothing, records what it
// found, and waits until a root owner has agreed to delete at least that many
// entries; then it deletes them, starts, and reconciles. cleared counts what
// it deleted.
func (r *Runner) takeOver(ctx context.Context, runID string, directory Directory, fail func(error)) (cleared Result, proceed bool) {
	start, err := r.app.LDAPSyncStart(ctx)
	if err != nil {
		fail(fmt.Errorf("read whether sync has started: %w", err))
		return cleared, false
	}
	if start.Started {
		return cleared, true
	}
	inventory, err := ReadInventory(ctx, directory)
	if err != nil {
		fail(err)
		return cleared, false
	}
	found := len(inventory.Users) + len(inventory.Groups)
	if found > 0 && start.ConfirmedEntries < found {
		if err := r.app.RecordLDAPSyncWaiting(ctx, len(inventory.Users), len(inventory.Groups), inventory.Entries()); err != nil {
			fail(fmt.Errorf("record what sync found: %w", err))
			return cleared, false
		}
		summary := fmt.Sprintf("Grant has not started syncing: it found %d user and %d group entries it didn't create. "+
			"A root owner must agree to delete them under System → LDAP sync status.", len(inventory.Users), len(inventory.Groups))
		finishCtx, finishCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer finishCancel()
		counts := application.LDAPReconciliationCounts{ObservedGroups: len(inventory.Groups)}
		if err := r.app.FinishLDAPReconciliation(finishCtx, runID, "waiting", counts, summary); err != nil {
			log.Printf("LDAP reconciliation status could not be recorded: run=%s error=%v", runID, err)
			return cleared, false
		}
		log.Printf("LDAP reconciliation waiting: run=%s %s", runID, summary)
		return cleared, false
	}
	if found > 0 {
		cleared, err = Clear(ctx, directory, inventory)
		if err == nil && len(cleared.Errors) > 0 {
			err = fmt.Errorf("delete the entries Grant didn't create: %s", summarizeErrors(cleared.Errors))
		}
		if err != nil {
			fail(err)
			return cleared, false
		}
		log.Printf("LDAP reconciliation deleted what it found before starting: run=%s users_deleted=%d groups_deleted=%d",
			runID, cleared.UsersDeleted, cleared.GroupsDeleted)
	}
	if err := r.app.StartLDAPSync(ctx); err != nil {
		fail(fmt.Errorf("record that sync has started: %w", err))
		return cleared, false
	}
	return cleared, true
}

// ReadDesiredState reads Grant's directory projection.
func ReadDesiredState(ctx context.Context, app *application.Service) (DesiredState, error) {
	state, err := app.LDAPDesiredState(ctx)
	if err != nil {
		return DesiredState{}, err
	}
	desired := DesiredState{Users: make([]DesiredUser, 0, len(state.Users)), Groups: make([]DesiredGroup, 0, len(state.Groups)),
		Passwords: keptPasswords{app}}
	for _, user := range state.Users {
		desired.Users = append(desired.Users, DesiredUser{
			ID: user.ID, EmailVersion: user.EmailVersion,
			Username: user.Username, Kind: user.Kind, DisplayName: user.DisplayName, Surname: user.Surname,
			Email: user.Email, HomeDirectory: user.HomeDirectory, LoginShell: user.LoginShell,
			Status: user.Status, UIDNumber: user.UIDNumber,
			KeptPassword: user.KeptPassword, PasswordUnwritten: user.PasswordUnwritten,
		})
	}
	for _, group := range state.Groups {
		desired.Groups = append(desired.Groups, DesiredGroup{
			Name: group.Name, GIDNumber: group.GIDNumber, Description: group.Description, Usernames: group.Usernames,
		})
	}
	return desired, nil
}

func (r *Runner) recordProjectionFailure(desired DesiredState) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var observations []application.LDAPEmailProjection
	for _, user := range desired.Users {
		if user.Kind == "person" && user.Status != "retired" {
			observations = append(observations, application.LDAPEmailProjection{UserID: user.ID, EmailVersion: user.EmailVersion, State: "failed", Error: "directory_unavailable"})
		}
	}
	if err := r.app.RecordLDAPEmailProjections(ctx, observations); err != nil {
		log.Printf("LDAP account email display status could not be recorded: %v", err)
	}
}

// keptPasswords reads and confirms the service-account passwords Grant keeps.
type keptPasswords struct{ app *application.Service }

func (k keptPasswords) MarkUnwritten(ctx context.Context, usernames []string) error {
	return k.app.MarkServicePasswordsUnwritten(ctx, usernames)
}

func (k keptPasswords) ToWrite(ctx context.Context, username string) (ServicePassword, error) {
	kept, err := k.app.ServicePasswordToWrite(ctx, username)
	return ServicePassword{ID: kept.ID, Password: kept.Password}, err
}

func (k keptPasswords) Written(ctx context.Context, id string) error {
	return k.app.ServicePasswordWritten(ctx, id)
}

// PlanOnce connects to LDAP and returns what one run would change, without
// changing anything. For a Grant that has never synced and finds entries, the
// plan is what a root owner must agree to delete.
func PlanOnce(ctx context.Context, app *application.Service, config Config) (Result, error) {
	desired, err := ReadDesiredState(ctx, app)
	if err != nil {
		return Result{}, fmt.Errorf("read desired state: %w", err)
	}
	directory, err := Connect(ctx, config)
	if err != nil {
		return Result{}, fmt.Errorf("connect to LDAP: %w", err)
	}
	defer directory.Close()
	start, err := app.LDAPSyncStart(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("read whether sync has started: %w", err)
	}
	if !start.Started {
		inventory, err := ReadInventory(ctx, directory)
		if err != nil {
			return Result{}, err
		}
		if entries := inventory.Entries(); len(entries) > 0 {
			result := Result{Waiting: true, ObservedUsers: len(inventory.Users), ObservedGroups: len(inventory.Groups)}
			for _, dn := range entries {
				result.Planned = append(result.Planned, "delete "+dn)
			}
			return result, nil
		}
	}
	return Reconcile(ctx, config, desired, directory, true)
}

func summarizeErrors(values []string) string {
	if len(values) == 0 {
		return ""
	}
	const shown = 20
	items := values
	if len(items) > shown {
		items = items[:shown]
	}
	summary := strings.Join(items, "; ")
	if len(values) > shown {
		summary += fmt.Sprintf("; and %d more errors", len(values)-shown)
	}
	return summary
}
