package ldapreconcile

import (
	"context"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"grant/internal/application"
	grantpostgres "grant/internal/postgres"
)

type Connector func(context.Context, Config) (Directory, error)

type Runner struct {
	app       *application.Service
	config    Config
	connector Connector
	// signInTiming lives as long as the process, so the first run after a
	// start gives the sign-in timing entry a new password.
	signInTiming SignInTiming
	// lockRetry is how often a requested run tries the worker lock again.
	lockRetry time.Duration
}

func NewRunner(app *application.Service, config Config) *Runner {
	return &Runner{app: app, config: config, connector: Connect, lockRetry: 2 * time.Second}
}

func (r *Runner) Run(ctx context.Context) {
	trigger := "startup"
	schema := &grantpostgres.Gate{Name: "LDAP sync", Check: r.app.Ready}
	for {
		if schema.Open(ctx) {
			r.runOnce(ctx, trigger)
		}
		timer := time.NewTimer(r.config.Interval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-timer.C:
			trigger = "periodic"
		case <-r.app.LDAPSyncWake():
			// A root owner agreed to start or pressed Sync now: don't make
			// them wait an interval.
			trigger = "requested"
			if !timer.Stop() {
				<-timer.C
			}
		}
	}
}

// acquire takes the worker lock. While another Grant's run holds it, a
// scheduled run is left to that one; a run a root owner asked for waits for
// it, so it still happens and sees what they changed.
func (r *Runner) acquire(parent context.Context, trigger string) (*application.LDAPReconciliationLease, bool, error) {
	ctx, cancel := context.WithTimeout(parent, r.config.RunTimeout)
	defer cancel()
	for {
		lease, acquired, err := r.app.TryAcquireLDAPReconciliation(ctx)
		if err != nil && ctx.Err() != nil {
			return nil, false, nil
		}
		if err != nil || acquired || trigger != "requested" {
			return lease, acquired, err
		}
		select {
		case <-ctx.Done():
			log.Printf("LDAP reconciliation asked for by a root owner did not run: another instance's run held the lock for %s", r.config.RunTimeout)
			return nil, false, nil
		case <-time.After(r.lockRetry):
		}
	}
}

func (r *Runner) runOnce(parent context.Context, trigger string) {
	lease, acquired, err := r.acquire(parent, trigger)
	if err != nil {
		log.Printf("LDAP reconciliation could not acquire worker lock: %v", err)
		return
	}
	if !acquired {
		return
	}
	defer lease.Close()
	ctx, cancel := context.WithTimeout(parent, r.config.RunTimeout)
	defer cancel()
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
	if err := checkSchema(ctx, directory); err != nil {
		r.recordProjectionFailure(desired)
		fail(err)
		return
	}
	cleared, proceed := r.takeOver(ctx, run.ID, directory, desired, fail)
	if !proceed {
		return
	}
	result, err := Reconcile(ctx, r.config, desired, directory, false)
	uids, gids := slices.Concat(result.UIDs, cleared.UIDs), slices.Concat(result.GIDs, cleared.GIDs)
	if uid, gid, raised, err := r.app.RaisePOSIXCounters(ctx, uids, gids); err != nil {
		log.Printf("LDAP reconciliation could not check the UID and GID counters: run=%s error=%v", run.ID, err)
	} else if raised {
		log.Printf("LDAP reconciliation raised the UID and GID counters above the directory's numbers: run=%s uid=%d gid=%d",
			run.ID, uid, gid)
	}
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
	if changedDirectory(counts) {
		if count, err := r.app.CountLDAPSync(ctx); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("count the run: %v", err))
		} else if err := writeSyncCount(ctx, directory, r.config, count); err != nil {
			result.Errors = append(result.Errors, err.Error())
		}
		counts.ErrorCount = len(result.Errors)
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

// changedDirectory reports whether a run wrote anything to the directory.
func changedDirectory(c application.LDAPReconciliationCounts) bool {
	return c.UsersCreated+c.UsersUpdated+c.UsersDeleted+c.GroupsCreated+c.GroupsUpdated+c.GroupsDeleted+
		c.MembershipsAdded+c.MembershipsRemoved+c.PasswordsWritten > 0
}

// takeOver handles a Grant that has never synced, or that stopped because its
// directory changed, and reports whether the run may go on to reconcile. A
// started sync goes on only in the directory it started in (directoryIdentity);
// in any other it stops, and finding the old one again resumes it. It stops
// too where the directory's sync count is ahead of the database's, and goes
// on once a root owner agrees (waitBehind).
//
// A Grant that hasn't started made nothing in the directory it reads, so
// whatever it finds below its bases is somebody else's. It never deletes that
// on its own: a wrong or empty database looks exactly the same. With empty
// bases it starts at once. Otherwise it writes nothing, records what it
// found, and waits until a root owner has agreed to delete at least that many
// entries in this directory; then it deletes them, starts, and reconciles.
// cleared counts what it deleted.
func (r *Runner) takeOver(ctx context.Context, runID string, directory Directory, desired DesiredState, fail func(error)) (cleared Result, proceed bool) {
	start, err := r.app.LDAPSyncStart(ctx)
	if err != nil {
		fail(fmt.Errorf("read whether sync has started: %w", err))
		return cleared, false
	}
	identity, err := directoryIdentity(ctx, directory, r.config)
	if err != nil {
		fail(err)
		return cleared, false
	}
	count, err := readSyncCount(ctx, directory, r.config)
	if err != nil {
		fail(err)
		return cleared, false
	}
	if start.Started && (start.StartedDirectory == identity || start.StartedDirectory == "") {
		if start.StartedDirectory == "" {
			// Sync started before Grant recorded where: here.
			if err := r.app.RecordLDAPSyncDirectory(ctx, identity); err != nil {
				fail(fmt.Errorf("record which directory sync writes: %w", err))
				return cleared, false
			}
		}
		if count <= start.Count {
			return cleared, true
		}
		if err := r.app.StopLDAPSyncBehind(ctx, identity, count); err != nil {
			fail(fmt.Errorf("stop sync for a database older than the directory: %w", err))
			return cleared, false
		}
		log.Printf("LDAP reconciliation stopped: run=%s the directory's sync count %d is ahead of the database's %d, so the database is older than the directory",
			runID, count, start.Count)
		start = application.LDAPSyncStart{StartedDirectory: identity, Behind: count}
	} else if start.Started {
		// Another directory, or Grant's entries named differently: nothing
		// there is known to be Grant's any more, so this is a new takeover.
		if err := r.app.StopLDAPSync(ctx, start.StartedDirectory, identity); err != nil {
			fail(fmt.Errorf("stop sync for a changed directory: %w", err))
			return cleared, false
		}
		log.Printf("LDAP reconciliation stopped: run=%s the directory, or the attributes Grant names entries by, changed since sync started", runID)
		start = application.LDAPSyncStart{StartedDirectory: start.StartedDirectory}
	}
	if start.Behind > 0 && start.StartedDirectory == identity {
		return cleared, r.waitBehind(ctx, runID, directory, desired, identity, count, start, fail)
	}
	if !start.Started && start.StartedDirectory != "" && start.StartedDirectory == identity {
		// Stopped for reading another directory, and back in the one it
		// started in: its entries are Grant's as before. A count ahead of
		// the database's stops it at the next run.
		if err := r.app.StartLDAPSync(ctx, identity, 0); err != nil {
			fail(fmt.Errorf("record that sync has started: %w", err))
			return cleared, false
		}
		log.Printf("LDAP reconciliation resumed: run=%s sync reads the directory it started in again", runID)
		return cleared, true
	}
	inventory, err := ReadInventory(ctx, directory)
	if err != nil {
		fail(err)
		return cleared, false
	}
	found := len(inventory.Users) + len(inventory.Groups)
	if found > 0 && (start.ConfirmedEntries < found || start.ConfirmedDirectory != identity) {
		people := inventory.People(desired)
		found := application.LDAPSyncFound{Users: len(inventory.Users), Groups: len(inventory.Groups), People: len(people),
			Entries: inventory.Sample(people, application.LDAPFoundEntriesShown), Directory: identity}
		found.PeopleEntries = people[:min(len(people), application.LDAPFoundEntriesShown)]
		if err := r.app.RecordLDAPSyncWaiting(ctx, found); err != nil {
			fail(fmt.Errorf("record what sync found: %w", err))
			return cleared, false
		}
		summary := fmt.Sprintf("Grant has not started syncing: it found %d user and %d group entries it didn't create. "+
			"A root owner must agree to delete them under System → Directory sync.", len(inventory.Users), len(inventory.Groups))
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
	if err := r.app.StartLDAPSync(ctx, identity, count); err != nil {
		fail(fmt.Errorf("record that sync has started: %w", err))
		return cleared, false
	}
	return cleared, true
}

// waitBehind handles a sync stopped because the directory's count is ahead
// of the database's: the directory has changes the database doesn't, and
// syncing from the database would undo them. It works out what syncing
// would change and records that for a root owner. Once one has agreed in
// this directory to at least the entries it deletes now, sync goes on from
// the database and waitBehind reports that the run may reconcile.
func (r *Runner) waitBehind(ctx context.Context, runID string, directory Directory, desired DesiredState, identity string, count int64,
	start application.LDAPSyncStart, fail func(error)) bool {
	plan, err := Reconcile(ctx, r.config, desired, directory, true)
	if err != nil {
		fail(fmt.Errorf("work out what syncing from this database changes: %w", err))
		return false
	}
	deletes := len(plan.DeleteUsers) + len(plan.DeleteGroups)
	if start.ConfirmedDirectory == identity && start.ConfirmedEntries >= deletes {
		if err := r.app.StartLDAPSync(ctx, identity, count); err != nil {
			fail(fmt.Errorf("record that sync goes on: %w", err))
			return false
		}
		log.Printf("LDAP reconciliation goes on from this database: run=%s a root owner agreed", runID)
		return true
	}
	entries := slices.Concat(plan.DeleteUsers, plan.DeleteGroups)
	found := application.LDAPSyncFound{Users: len(plan.DeleteUsers), Groups: len(plan.DeleteGroups),
		Entries: entries[:min(len(entries), application.LDAPFoundEntriesShown)], Directory: identity, Changes: plan.OtherChanges}
	if err := r.app.RecordLDAPSyncWaiting(ctx, found); err != nil {
		fail(fmt.Errorf("record what syncing would change: %w", err))
		return false
	}
	summary := "Sync stopped: the directory has changes this database doesn't, as after restoring an older backup. " +
		"It waits until a root owner agrees, under System → Directory sync."
	finishCtx, finishCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer finishCancel()
	counts := application.LDAPReconciliationCounts{ObservedGroups: plan.ObservedGroups}
	if err := r.app.FinishLDAPReconciliation(finishCtx, runID, "waiting", counts, summary); err != nil {
		log.Printf("LDAP reconciliation status could not be recorded: run=%s error=%v", runID, err)
		return false
	}
	log.Printf("LDAP reconciliation waiting: run=%s %s", runID, summary)
	return false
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
	if err := checkSchema(ctx, directory); err != nil {
		return Result{}, err
	}
	start, err := app.LDAPSyncStart(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("read whether sync has started: %w", err)
	}
	started := start.Started
	if started || start.StartedDirectory != "" {
		identity, err := directoryIdentity(ctx, directory, config)
		if err != nil {
			return Result{}, err
		}
		started = start.StartedDirectory == identity || start.Started && start.StartedDirectory == ""
	}
	if !started {
		inventory, err := ReadInventory(ctx, directory)
		if err != nil {
			return Result{}, err
		}
		if entries := inventory.Entries(); len(entries) > 0 {
			result := Result{Waiting: true, ObservedUsers: len(inventory.Users), ObservedGroups: len(inventory.Groups)}
			person := map[string]bool{}
			for _, dn := range inventory.People(desired) {
				person[dn] = true
			}
			for _, dn := range entries {
				if person[dn] {
					result.Planned = append(result.Planned, "delete "+dn+" (a person in Grant: their directory password goes too)")
				} else {
					result.Planned = append(result.Planned, "delete "+dn)
				}
			}
			return result, nil
		}
	}
	return Reconcile(ctx, config, desired, directory, true)
}

// directoryIdentity says which directory sync reads and how Grant names its
// entries there: the bases with their entries' IDs, and the attributes that
// make up Grant's DNs. A directory rebuilt at the same address is another one;
// so is the same directory with a changed username or group name attribute,
// since every DN Grant made changes with it.
func directoryIdentity(ctx context.Context, directory Directory, config Config) (string, error) {
	identifier, _ := directory.(interface {
		EntryID(context.Context, string) (string, error)
	})
	// The base entries' IDs name the directory wherever it is reached; a
	// directory that can't say them all is named by its address too.
	parts := []string{"names " + strings.ToLower(config.UsernameAttribute) + ", " + strings.ToLower(config.GroupNameAttribute)}
	addressed := identifier == nil
	for _, base := range []string{config.UsersBaseDN, config.ServiceAccountsBaseDN, config.GroupsBaseDN} {
		named := normalizeDN(base)
		if identifier != nil {
			id, err := identifier.EntryID(ctx, base)
			if err != nil {
				return "", err
			}
			addressed = addressed || id == ""
			named += " (" + id + ")"
		}
		parts = append(parts, named)
	}
	if addressed {
		parts = append([]string{config.URL}, parts...)
	}
	return strings.Join(parts, " | "), nil
}

// checkSchema checks the directory's schema before anything is written,
// when the directory can say what it is.
func checkSchema(ctx context.Context, directory Directory) error {
	if checker, ok := directory.(interface{ CheckSchema(context.Context) error }); ok {
		return checker.CheckSchema(ctx)
	}
	return nil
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
