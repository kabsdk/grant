package application

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"grant/internal/accountstate"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const ldapReconciliationLock int64 = 0x4772616e744c4441 // "GrantLDA"

type LDAPDesiredGroup struct {
	Name        string
	GIDNumber   int
	Description string
	Usernames   []string
}

// LDAPDesiredUser is one directory account. Every user except the
// break-glass account has one; retired users' entries are deleted.
type LDAPDesiredUser struct {
	ID                                          string
	EmailVersion                                int64
	Username, Kind, DisplayName, Surname, Email string
	HomeDirectory, LoginShell, Status           string
	UIDNumber                                   int
	// KeptPassword is set when Grant keeps this service account's password,
	// and PasswordUnwritten when LDAP may not have it yet.
	KeptPassword, PasswordUnwritten bool
}

type LDAPDesiredState struct {
	Users  []LDAPDesiredUser
	Groups []LDAPDesiredGroup
}

type LDAPReconciliationCounts struct {
	DesiredGroups      int
	DesiredMemberships int
	ObservedGroups     int
	GroupsCreated      int
	GroupsUpdated      int
	GroupsDeleted      int
	MembershipsAdded   int
	MembershipsRemoved int
	UsersCreated       int
	UsersUpdated       int
	UsersDeleted       int
	PasswordsWritten   int
	ErrorCount         int
}

type LDAPReconciliationRun struct {
	ID           string
	Trigger      string
	Status       string
	Counts       LDAPReconciliationCounts
	ErrorSummary string
	StartedAt    time.Time
	FinishedAt   *time.Time
}

type LDAPReconcilerStatus struct {
	Interval      time.Duration
	Endpoint      string
	GroupsBaseDN  string
	Status        string
	CurrentRunID  string
	LastRunID     string
	LastSuccessAt *time.Time
	NextRunAt     *time.Time
	UpdatedAt     time.Time
	Runs          []LDAPReconciliationRun
	LDAPSyncStart
	// FoundUsers, FoundGroups and FoundEntries are what a never-synced Grant
	// last found below its LDAP bases. FoundEntries holds at most
	// LDAPFoundEntriesShown DNs. FoundPeople counts the user entries that are
	// people in Grant, and FoundPeopleEntries lists those shown.
	// FoundDirectory says which directory.
	FoundUsers, FoundGroups, FoundPeople int
	FoundEntries, FoundPeopleEntries     []string
	FoundDirectory                       string
	// Behind is set while sync waits because the directory has changes this
	// database doesn't, as after restoring an older backup. Then the found
	// entries are those syncing from this database deletes, and
	// FoundChanges counts its other changes.
	Behind       bool
	FoundChanges int
	// Confirmed is set once a root owner agreed to what was found.
	Confirmed bool
}

// LDAPSyncFound is what a never-synced Grant found below its bases: how many
// user and group entries, how many of the users are people in Grant, the
// entries to show, people first, and which of those are people. Directory
// says which directory. For a sync that waits because this database is
// older than the directory, the entries are those syncing deletes, and
// Changes counts its other changes.
type LDAPSyncFound struct {
	Users, Groups, People  int
	Entries, PeopleEntries []string
	Directory              string
	Changes                int
}

// LDAPSyncStart says whether Grant has taken over its LDAP subtrees. Until it
// has, sync deletes nothing on its own.
type LDAPSyncStart struct {
	Started bool
	// ConfirmedEntries is how many found entries a root owner agreed to
	// delete, and zero while nobody has. ConfirmedDirectory is the directory
	// they agreed for, as the sync describes it.
	ConfirmedEntries   int
	ConfirmedDirectory string
	// StartedDirectory is the directory sync started in, as the sync
	// describes it, kept while sync is stopped for reading another; empty
	// for a sync that started before Grant recorded it.
	StartedDirectory string
	// Count is how many runs have changed the directory. Behind is the
	// directory's count when sync stopped because it was ahead, and zero
	// otherwise.
	Count, Behind int64
}

const LDAPFoundEntriesShown = 50

// LDAPDesiredState returns the complete external projection in one database
// snapshot. LDAP receives flat effective group membership, including
// membership inherited through group and role grants, but only for active
// users and active catalog objects.
func (s *Service) LDAPDesiredState(ctx context.Context) (LDAPDesiredState, error) {
	var state LDAPDesiredState
	err := s.readSnapshot(ctx, func(tx pgx.Tx) error {
		var err error
		if state.Users, err = ldapDesiredUsers(ctx, tx); err != nil {
			return err
		}
		state.Groups, err = ldapDesiredGroups(ctx, tx)
		return err
	})
	return state, err
}

// SyncLDAPNow starts a run without waiting for the interval, for root
// owners. A run already going finishes first.
func (s *Service) SyncLDAPNow(ctx context.Context) error {
	if err := authorize(ctx, s.pool, ActionAdministerSystem, RootScope()); err != nil {
		return err
	}
	s.wakeLDAPSync()
	return nil
}

func (s *Service) wakeLDAPSync() {
	select {
	case s.ldapSyncWake <- struct{}{}:
	default:
	}
}

func (s *Service) readSnapshot(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func ldapDesiredUsers(ctx context.Context, tx pgx.Tx) ([]LDAPDesiredUser, error) {
	rows, err := tx.Query(ctx, `SELECT users.id::text,security.email_version,username,kind,display_name,surname,email,home_directory,login_shell,status,uid_number,
		EXISTS(SELECT 1 FROM service_passwords password WHERE password.user_id=users.id),
		EXISTS(SELECT 1 FROM service_passwords password WHERE password.user_id=users.id AND password.written_at IS NULL)
		FROM users JOIN account_security_state security ON security.user_id=users.id WHERE NOT is_break_glass ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []LDAPDesiredUser
	for rows.Next() {
		var user LDAPDesiredUser
		if err := rows.Scan(&user.ID, &user.EmailVersion, &user.Username, &user.Kind, &user.DisplayName, &user.Surname, &user.Email,
			&user.HomeDirectory, &user.LoginShell, &user.Status, &user.UIDNumber, &user.KeptPassword, &user.PasswordUnwritten); err != nil {
			return nil, err
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

// LDAPEmailProjection describes the exact person/email snapshot seen by LDAP.
type LDAPEmailProjection struct {
	UserID       string
	EmailVersion int64
	State, Error string
}

func (s *Service) RecordLDAPEmailProjection(ctx context.Context, userID string, emailVersion int64, state, category string) error {
	return s.RecordLDAPEmailProjections(ctx, []LDAPEmailProjection{{userID, emailVersion, state, category}})
}

// RecordLDAPEmailProjections records one sync's display status in one transaction.
// User/security locks prevent a late result from acknowledging a newer email.
func (s *Service) RecordLDAPEmailProjections(ctx context.Context, observations []LDAPEmailProjection) error {
	if len(observations) == 0 {
		return nil
	}
	ids := make([]string, 0, len(observations))
	versions := make([]int64, 0, len(observations))
	states := make([]string, 0, len(observations))
	categories := make([]string, 0, len(observations))
	seen := map[string]bool{}
	for _, o := range observations {
		if seen[o.UserID] || o.EmailVersion < 1 || o.State != "pending" && o.State != "applied" && o.State != "failed" ||
			o.Error != "none" && o.Error != "directory_unavailable" && o.Error != "directory_rejected" || (o.State == "failed") != (o.Error != "none") {
			return errors.New("invalid email projection result")
		}
		seen[o.UserID] = true
		ids = append(ids, o.UserID)
		versions = append(versions, o.EmailVersion)
		states = append(states, o.State)
		categories = append(categories, o.Error)
	}
	ctx, cancel := context.WithTimeout(ctx, accountstate.TransactionBudget)
	defer cancel()
	return s.transact(ctx, func(tx pgx.Tx) error {
		if err := accountstate.LockUsers(ctx, tx, ids...); err != nil {
			return err
		}
		for _, query := range []string{
			`SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`,
			`SELECT user_id FROM account_security_state WHERE user_id=ANY($1::uuid[]) ORDER BY user_id FOR UPDATE`,
		} {
			if _, err := tx.Exec(ctx, query, ids); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO account_directory_projection(user_id,observed_email_version,applied_email_version,state,error_category)
		 SELECT o.user_id,o.version,CASE WHEN o.state='applied' THEN o.version ELSE NULL END,o.state,o.category
		 FROM unnest($1::uuid[],$2::bigint[],$3::text[],$4::text[]) o(user_id,version,state,category)
		 JOIN users u ON u.id=o.user_id JOIN account_security_state s ON s.user_id=u.id
		 WHERE u.kind='person' AND NOT u.is_break_glass AND u.status<>'retired' AND s.email_version=o.version
		 ON CONFLICT(user_id) DO UPDATE SET observed_email_version=EXCLUDED.observed_email_version,
		 applied_email_version=CASE WHEN EXCLUDED.state='applied' THEN EXCLUDED.observed_email_version ELSE account_directory_projection.applied_email_version END,
		 state=EXCLUDED.state,error_category=EXCLUDED.error_category,observed_at=clock_timestamp()`, ids, versions, states, categories)
		return err
	})
}

func ldapDesiredGroups(ctx context.Context, tx pgx.Tx) ([]LDAPDesiredGroup, error) {
	rows, err := tx.Query(ctx, `WITH RECURSIVE `+effectiveAccess+`
	SELECT target.name,target.gid_number,target.description,
		COALESCE(array_agg(member.username ORDER BY member.username)
			FILTER (WHERE member.id IS NOT NULL),ARRAY[]::text[])
	FROM groups target
	LEFT JOIN effective_groups effective ON effective.group_id=target.id
	LEFT JOIN users member ON member.id=effective.user_id AND member.status='active' AND NOT member.is_break_glass
	WHERE target.status='active'
	GROUP BY target.id,target.name
	ORDER BY target.name`, []string{}, []string{}, []string{})
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []LDAPDesiredGroup
	for rows.Next() {
		var group LDAPDesiredGroup
		if err := rows.Scan(&group.Name, &group.GIDNumber, &group.Description, &group.Usernames); err != nil {
			return nil, err
		}
		groups = append(groups, group)
	}
	return groups, rows.Err()
}

func (s *Service) ConfigureLDAPReconciler(ctx context.Context, interval time.Duration, endpoint, groupsBaseDN string) error {
	seconds := int(interval / time.Second)
	if seconds < 10 {
		return errors.New("LDAP reconciliation interval must be at least 10 seconds")
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO ldap_reconciler_state(
		singleton,interval_seconds,endpoint,groups_base_dn,status,next_run_at,updated_at)
		VALUES(true,$1,$2,$3,'idle',transaction_timestamp(),transaction_timestamp())
		ON CONFLICT(singleton) DO UPDATE SET
			interval_seconds=EXCLUDED.interval_seconds,
			endpoint=EXCLUDED.endpoint,groups_base_dn=EXCLUDED.groups_base_dn,
			next_run_at=transaction_timestamp(),
			updated_at=transaction_timestamp()`, seconds, endpoint, groupsBaseDN)
	return err
}

type LDAPReconciliationLease struct {
	conn *pgxpool.Conn
	once sync.Once
}

func (s *Service) TryAcquireLDAPReconciliation(ctx context.Context) (*LDAPReconciliationLease, bool, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, false, err
	}
	var acquired bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, ldapReconciliationLock).Scan(&acquired); err != nil {
		conn.Release()
		return nil, false, err
	}
	if !acquired {
		conn.Release()
		return nil, false, nil
	}
	return &LDAPReconciliationLease{conn: conn}, true, nil
}

func (l *LDAPReconciliationLease) Close() {
	if l == nil || l.conn == nil {
		return
	}
	l.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = l.conn.Exec(ctx, `SELECT pg_advisory_unlock($1)`, ldapReconciliationLock)
		l.conn.Release()
	})
}

func (s *Service) BeginLDAPReconciliation(ctx context.Context, trigger string) (LDAPReconciliationRun, error) {
	if trigger != "startup" && trigger != "periodic" && trigger != "requested" {
		return LDAPReconciliationRun{}, fmt.Errorf("invalid LDAP reconciliation trigger %q", trigger)
	}
	var run LDAPReconciliationRun
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE ldap_reconciliation_runs
			SET status='failed',finished_at=transaction_timestamp(),error_count=error_count+1,
				error_summary=CASE WHEN error_summary='' THEN 'worker stopped before recording completion'
				ELSE left(error_summary || '; worker stopped before recording completion',4000) END
			WHERE status='running'`); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `INSERT INTO ldap_reconciliation_runs(trigger,status)
			VALUES($1,'running') RETURNING id::text,started_at`, trigger).
			Scan(&run.ID, &run.StartedAt)
		if err != nil {
			return err
		}
		run.Trigger, run.Status = trigger, "running"
		_, err = tx.Exec(ctx, `UPDATE ldap_reconciler_state SET status='running',
			current_run_id=$1,next_run_at=NULL,updated_at=transaction_timestamp() WHERE singleton`, run.ID)
		return err
	})
	return run, err
}

func (s *Service) FinishLDAPReconciliation(ctx context.Context, runID, status string, counts LDAPReconciliationCounts, errorSummary string) error {
	if status != "succeeded" && status != "degraded" && status != "failed" && status != "waiting" {
		return fmt.Errorf("invalid LDAP reconciliation status %q", status)
	}
	errorSummary = truncateRunes(errorSummary, 4000)
	return s.transact(ctx, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `UPDATE ldap_reconciliation_runs SET status=$1,
			desired_groups=$2,desired_memberships=$3,observed_groups=$4,
			groups_created=$5,groups_deleted=$6,memberships_added=$7,memberships_removed=$8,
			error_count=$9,error_summary=$10,finished_at=transaction_timestamp(),
			users_created=$12,users_updated=$13,users_deleted=$14,groups_updated=$15,passwords_written=$16
			WHERE id=$11 AND status='running'`, status, counts.DesiredGroups, counts.DesiredMemberships,
			counts.ObservedGroups, counts.GroupsCreated, counts.GroupsDeleted, counts.MembershipsAdded,
			counts.MembershipsRemoved, counts.ErrorCount, errorSummary, runID,
			counts.UsersCreated, counts.UsersUpdated, counts.UsersDeleted, counts.GroupsUpdated, counts.PasswordsWritten)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return errors.New("LDAP reconciliation run is not running")
		}
		_, err = tx.Exec(ctx, `UPDATE ldap_reconciler_state SET status=$1,current_run_id=NULL,last_run_id=$2,
			last_success_at=CASE WHEN $1='succeeded' THEN transaction_timestamp() ELSE last_success_at END,
			next_run_at=transaction_timestamp() + interval_seconds * interval '1 second',
			updated_at=transaction_timestamp() WHERE singleton`, status, runID)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM ldap_reconciliation_runs WHERE id IN (
			SELECT id FROM ldap_reconciliation_runs WHERE status<>'running'
			ORDER BY started_at DESC,id DESC OFFSET 500)`)
		return err
	})
}

func (s *Service) LDAPReconcilerStatus(ctx context.Context) (LDAPReconcilerStatus, error) {
	var out LDAPReconcilerStatus
	var intervalSeconds int
	err := s.pool.QueryRow(ctx, `SELECT interval_seconds,endpoint,groups_base_dn,status,
		COALESCE(current_run_id::text,''),COALESCE(last_run_id::text,''),last_success_at,next_run_at,updated_at,
		sync_started_at IS NOT NULL,COALESCE(confirmed_entries,0),found_users,found_groups,found_entries,found_directory,
		found_people,found_people_entries,behind_count IS NOT NULL,found_changes,confirmed_entries IS NOT NULL
		FROM ldap_reconciler_state WHERE singleton`).Scan(&intervalSeconds,
		&out.Endpoint, &out.GroupsBaseDN, &out.Status, &out.CurrentRunID, &out.LastRunID,
		&out.LastSuccessAt, &out.NextRunAt, &out.UpdatedAt,
		&out.Started, &out.ConfirmedEntries, &out.FoundUsers, &out.FoundGroups, &out.FoundEntries, &out.FoundDirectory,
		&out.FoundPeople, &out.FoundPeopleEntries, &out.Behind, &out.FoundChanges, &out.Confirmed)
	if err != nil {
		return out, err
	}
	out.Interval = time.Duration(intervalSeconds) * time.Second
	rows, err := s.pool.Query(ctx, `SELECT id::text,trigger,status,desired_groups,desired_memberships,
		observed_groups,groups_created,groups_deleted,memberships_added,memberships_removed,error_count,
		error_summary,started_at,finished_at,users_created,users_updated,users_deleted,groups_updated,passwords_written
		FROM ldap_reconciliation_runs
		ORDER BY started_at DESC,id DESC LIMIT 20`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var run LDAPReconciliationRun
		err := rows.Scan(&run.ID, &run.Trigger, &run.Status,
			&run.Counts.DesiredGroups, &run.Counts.DesiredMemberships, &run.Counts.ObservedGroups,
			&run.Counts.GroupsCreated, &run.Counts.GroupsDeleted, &run.Counts.MembershipsAdded,
			&run.Counts.MembershipsRemoved, &run.Counts.ErrorCount, &run.ErrorSummary,
			&run.StartedAt, &run.FinishedAt, &run.Counts.UsersCreated, &run.Counts.UsersUpdated,
			&run.Counts.UsersDeleted, &run.Counts.GroupsUpdated, &run.Counts.PasswordsWritten)
		if err != nil {
			return out, err
		}
		out.Runs = append(out.Runs, run)
	}
	return out, rows.Err()
}

// LDAPSyncStart reads whether sync has started and what a root owner agreed to.
func (s *Service) LDAPSyncStart(ctx context.Context) (LDAPSyncStart, error) {
	var out LDAPSyncStart
	err := s.pool.QueryRow(ctx, `SELECT sync_started_at IS NOT NULL,COALESCE(confirmed_entries,0),COALESCE(confirmed_directory,''),
		started_directory,sync_count,COALESCE(behind_count,0) FROM ldap_reconciler_state WHERE singleton`).Scan(&out.Started,
		&out.ConfirmedEntries, &out.ConfirmedDirectory, &out.StartedDirectory, &out.Count, &out.Behind)
	return out, err
}

// CountLDAPSync counts a run that changed the directory and returns the new
// count, which the run then writes to the directory. The database counts
// first, so the directory is never ahead of it by mistake.
func (s *Service) CountLDAPSync(ctx context.Context) (int64, error) {
	var count int64
	err := s.pool.QueryRow(ctx, `UPDATE ldap_reconciler_state SET sync_count=sync_count+1 WHERE singleton
		RETURNING sync_count`).Scan(&count)
	return count, err
}

// StopLDAPSyncBehind stops sync in directory, whose count is ahead of this
// database's: the directory has changes the database doesn't, as after
// restoring an older backup, and syncing from it would undo them. Sync waits
// until a root owner agrees, then goes on from this database. Another
// instance that stopped it first makes this a no-op.
func (s *Service) StopLDAPSyncBehind(ctx context.Context, directory string, count int64) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `UPDATE ldap_reconciler_state SET sync_started_at=NULL,behind_count=$2,
			confirmed_entries=NULL,confirmed_directory=NULL,found_users=0,found_groups=0,found_entries='{}',found_directory='',found_people=0,found_people_entries='{}',
			found_changes=0,updated_at=transaction_timestamp()
			WHERE singleton AND sync_started_at IS NOT NULL AND started_directory IN ($1,'') AND sync_count<$2`, directory, count)
		if err != nil || result.RowsAffected() == 0 {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE ldap_reconciler_state SET started_directory=$1 WHERE singleton`, directory); err != nil {
			return err
		}
		return s.recordGeneric(ctx, tx, "ldap_sync.behind", map[string]string{})
	})
}

// LDAPSyncedHere reports whether sync writes to the directory named identity:
// it started there, or before Grant recorded where, which the next run
// records.
func (s *Service) LDAPSyncedHere(ctx context.Context, identity string) (bool, error) {
	start, err := s.LDAPSyncStart(ctx)
	return start.Started && (start.StartedDirectory == identity || start.StartedDirectory == ""), err
}

// StartLDAPSync records that Grant has taken over its LDAP subtrees in
// directory: they were empty, or a root owner agreed to delete what was there
// and it is gone, or to sync from a database older than the directory. From
// then on sync deletes whatever it doesn't know there. Repeating it is
// harmless. Starting again in the directory sync was stopped for leaving is
// resuming. count is the directory's count, which the database's catches up
// with: a root owner agreed to what the directory holds.
func (s *Service) StartLDAPSync(ctx context.Context, directory string, count int64) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		var started bool
		var previous string
		if err := tx.QueryRow(ctx, `SELECT sync_started_at IS NOT NULL,started_directory FROM ldap_reconciler_state
			WHERE singleton FOR UPDATE`).Scan(&started, &previous); err != nil || started {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE ldap_reconciler_state SET sync_started_at=transaction_timestamp(),started_directory=$1,
			confirmed_entries=NULL,confirmed_directory=NULL,found_users=0,found_groups=0,found_entries='{}',found_directory='',found_people=0,found_people_entries='{}',
			found_changes=0,behind_count=NULL,sync_count=GREATEST(sync_count,$2),updated_at=transaction_timestamp() WHERE singleton`, directory, count); err != nil {
			return err
		}
		if previous == directory {
			return s.recordGeneric(ctx, tx, "ldap_sync.resumed", map[string]string{})
		}
		return s.recordGeneric(ctx, tx, "ldap_sync.started", map[string]string{})
	})
}

// RecordLDAPSyncDirectory records the directory a sync that started before
// Grant recorded it is writing to.
func (s *Service) RecordLDAPSyncDirectory(ctx context.Context, directory string) error {
	_, err := s.pool.Exec(ctx, `UPDATE ldap_reconciler_state SET started_directory=$1,updated_at=transaction_timestamp()
		WHERE singleton AND sync_started_at IS NOT NULL AND started_directory=''`, directory)
	return err
}

// StopLDAPSync puts sync back where it was before it started, because it now
// reads another directory than it started in, or names Grant's entries by
// other attributes. Nothing there is known to be Grant's any more, so it
// deletes nothing until a root owner agrees again, or until it finds the
// directory it started in again. was is that directory; another instance
// that stopped it first makes this a no-op.
func (s *Service) StopLDAPSync(ctx context.Context, was, now string) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `UPDATE ldap_reconciler_state SET sync_started_at=NULL,
			confirmed_entries=NULL,confirmed_directory=NULL,found_users=0,found_groups=0,found_entries='{}',found_directory='',found_people=0,found_people_entries='{}',
			found_changes=0,updated_at=transaction_timestamp()
			WHERE singleton AND sync_started_at IS NOT NULL AND started_directory=$1`, was)
		if err != nil || result.RowsAffected() == 0 {
			return err
		}
		return s.recordGeneric(ctx, tx, "ldap_sync.stopped", map[string]string{"was": was, "now": now})
	})
}

// RecordLDAPSyncWaiting records what a never-synced Grant found below its
// bases. An agreement to delete fewer entries than are there now, or given
// for another directory, is withdrawn, so nobody agrees to one thing and gets
// another.
func (s *Service) RecordLDAPSyncWaiting(ctx context.Context, found LDAPSyncFound) error {
	entries, people := found.Entries, found.PeopleEntries
	entries = entries[:min(len(entries), LDAPFoundEntriesShown)]
	people = people[:min(len(people), LDAPFoundEntriesShown)]
	if entries == nil {
		entries = []string{}
	}
	if people == nil {
		people = []string{}
	}
	_, err := s.pool.Exec(ctx, `UPDATE ldap_reconciler_state SET found_users=$1,found_groups=$2,found_entries=$3,found_directory=$4,
		found_people=$5,found_people_entries=$6,found_changes=$7,
		confirmed_entries=CASE WHEN confirmed_entries>=$1::integer+$2::integer AND confirmed_directory=$4 THEN confirmed_entries END,
		confirmed_directory=CASE WHEN confirmed_entries>=$1::integer+$2::integer AND confirmed_directory=$4 THEN confirmed_directory END,
		updated_at=transaction_timestamp() WHERE singleton AND sync_started_at IS NULL`, found.Users, found.Groups, entries, found.Directory,
		found.People, people, found.Changes)
	return err
}

// ConfirmLDAPSyncStart is a root owner's agreement that a never-synced Grant
// deletes the entries it found and starts syncing. expected is the number of
// entries the root owner was shown, and directory the directory they were in;
// if sync has found something else since, they must look again.
func (s *Service) ConfirmLDAPSyncStart(ctx context.Context, expected int, directory string) error {
	err := s.confirmLDAPSyncStart(ctx, expected, directory)
	if err == nil {
		// Run now rather than at the next interval. Other instances, and a
		// sync that is mid-run, pick the agreement up at their next run.
		s.wakeLDAPSync()
	}
	return err
}

// LDAPSyncWake delivers a value when sync should run without waiting for its
// interval.
func (s *Service) LDAPSyncWake() <-chan struct{} { return s.ldapSyncWake }

func (s *Service) confirmLDAPSyncStart(ctx context.Context, expected int, directory string) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		if err := authorize(ctx, tx, ActionAdministerSystem, RootScope()); err != nil {
			return err
		}
		if err := requireConfirmed(ctx, tx); err != nil {
			return err
		}
		var started, behind bool
		var users, groups int
		var found string
		if err := tx.QueryRow(ctx, `SELECT sync_started_at IS NOT NULL,behind_count IS NOT NULL,found_users,found_groups,found_directory
			FROM ldap_reconciler_state WHERE singleton FOR UPDATE`).Scan(&started, &behind, &users, &groups, &found); err != nil {
			return err
		}
		switch {
		case started:
			return &AppError{Kind: KindConflict, Message: "LDAP sync has already started"}
		case behind && found == "":
			return &AppError{Kind: KindConflict, Message: "sync hasn't yet worked out what it would change. Reload the page in a moment"}
		case users+groups == 0 && !behind:
			return &AppError{Kind: KindConflict, Message: "sync found nothing to delete; it starts by itself at the next run"}
		case expected != users+groups:
			return &AppError{Kind: KindConflict, Message: fmt.Sprintf(
				"the directory changed: sync now finds %d entries, not %d. Check the list again", users+groups, expected)}
		case directory != found:
			return &AppError{Kind: KindConflict, Message: "sync now reads another directory than the page showed. Check the list again"}
		}
		if _, err := tx.Exec(ctx, `UPDATE ldap_reconciler_state SET confirmed_entries=$1,confirmed_directory=$2,
			updated_at=transaction_timestamp() WHERE singleton`, users+groups, found); err != nil {
			return err
		}
		details := map[string]string{"users": strconv.Itoa(users), "groups": strconv.Itoa(groups)}
		if behind {
			details["behind"] = "true"
		}
		return s.recordGeneric(ctx, tx, "ldap_sync.takeover_confirmed", details)
	})
}

func truncateRunes(value string, maximum int) string {
	if utf8.RuneCountInString(value) <= maximum {
		return value
	}
	runes := []rune(value)
	return string(runes[:maximum])
}
