package ldapreconcile

import (
	"context"
	"errors"
	"fmt"
	"grant/internal/application"
	"slices"
	"sort"
	"strconv"
	"strings"

	ldap "github.com/go-ldap/ldap/v3"
)

// DesiredUser is one Grant user as a directory account.
type DesiredUser struct {
	ID                                          string
	EmailVersion                                int64
	Username, Kind, DisplayName, Surname, Email string
	HomeDirectory, LoginShell                   string
	// Status is active, disabled, or retired. A disabled user keeps the entry
	// but belongs to no group; a retired user's entry is deleted.
	Status    string
	UIDNumber int
	// KeptPassword is set when Grant keeps this service account's password,
	// and PasswordUnwritten when LDAP may not have it yet.
	KeptPassword, PasswordUnwritten bool
}

type DesiredGroup struct {
	Name        string
	GIDNumber   int
	Description string
	Usernames   []string
}

type DesiredState struct {
	Users  []DesiredUser
	Groups []DesiredGroup
	// Passwords gives the passwords Grant keeps for service accounts. When it
	// is nil, no password is written.
	Passwords ServicePasswords
	// SignInTiming is the running Grant process's; see SignInTiming. Without
	// it, the sign-in timing entry gets a password only when a run creates
	// it, which is also all a plan from the command line can promise.
	SignInTiming *SignInTiming
}

// ServicePasswords are the service-account passwords Grant keeps. The
// reconciler reads one only when LDAP needs it, and never compares, logs, or
// reports it.
type ServicePasswords interface {
	// MarkUnwritten records that LDAP lacks these accounts' passwords. It is
	// called before their entries are created, so a run that stops after
	// creating an entry still leaves its password to be written next time.
	MarkUnwritten(ctx context.Context, usernames []string) error
	// ToWrite returns the password LDAP should have for username.
	ToWrite(ctx context.Context, username string) (ServicePassword, error)
	// Written records that LDAP has the password.
	Written(ctx context.Context, id string) error
}

type ServicePassword struct {
	ID       string
	Password string
}

// ObservedUser and ObservedGroup carry the attributes Grant manages, keyed
// by lower-case attribute name. Username and Name are empty when the entry
// has no value for the naming attribute, or several.
type ObservedUser struct {
	DN            string
	Username      string
	ObjectClasses []string
	Attributes    map[string][]string
}

type ObservedGroup struct {
	DN            string
	Name          string
	Members       []string
	ObjectClasses []string
	Attributes    map[string][]string
}

type Directory interface {
	// ListUsers returns every user entry below the people and service-account
	// bases, and ListGroups every group entry below the groups base: Grant's
	// own and any other.
	ListUsers(context.Context) ([]ObservedUser, error)
	ListGroups(context.Context) ([]ObservedGroup, error)
	// ReadUser returns the entry at a DN as ListUsers would, whether or not
	// the user filter matches it, and false when there is none.
	ReadUser(ctx context.Context, dn string) (ObservedUser, bool, error)
	AddEntry(ctx context.Context, dn string, objectClasses []string, attributes map[string][]string) error
	// ModifyEntry adds object classes and replaces attributes; an empty value
	// list removes the attribute.
	ModifyEntry(ctx context.Context, dn string, addObjectClasses []string, replace map[string][]string) error
	DeleteEntry(ctx context.Context, dn string) error
	AddMembers(context.Context, ObservedGroup, []string) error
	RemoveMembers(context.Context, ObservedGroup, []string) error
	// SetPassword sets an entry's password; the directory hashes it.
	SetPassword(ctx context.Context, dn, password string) error
	// HasPassword reports whether password is an entry's password.
	HasPassword(ctx context.Context, dn, password string) (bool, error)
	Close()
}

type Result struct {
	EmailProjections   []EmailProjection
	DesiredUsers       int
	ObservedUsers      int
	DesiredGroups      int
	DesiredMemberships int
	ObservedGroups     int
	UsersCreated       int
	UsersUpdated       int
	UsersDeleted       int
	GroupsCreated      int
	GroupsUpdated      int
	GroupsDeleted      int
	MembershipsAdded   int
	MembershipsRemoved int
	PasswordsWritten   int
	// UIDs and GIDs are the numbers the directory's entries hold, and those
	// of the entries a first sync deleted: Grant doesn't give them out again.
	UIDs, GIDs []int
	Errors     []string
	// Planned describes every change; a dry run fills it and applies nothing.
	Planned []string
	// Waiting is set by a plan for a Grant that has never synced and found
	// entries: Planned then lists what a root owner must agree to delete.
	Waiting bool
	// A dry run also lists the user and group entries it would delete, and
	// counts its other changes, those to the sign-in timing entry aside.
	DeleteUsers, DeleteGroups []string
	OtherChanges              int
}

type EmailProjection = application.LDAPEmailProjection

// Grant writes these POSIX and inetOrgPerson attributes and the optional
// configured account lock. Passwords are never compared: kept service-account
// passwords are written separately, only when LDAP lacks them.
// managedUserAttributes leaves out gecos: it holds only ASCII, and sssd shows
// cn when it is missing.
var managedUserAttributes = []string{"cn", "sn", "displayName", "mail", "uidNumber", "gidNumber", "homeDirectory", "loginShell"}
var managedGroupAttributes = []string{"gidNumber", "description"}

type userPlan struct {
	projectionID string
	username     string
	dn           string
	create       bool
	classes      []string
	attributes   map[string][]string
	addClasses   []string
	replace      map[string][]string
	// deleteReason is set when the entry is deleted: its user is retired, or
	// it is not an entry Grant made.
	deleteReason string
}

// passwordPlan writes a kept password to an entry. created is set when this
// run creates the entry, which then has no password yet.
type passwordPlan struct {
	username, dn string
	created      bool
}

// groupPlan is every change planned for one LDAP group.
type groupPlan struct {
	name       string
	current    ObservedGroup
	dn         string
	create     bool
	attributes map[string][]string
	members    []string // members of a group to create
	addClasses []string
	replace    map[string][]string
	add        []string
	remove     []string
	// deleteReason is set when the group is deleted: it is empty in Grant,
	// or it is not an entry Grant made.
	deleteReason string
}

// Reconcile observes LDAP, plans every change, and only then applies it.
//
// Grant is authoritative for the user entries below its people and
// service-account bases and the group entries below its groups base. An entry
// is Grant's own when its name, its place and its UID or GID number are the
// ones Grant gave it. Grant creates missing entries, corrects its own,
// removes members who should not be there, and deletes every other user or
// group entry it finds: a retired user's, or one somebody else made. It never
// takes such an entry over, so a kept password is never written to an account
// Grant did not create.
//
// The one entry below the bases that is Grant's without being a user's is the
// sign-in timing entry at SignInTimingDN. Grant creates it when it is missing,
// gives it a new random password as SignInTiming says, and never deletes it or
// counts it as a user.
func Reconcile(ctx context.Context, config Config, desired DesiredState, directory Directory, dryRun bool) (Result, error) {
	result := Result{DesiredUsers: len(desired.Users), DesiredGroups: len(desired.Groups)}
	observedUsers, err := directory.ListUsers(ctx)
	if err != nil {
		return result, fmt.Errorf("read LDAP users: %w", err)
	}
	observedGroups, err := directory.ListGroups(ctx)
	if err != nil {
		return result, fmt.Errorf("read LDAP groups: %w", err)
	}
	timingDN := SignInTimingDN(config.UsersBaseDN)
	timingEntry, timingExists, err := directory.ReadUser(ctx, timingDN)
	if err != nil {
		return result, fmt.Errorf("read the sign-in timing entry: %w", err)
	}
	result.ObservedUsers, result.ObservedGroups = len(observedUsers), len(observedGroups)
	for _, entry := range observedUsers {
		if n, err := strconv.Atoi(firstValue(entry.Attributes["uidnumber"])); err == nil {
			result.UIDs = append(result.UIDs, n)
		}
	}
	for _, entry := range observedGroups {
		if n, err := strconv.Atoi(firstValue(entry.Attributes["gidnumber"])); err == nil {
			result.GIDs = append(result.GIDs, n)
		}
	}
	sort.Slice(observedUsers, func(i, j int) bool { return normalizeDN(observedUsers[i].DN) < normalizeDN(observedUsers[j].DN) })
	sort.Slice(observedGroups, func(i, j int) bool { return normalizeDN(observedGroups[i].DN) < normalizeDN(observedGroups[j].DN) })

	primaryGID := 0
	for _, group := range desired.Groups {
		if group.Name == PrimaryGroup {
			primaryGID = group.GIDNumber
		}
	}
	if primaryGID == 0 {
		result.Errors = append(result.Errors, fmt.Sprintf(
			"the primary group %s is not an active group in Grant, so no LDAP users are created or changed", PrimaryGroup))
	}

	users := append([]DesiredUser(nil), desired.Users...)
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	// Grant refuses the timing entry's name for new users. Should a user have
	// it anyway, Grant doesn't write that user, and leaves alone every entry
	// of that name or at the timing entry's DN except a timing entry of its
	// own: neither the user nor the timing entry ever becomes the other.
	reservedName := strings.ToLower(application.SignInTimingUsername)
	reserved := false
	users = slices.DeleteFunc(users, func(user DesiredUser) bool {
		if user.Status == "retired" || strings.ToLower(user.Username) != reservedName {
			return false
		}
		reserved = true
		result.Errors = append(result.Errors, fmt.Sprintf("Grant user %s has the name of Grant's sign-in timing entry, "+
			"so Grant doesn't write the user to LDAP and changes no other entry of that name; retire the user", user.Username))
		return true
	})
	// wanted holds the users who should have an entry, by lower-case
	// username, and place the username whose entry belongs at a DN.
	wanted, retired, place := map[string]DesiredUser{}, map[string]bool{}, map[string]string{}
	for _, user := range users {
		key := strings.ToLower(user.Username)
		if user.Status == "retired" {
			retired[key] = true
			continue
		}
		wanted[key] = user
		place[normalizeDN(config.userDN(user))] = key
	}
	// Sort the entries into Grant's own and the rest. A user whose name or
	// place another entry holds is created at the next run, once it is gone.
	mine, blocked := map[string]ObservedUser{}, map[string]bool{}
	var userPlans []userPlan
	listedTiming := false
	for _, entry := range observedUsers {
		key := strings.ToLower(entry.Username)
		if equalDN(entry.DN, timingDN) {
			listedTiming = true
			if isSignInTimingEntry(entry) {
				result.ObservedUsers-- // not a user: it is planned below
				continue
			}
		}
		if reserved && (key == reservedName || equalDN(entry.DN, timingDN)) {
			continue // perhaps the reserved user's own entry, which Grant leaves alone
		}
		user, known := wanted[key]
		if known && entry.Username != "" && equalDN(entry.DN, config.userDN(user)) &&
			equalValues(entry.Attributes["uidnumber"], []string{strconv.Itoa(user.UIDNumber)}) {
			mine[key] = entry
			continue
		}
		plan := userPlan{username: entry.Username, dn: entry.DN, deleteReason: "delete unknown user"}
		if retired[key] && entry.Username != "" {
			plan.deleteReason = "delete retired user"
		}
		userPlans = append(userPlans, plan)
		if known && entry.Username != "" {
			blocked[key] = true
		}
		if key, taken := place[normalizeDN(entry.DN)]; taken {
			blocked[key] = true
		}
	}

	timing, problem := planSignInTiming(timingDN, timingEntry, timingExists, listedTiming, reserved, desired.SignInTiming)
	if problem != "" {
		result.Errors = append(result.Errors, problem)
	}

	userDNs := map[string]string{}
	var activeUsernames []string
	var passwordPlans []passwordPlan
	for _, user := range users {
		if user.Status == "retired" {
			continue
		}
		key := strings.ToLower(user.Username)
		current, exists := mine[key]
		projectionID := ""
		if user.Kind == "person" && user.ID != "" && user.EmailVersion > 0 {
			projectionID = user.ID
			observation := EmailProjection{UserID: user.ID, EmailVersion: user.EmailVersion, State: "pending", Error: "none"}
			var mail []string
			if user.Email != "" {
				mail = []string{user.Email}
			}
			if exists && equalValues(current.Attributes["mail"], mail) {
				observation.State = "applied"
			}
			if primaryGID == 0 && observation.State != "applied" {
				observation.State, observation.Error = "failed", "directory_rejected"
			}
			result.EmailProjections = append(result.EmailProjections, observation)
		}
		if user.Status == "active" {
			activeUsernames = append(activeUsernames, user.Username)
		}
		if exists {
			userDNs[user.Username] = current.DN
			if desired.Passwords != nil && user.KeptPassword && user.PasswordUnwritten {
				passwordPlans = append(passwordPlans, passwordPlan{username: user.Username, dn: current.DN})
			}
		}
		if primaryGID == 0 {
			continue
		}
		want := config.userAttributes(user, primaryGID)
		if !exists {
			if blocked[key] {
				result.Errors = append(result.Errors, fmt.Sprintf(
					"LDAP has an entry for %s that Grant didn't create; Grant deletes it and creates its own at the next sync", user.Username))
				continue
			}
			attributes := copyAttributes(want)
			attributes[strings.ToLower(config.UsernameAttribute)] = []string{user.Username}
			dn := config.userDN(user)
			userDNs[user.Username] = dn
			userPlans = append(userPlans, userPlan{username: user.Username, dn: dn, create: true, projectionID: projectionID,
				classes: config.UserObjectClasses, attributes: attributes})
			if desired.Passwords != nil && user.KeptPassword {
				passwordPlans = append(passwordPlans, passwordPlan{username: user.Username, dn: dn, created: true})
			}
			continue
		}
		if lock := strings.ToLower(config.AccountLockAttribute); config.ppolicyLock() && len(want[lock]) == 0 {
			// A lock ppolicy set after wrong passwords ends by itself; only
			// Grant's own permanent lock is Grant's to lift.
			if held := current.Attributes[lock]; len(held) == 1 && held[0] != permanentLock {
				want[lock] = held
			}
		}
		plan := userPlan{username: user.Username, dn: current.DN, projectionID: projectionID,
			addClasses: missingClasses(current.ObjectClasses, config.UserObjectClasses),
			replace:    changedAttributes(current.Attributes, want)}
		if len(plan.addClasses) > 0 || len(plan.replace) > 0 {
			userPlans = append(userPlans, plan)
		}
	}

	groups := append([]DesiredGroup(nil), desired.Groups...)
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	wantedGroups, groupPlace := map[string]DesiredGroup{}, map[string]string{}
	for _, group := range groups {
		wantedGroups[group.Name] = group
		groupPlace[normalizeDN(config.groupDN(group.Name))] = group.Name
	}
	mineGroups, blockedGroups := map[string]ObservedGroup{}, map[string]bool{}
	var unknownGroups []ObservedGroup
	for _, entry := range observedGroups {
		group, known := wantedGroups[entry.Name]
		if known && equalDN(entry.DN, config.groupDN(group.Name)) &&
			equalValues(entry.Attributes["gidnumber"], []string{strconv.Itoa(group.GIDNumber)}) {
			mineGroups[group.Name] = entry
			continue
		}
		unknownGroups = append(unknownGroups, entry)
		if known {
			blockedGroups[group.Name] = true
		}
		if name, taken := groupPlace[normalizeDN(entry.DN)]; taken {
			blockedGroups[name] = true
		}
	}

	plans := make([]groupPlan, 0, len(groups)+len(unknownGroups))
	for _, group := range groups {
		usernames := group.Usernames
		if reserved {
			// The reserved user has no entry by design, so the group is not
			// partially resolvable, and its other members are managed as usual.
			usernames = slices.DeleteFunc(slices.Clone(usernames), func(name string) bool { return strings.ToLower(name) == reservedName })
		}
		if group.Name == PrimaryGroup {
			// Every active user belongs to the primary group, which replaces
			// the 389 DS Auto Membership plugin.
			usernames = unionSorted(usernames, activeUsernames)
		}
		result.DesiredMemberships += len(usernames)
		memberDNs := make([]string, 0, len(usernames))
		missingUsers := false
		for _, username := range usernames {
			dn := userDNs[username]
			if dn == "" {
				missingUsers = true
				// A user waiting for another entry to go was reported above.
				if !blocked[strings.ToLower(username)] {
					result.Errors = append(result.Errors, fmt.Sprintf("group %s: LDAP user %s was not found", group.Name, username))
				}
				continue
			}
			memberDNs = append(memberDNs, dn)
		}
		current, exists := mineGroups[group.Name]
		plan := groupPlan{name: group.Name, current: current, dn: config.groupDN(group.Name)}
		want := config.groupAttributes(group)
		switch {
		case len(usernames) == 0 && !config.AllowEmptyGroups:
			// OpenLDAP's groupOfNames requires a member, so there an empty
			// Grant group is not written, and an existing one is deleted.
			if exists {
				plan.deleteReason = "delete empty group"
			}
		case !exists:
			if blockedGroups[group.Name] {
				result.Errors = append(result.Errors, fmt.Sprintf(
					"LDAP has an entry for %s that Grant didn't create; Grant deletes it and creates its own at the next sync", group.Name))
			} else if len(memberDNs) > 0 || config.AllowEmptyGroups {
				attributes := copyAttributes(want)
				attributes[strings.ToLower(config.GroupNameAttribute)] = []string{group.Name}
				plan.create, plan.attributes, plan.members = true, attributes, memberDNs
			}
		default:
			plan.add = missingDNs(memberDNs, current.Members)
			plan.addClasses = missingClasses(current.ObjectClasses, config.GroupObjectClasses)
			plan.replace = changedAttributes(current.Attributes, want)
			// Never remove access from a group when the desired side was
			// only partially resolvable.
			if !missingUsers {
				plan.remove = missingDNs(current.Members, memberDNs)
			}
		}
		plans = append(plans, plan)
	}
	for _, entry := range unknownGroups {
		name := entry.Name
		if name == "" {
			name = entry.DN
		}
		plans = append(plans, groupPlan{name: name, current: entry, deleteReason: "delete unknown group"})
	}

	if dryRun {
		result.Planned = describePlan(userPlans, timing, plans, passwordPlans)
		for _, plan := range userPlans {
			if plan.deleteReason != "" {
				result.DeleteUsers = append(result.DeleteUsers, plan.dn)
			}
		}
		for _, plan := range plans {
			if plan.deleteReason != "" {
				result.DeleteGroups = append(result.DeleteGroups, plan.current.DN)
			}
		}
		result.OtherChanges = len(result.Planned) - len(timing.describe()) - len(result.DeleteUsers) - len(result.DeleteGroups)
		return result, nil
	}
	return apply(ctx, config, directory, desired, userPlans, timing, plans, passwordPlans, result)
}

func apply(ctx context.Context, config Config, directory Directory, desired DesiredState,
	userPlans []userPlan, timing signInTimingPlan, plans []groupPlan, passwordPlans []passwordPlan, result Result) (Result, error) {
	passwords := desired.Passwords
	var creating []string
	for _, plan := range passwordPlans {
		if plan.created {
			creating = append(creating, plan.username)
		}
	}
	if len(creating) > 0 {
		if err := passwords.MarkUnwritten(ctx, creating); err != nil {
			return result, fmt.Errorf("record that new entries need their passwords: %w", err)
		}
	}
	failedUsers := map[string]bool{}
	projectionIndex := make(map[string]int, len(result.EmailProjections))
	for i, observation := range result.EmailProjections {
		projectionIndex[observation.UserID] = i
	}
	projected := func(id, state, category string) {
		i, ok := projectionIndex[id]
		if !ok {
			return
		}
		// An observed matching mail attribute is sufficient even when
		// an unrelated profile/group write failed in this run.
		if state == "failed" && result.EmailProjections[i].State == "applied" {
			return
		}
		result.EmailProjections[i].State, result.EmailProjections[i].Error = state, category
	}
	lock := strings.ToLower(config.AccountLockAttribute)
	for _, plan := range userPlans {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		switch {
		case plan.create:
			if err := directory.AddEntry(ctx, plan.dn, plan.classes, plan.attributes); err != nil {
				projected(plan.projectionID, "failed", "directory_rejected")
				failedUsers[normalizeDN(plan.dn)] = true
				result.Errors = append(result.Errors, fmt.Sprintf("create user %s: %v", plan.username, err))
			} else {
				projected(plan.projectionID, "applied", "none")
				result.UsersCreated++
			}
		case plan.deleteReason == "":
			// The account lock goes in a request of its own, so a value the
			// directory refuses for another attribute cannot keep a disabled
			// account unlocked.
			replace, locked := plan.replace, false
			if values, changes := plan.replace[lock]; lock != "" && changes && len(plan.replace) > 1 {
				if err := directory.ModifyEntry(ctx, plan.dn, nil, map[string][]string{lock: values}); err != nil {
					result.Errors = append(result.Errors, fmt.Sprintf("update the account lock of %s: %v", plan.username, err))
				} else {
					locked = true
				}
				replace = map[string][]string{}
				for name, values := range plan.replace {
					if name != lock {
						replace[name] = values
					}
				}
			}
			if err := directory.ModifyEntry(ctx, plan.dn, plan.addClasses, replace); err != nil {
				projected(plan.projectionID, "failed", "directory_rejected")
				result.Errors = append(result.Errors, fmt.Sprintf("update user %s: %v", plan.username, err))
				if locked {
					result.UsersUpdated++
				}
			} else {
				projected(plan.projectionID, "applied", "none")
				result.UsersUpdated++
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return result, err
	}
	if problem := applySignInTiming(ctx, directory, timing, desired.SignInTiming); problem != "" {
		result.Errors = append(result.Errors, problem)
	}

	for _, plan := range passwordPlans {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if failedUsers[normalizeDN(plan.dn)] {
			continue // the next run creates the entry and writes the password
		}
		wrote, err := writePassword(ctx, directory, passwords, plan)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("write the password of %s: %v", plan.username, err))
		} else if wrote {
			result.PasswordsWritten++
		}
	}

	failedRemovals := map[string]bool{}
	memberAttribute := strings.ToLower(config.GroupMemberAttribute)
	for _, plan := range plans {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if plan.deleteReason != "" {
			if err := directory.DeleteEntry(ctx, plan.current.DN); err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("%s %s: %v", plan.deleteReason, plan.name, err))
			} else {
				result.GroupsDeleted++
			}
			continue
		}
		// A user whose entry could not be created or changed is not added. A
		// removal waits only when it is that same person's, under another DN.
		held := map[string]bool{}
		plan.members = withoutFailed(plan.members, failedUsers, held)
		plan.add = withoutFailed(plan.add, failedUsers, held)
		if plan.create {
			if len(plan.members) == 0 && !config.AllowEmptyGroups {
				continue
			}
			attributes := copyAttributes(plan.attributes)
			attributes[memberAttribute] = plan.members
			if err := directory.AddEntry(ctx, plan.dn, config.GroupObjectClasses, attributes); err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("create group %s: %v", plan.name, err))
			} else {
				result.GroupsCreated++
				result.MembershipsAdded += len(plan.members)
			}
			continue
		}
		if len(plan.addClasses) > 0 || len(plan.replace) > 0 {
			if err := directory.ModifyEntry(ctx, plan.current.DN, plan.addClasses, plan.replace); err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("update group %s: %v", plan.name, err))
			} else {
				result.GroupsUpdated++
			}
		}
		if len(plan.add) > 0 {
			if err := directory.AddMembers(ctx, plan.current, plan.add); err == nil {
				result.MembershipsAdded += len(plan.add)
			} else {
				// One bad value fails the whole change: add them one at a
				// time, so only those that fail wait.
				for _, dn := range plan.add {
					if err := directory.AddMembers(ctx, plan.current, []string{dn}); err != nil {
						held[rdnValue(dn)] = true
						result.Errors = append(result.Errors, fmt.Sprintf("add %s to %s: %v", dn, plan.name, err))
					} else {
						result.MembershipsAdded++
					}
				}
			}
		}
		// Never take access from someone whose new access couldn't be added.
		var waiting []string
		plan.remove = slices.DeleteFunc(plan.remove, func(dn string) bool {
			if held[rdnValue(dn)] {
				waiting = append(waiting, dn)
				return true
			}
			return false
		})
		markFailed(failedRemovals, waiting)
		if len(plan.remove) > 0 {
			if err := directory.RemoveMembers(ctx, plan.current, plan.remove); err == nil {
				result.MembershipsRemoved += len(plan.remove)
			} else {
				// As for adds: one at a time, so only those that fail stay.
				for _, dn := range plan.remove {
					if err := directory.RemoveMembers(ctx, plan.current, []string{dn}); err != nil {
						markFailed(failedRemovals, []string{dn})
						result.Errors = append(result.Errors, fmt.Sprintf("remove %s from %s: %v", dn, plan.name, err))
					} else {
						result.MembershipsRemoved++
					}
				}
			}
		}
	}

	// Users are deleted last, once they have left every group. This replaces
	// the 389 DS Referential Integrity plugin.
	for _, plan := range userPlans {
		if plan.deleteReason == "" {
			continue
		}
		if failedRemovals[normalizeDN(plan.dn)] {
			result.Errors = append(result.Errors, fmt.Sprintf("kept %s because a group still lists it", plan.label()))
			continue
		}
		if err := directory.DeleteEntry(ctx, plan.dn); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s %s: %v", plan.deleteReason, plan.label(), err))
		} else {
			result.UsersDeleted++
		}
	}
	return result, nil
}

// label names a user entry in messages: by username, or by DN when the
// entry has no single username.
func (p userPlan) label() string {
	if p.username == "" {
		return p.dn
	}
	return p.username
}

// Inventory is the user and group entries below Grant's bases, by DN.
type Inventory struct {
	Users, Groups []string
	// Usernames maps a user entry's DN to its username attribute.
	Usernames map[string]string
	// UIDs and GIDs are the numbers the entries hold.
	UIDs, GIDs []int
}

// Entries lists the users, then the groups.
func (i Inventory) Entries() []string { return append(append([]string(nil), i.Users...), i.Groups...) }

// People lists the user entries whose username is a person's in desired who
// isn't retired: deleting the entry deletes that person's directory password.
func (i Inventory) People(desired DesiredState) []string {
	people := map[string]bool{}
	for _, user := range desired.Users {
		if user.Kind == "person" && user.Status != "retired" {
			people[strings.ToLower(user.Username)] = true
		}
	}
	var out []string
	for _, dn := range i.Users {
		if people[strings.ToLower(i.Usernames[dn])] {
			out = append(out, dn)
		}
	}
	return out
}

// Sample is at most n entries to show: people first, then the other users
// and the groups, half each where both have more than fits.
func (i Inventory) Sample(people []string, n int) []string {
	person := map[string]bool{}
	for _, dn := range people {
		person[dn] = true
	}
	out := append([]string(nil), people[:min(len(people), n)]...)
	var others []string
	for _, dn := range i.Users {
		if !person[dn] {
			others = append(others, dn)
		}
	}
	left := n - len(out)
	groups := min(len(i.Groups), max(left/2, left-len(others)))
	out = append(out, others[:min(len(others), left-groups)]...)
	return append(out, i.Groups[:groups]...)
}

// ReadInventory lists what is below Grant's bases. A Grant that has never
// synced did not create any of it.
func ReadInventory(ctx context.Context, directory Directory) (Inventory, error) {
	var inventory Inventory
	users, err := directory.ListUsers(ctx)
	if err != nil {
		return inventory, fmt.Errorf("read LDAP users: %w", err)
	}
	groups, err := directory.ListGroups(ctx)
	if err != nil {
		return inventory, fmt.Errorf("read LDAP groups: %w", err)
	}
	inventory.Usernames = make(map[string]string, len(users))
	for _, user := range users {
		inventory.Users = append(inventory.Users, user.DN)
		inventory.Usernames[user.DN] = user.Username
		if n, err := strconv.Atoi(firstValue(user.Attributes["uidnumber"])); err == nil {
			inventory.UIDs = append(inventory.UIDs, n)
		}
	}
	for _, group := range groups {
		inventory.Groups = append(inventory.Groups, group.DN)
		if n, err := strconv.Atoi(firstValue(group.Attributes["gidnumber"])); err == nil {
			inventory.GIDs = append(inventory.GIDs, n)
		}
	}
	sort.Strings(inventory.Users)
	sort.Strings(inventory.Groups)
	return inventory, nil
}

// Clear deletes every entry in inventory: the groups, then the users. It runs
// once, for a Grant that has never synced, after a root owner agreed to
// exactly this.
func Clear(ctx context.Context, directory Directory, inventory Inventory) (Result, error) {
	result := Result{ObservedUsers: len(inventory.Users), ObservedGroups: len(inventory.Groups), UIDs: inventory.UIDs, GIDs: inventory.GIDs}
	for _, dn := range inventory.Groups {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if err := directory.DeleteEntry(ctx, dn); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("delete group %s: %v", dn, err))
		} else {
			result.GroupsDeleted++
		}
	}
	for _, dn := range inventory.Users {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if err := directory.DeleteEntry(ctx, dn); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("delete user %s: %v", dn, err))
		} else {
			result.UsersDeleted++
		}
	}
	return result, nil
}

// writePassword gives an entry the password Grant keeps for it. An entry
// that existed before this run may already have it, when an earlier run
// stopped before recording that; then nothing is written, because a
// directory may refuse to set the same password again.
func writePassword(ctx context.Context, directory Directory, passwords ServicePasswords, plan passwordPlan) (bool, error) {
	kept, err := passwords.ToWrite(ctx, plan.username)
	if err != nil {
		return false, err
	}
	if !plan.created {
		has, err := directory.HasPassword(ctx, plan.dn, kept.Password)
		if err != nil {
			return false, fmt.Errorf("check the current password: %w", err)
		}
		if has {
			return false, passwords.Written(ctx, kept.ID)
		}
	}
	if err := directory.SetPassword(ctx, plan.dn, kept.Password); err != nil {
		return false, err
	}
	if err := passwords.Written(ctx, kept.ID); err != nil {
		return false, fmt.Errorf("LDAP has the password, but recording that failed: %w", err)
	}
	return true, nil
}

func describePlan(userPlans []userPlan, timing signInTimingPlan, plans []groupPlan, passwordPlans []passwordPlan) []string {
	var lines []string
	for _, plan := range userPlans {
		switch {
		case plan.create:
			lines = append(lines, fmt.Sprintf("create user %s at %s with uidNumber %s", plan.username, plan.dn, firstValue(plan.attributes["uidnumber"])))
		case plan.deleteReason == "":
			lines = append(lines, fmt.Sprintf("update user %s: %s", plan.username, describeChanges(plan.addClasses, plan.replace)))
		}
	}
	lines = append(lines, timing.describe()...)
	for _, plan := range passwordPlans {
		lines = append(lines, fmt.Sprintf("write the password Grant keeps for %s", plan.username))
	}
	for _, plan := range plans {
		switch {
		case plan.deleteReason != "":
			lines = append(lines, fmt.Sprintf("%s %s", plan.deleteReason, plan.name))
		case plan.create:
			lines = append(lines, fmt.Sprintf("create group %s with gidNumber %s and %d members", plan.name, firstValue(plan.attributes["gidnumber"]), len(plan.members)))
		default:
			if len(plan.addClasses) > 0 || len(plan.replace) > 0 {
				lines = append(lines, fmt.Sprintf("update group %s: %s", plan.name, describeChanges(plan.addClasses, plan.replace)))
			}
			if len(plan.add) > 0 {
				lines = append(lines, fmt.Sprintf("add to %s: %s", plan.name, strings.Join(plan.add, "; ")))
			}
			if len(plan.remove) > 0 {
				lines = append(lines, fmt.Sprintf("remove from %s: %s", plan.name, strings.Join(plan.remove, "; ")))
			}
		}
	}
	for _, plan := range userPlans {
		switch {
		case plan.deleteReason == "":
		case plan.username == "":
			lines = append(lines, fmt.Sprintf("%s at %s", plan.deleteReason, plan.dn))
		default:
			lines = append(lines, fmt.Sprintf("%s %s at %s", plan.deleteReason, plan.username, plan.dn))
		}
	}
	return lines
}

func describeChanges(addClasses []string, replace map[string][]string) string {
	var parts []string
	if len(addClasses) > 0 {
		parts = append(parts, "add objectClass "+strings.Join(addClasses, ","))
	}
	for _, name := range sortedKeys(replace) {
		if len(replace[name]) == 0 {
			parts = append(parts, "remove "+name)
		} else {
			parts = append(parts, "set "+name+"="+strings.Join(replace[name], ","))
		}
	}
	return strings.Join(parts, ", ")
}

func (c Config) userAttributes(user DesiredUser, primaryGID int) map[string][]string {
	surname := user.Surname
	if surname == "" {
		surname = user.Username
	}
	attributes := map[string][]string{
		"cn":            {user.DisplayName},
		"sn":            {surname},
		"displayname":   {user.DisplayName},
		"mail":          nil,
		"uidnumber":     {strconv.Itoa(user.UIDNumber)},
		"gidnumber":     {strconv.Itoa(primaryGID)},
		"homedirectory": {user.HomeDirectory},
		"loginshell":    {user.LoginShell},
	}
	if user.Email != "" {
		attributes["mail"] = []string{user.Email}
	}
	if c.AccountLockAttribute != "" {
		attribute := strings.ToLower(c.AccountLockAttribute)
		attributes[attribute] = nil
		if user.Status == "disabled" {
			attributes[attribute] = []string{c.lockValue()}
		}
	}
	return attributes
}

func (c Config) groupAttributes(group DesiredGroup) map[string][]string {
	attributes := map[string][]string{"gidnumber": {strconv.Itoa(group.GIDNumber)}, "description": nil}
	if group.Description != "" {
		attributes["description"] = []string{group.Description}
	}
	return attributes
}

func (c Config) userBaseDN(kind string) string {
	if kind == "service" {
		return c.ServiceAccountsBaseDN
	}
	return c.UsersBaseDN
}

func (c Config) sharedUserBase() bool { return equalDN(c.UsersBaseDN, c.ServiceAccountsBaseDN) }

// CheckSubtrees refuses bases that overlap, and a Grant account inside one:
// sync deletes what it didn't make below its bases, which would be its own
// account. People and service accounts may share one base.
func (c Config) CheckSubtrees() error {
	var dns [4]*ldap.DN
	for i, value := range []string{c.UsersBaseDN, c.ServiceAccountsBaseDN, c.GroupsBaseDN, c.BindDN} {
		dn, err := ldap.ParseDN(value)
		if err != nil {
			return fmt.Errorf("%q is not a valid DN", value)
		}
		dns[i] = dn
	}
	people, services, groups, account := dns[0], dns[1], dns[2], dns[3]
	within := func(dn, base *ldap.DN) bool { return dn.EqualFold(base) || base.AncestorOfFold(dn) }
	overlap := func(a, b *ldap.DN) bool { return within(a, b) || within(b, a) }
	switch {
	case !people.EqualFold(services) && overlap(people, services):
		return errors.New("ldap.service_accounts_base_dn must be ldap.users_base_dn itself or a separate subtree")
	case overlap(groups, people) || overlap(groups, services):
		return errors.New("ldap.groups_base_dn must be a separate subtree from the people and service-account bases")
	case within(account, people) || within(account, services) || within(account, groups):
		return errors.New("ldap.bind_dn must be outside Grant's bases: sync deletes the entries there that it didn't make")
	}
	return nil
}

func (c Config) userDN(user DesiredUser) string {
	return c.UsernameAttribute + "=" + ldap.EscapeDN(user.Username) + "," + c.userBaseDN(user.Kind)
}

func (c Config) groupDN(name string) string {
	return c.GroupNameAttribute + "=" + ldap.EscapeDN(name) + "," + c.GroupsBaseDN
}

func copyAttributes(attributes map[string][]string) map[string][]string {
	out := make(map[string][]string, len(attributes))
	for name, values := range attributes {
		if len(values) > 0 {
			out[name] = append([]string(nil), values...)
		}
	}
	return out
}

// changedAttributes returns the wanted attributes whose values differ.
func changedAttributes(current, want map[string][]string) map[string][]string {
	changed := map[string][]string{}
	for name, values := range want {
		if !equalValues(current[name], values) {
			changed[name] = values
		}
	}
	return changed
}

func equalValues(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	left, right = append([]string(nil), left...), append([]string(nil), right...)
	sort.Strings(left)
	sort.Strings(right)
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func missingClasses(current, want []string) []string {
	var missing []string
	for _, class := range want {
		found := strings.EqualFold(class, "top")
		for _, existing := range current {
			found = found || strings.EqualFold(class, existing)
		}
		if !found {
			missing = append(missing, class)
		}
	}
	return missing
}

func unionSorted(left, right []string) []string {
	set := map[string]struct{}{}
	for _, value := range append(append([]string(nil), left...), right...) {
		set[value] = struct{}{}
	}
	return sortedKeys(set)
}

// withoutFailed leaves out the DNs of failed users, and records whose they
// are in held.
func withoutFailed(values []string, failed, held map[string]bool) []string {
	if len(failed) == 0 {
		return values
	}
	kept := make([]string, 0, len(values))
	for _, value := range values {
		if failed[normalizeDN(value)] {
			held[rdnValue(value)] = true
		} else {
			kept = append(kept, value)
		}
	}
	return kept
}

// rdnValue is the lower-case value of a DN's first attribute: a user entry's
// username.
func rdnValue(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) == 0 || len(parsed.RDNs[0].Attributes) == 0 {
		return normalizeDN(dn)
	}
	return strings.ToLower(parsed.RDNs[0].Attributes[0].Value)
}

func markFailed(failed map[string]bool, values []string) {
	for _, value := range values {
		failed[normalizeDN(value)] = true
	}
}

func firstValue(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func sortedKeys[V any](values map[string]V) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// missingDNs are the DNs in left that right lacks.
func missingDNs(left, right []string) []string {
	have := make(map[string]bool, len(right))
	for _, dn := range right {
		have[normalizeDN(dn)] = true
	}
	var missing []string
	for _, candidate := range left {
		if !have[normalizeDN(candidate)] {
			missing = append(missing, candidate)
		}
	}
	return missing
}

func equalDN(left, right string) bool {
	leftDN, leftErr := ldap.ParseDN(left)
	rightDN, rightErr := ldap.ParseDN(right)
	if leftErr == nil && rightErr == nil {
		return leftDN.EqualFold(rightDN)
	}
	return strings.EqualFold(strings.TrimSpace(left), strings.TrimSpace(right))
}

// normalizeDN gives equal DNs the same map key.
func normalizeDN(value string) string {
	parsed, err := ldap.ParseDN(value)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(value))
	}
	parts := make([]string, 0, len(parsed.RDNs))
	for _, rdn := range parsed.RDNs {
		attributes := make([]string, 0, len(rdn.Attributes))
		for _, attribute := range rdn.Attributes {
			attributes = append(attributes, strings.ToLower(attribute.Type)+"="+strings.ToLower(attribute.Value))
		}
		sort.Strings(attributes)
		parts = append(parts, strings.Join(attributes, "+"))
	}
	return strings.Join(parts, ",")
}
