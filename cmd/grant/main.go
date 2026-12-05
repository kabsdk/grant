package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"grant/internal/accounts"
	"grant/internal/accountstate"
	"grant/internal/application"
	"grant/internal/buildinfo"
	"grant/internal/change"
	"grant/internal/clock"
	"grant/internal/config"
	"grant/internal/httpapi"
	"grant/internal/httpui"
	"grant/internal/ldapreconcile"
	"grant/internal/passwordkey"
	grantpostgres "grant/internal/postgres"
	"grant/internal/signin"
)

const usage = `usage: grant [--config FILE] [serve | admin | credentials | users | ldap]

Grant reads its settings from FILE, by default ` + config.DefaultPath

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	flags := flag.NewFlagSet("grant", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", config.DefaultPath, "")
	if err := flags.Parse(os.Args[1:]); err != nil {
		return errors.New(usage)
	}
	cfg, err := config.Load(*configPath, os.LookupEnv)
	if err != nil {
		return err
	}
	if cfg.TimeZone != nil {
		clock.SetZone(cfg.TimeZone)
	}
	databaseURL := cfg.DatabaseURL
	command, args := "serve", flags.Args()
	if len(args) > 0 {
		command, args = args[0], args[1:]
	}
	switch command {
	case "admin":
		ctx = change.WithCredential(change.WithSource(ctx, "cli"), "cli", "")
		return adminCommand(ctx, databaseURL, args)
	case "users":
		ctx = change.WithCredential(change.WithSource(ctx, "cli"), "cli", "")
		if len(args) == 2 && args[0] == "pseudonymise" {
			return pseudonymise(ctx, databaseURL, args[1])
		}
		return errors.New(usersUsage)
	case "credentials":
		ctx = change.WithCredential(change.WithSource(ctx, "cli"), "cli", "")
		if len(args) == 2 && args[0] == "unlink-oidc" {
			return unlinkOIDC(ctx, databaseURL, args[1])
		}
		if len(args) == 2 && args[0] == "allow-oidc-link" {
			return allowOIDCLink(ctx, databaseURL, args[1])
		}
		return errors.New(credentialsUsage)
	case "serve":
		if len(args) > 0 {
			return errors.New(usage)
		}
		log.Printf("Grant %s starting", buildinfo.Version)
		// Grant upgrades its own database when it starts, as Grafana and
		// Gitea do. Back up before deploying a new release.
		if err := grantpostgres.Migrate(ctx, databaseURL); err != nil {
			return err
		}
		svc, err := application.NewWithCapacity(ctx, databaseURL, change.PostgresRecorder{}, cfg.Management.DatabaseConnections)
		if err != nil {
			return err
		}
		defer svc.Close()
		passwordPolicy, err := builtinPasswordPolicy(cfg.Management)
		if err != nil {
			return err
		}
		if err := svc.ConfigureAdministratorPassword(ctx, cfg.Management.AdminPassword, passwordPolicy); err != nil {
			return fmt.Errorf("management_ui.admin_password: %w", err)
		}
		// Grant keeps its built-in administrator itself. This is safe to
		// repeat, also when several instances start at once.
		administrator, err := svc.BootstrapBreakGlass(change.WithSource(ctx, "system"))
		if err != nil {
			return fmt.Errorf("built-in administrator: %w", err)
		}
		if administrator.Created {
			log.Printf("created the built-in %s account as root owner; it signs in with management_ui.admin_password", administrator.Username)
		}
		if err := configurePOSIX(svc, cfg); err != nil {
			return err
		}
		signInConfig := cfg.Management.SignIn
		var ldapPassword application.LDAPPasswordVerifier
		var oidcIdentity application.OIDCIdentityProvider
		identitySettings := []string{signInConfig.Method}
		switch signInConfig.Method {
		case signin.MethodLDAP:
			authConfig := cfg.LDAP
			authConfig.OperationTimeout = min(authConfig.OperationTimeout, accountstate.DirectoryCheckBudget)
			ldapPassword = signin.NewLDAPPasswordVerifier(authConfig)
			identitySettings = append(identitySettings, authConfig.URL, authConfig.UsersBaseDN,
				authConfig.UsernameAttribute, authConfig.UserFilter, authConfig.BindDN, authConfig.CAFile, strconv.FormatBool(authConfig.StartTLS))
		case signin.MethodOIDC:
			oidcIdentity = signin.StartOIDCProvider(ctx, "management_ui", signInConfig.OIDC)
			identitySettings = append(identitySettings, signInConfig.OIDC.Issuer, signInConfig.OIDC.ClientID,
				signInConfig.OIDC.RedirectURL, signInConfig.OIDC.UsernameClaim)
		default:
			log.Printf("WARNING: management_ui.sign_in is unset; only administrator can sign in")
		}
		ldapConfig := cfg.LDAP
		if err := svc.ConfigureLDAPReconciler(ctx, ldapConfig.Interval, ldapConfig.URL, ldapConfig.GroupsBaseDN); err != nil {
			return fmt.Errorf("record LDAP reconciliation configuration: %w", err)
		}
		// Selfservice checks people's LDAP passwords whatever it signs in
		// with: changing a password or email asks for the current one. Its
		// directory settings are part of the sign-in configuration, so
		// changing them revokes selfservice sessions.
		var accountLDAPPassword accounts.PasswordVerifier
		if cfg.SelfService != nil {
			selfServiceSignIn := cfg.SelfService.SignIn
			authConfig := cfg.LDAP
			authConfig.OperationTimeout = min(authConfig.OperationTimeout, accountstate.DirectoryCheckBudget)
			accountLDAPPassword = signin.NewLDAPPasswordVerifier(authConfig)
			identitySettings = append(identitySettings, cfg.SelfService.Site.Origin, "selfservice-"+selfServiceSignIn.Method,
				selfServiceSignIn.OIDC.Issuer, selfServiceSignIn.OIDC.ClientID, selfServiceSignIn.OIDC.UsernameClaim,
				"selfservice-ldap", authConfig.URL, authConfig.UsersBaseDN, authConfig.UsernameAttribute, authConfig.UserFilter,
				authConfig.BindDN, authConfig.CAFile, strconv.FormatBool(authConfig.StartTLS))
		}
		configurationID, err := json.Marshal(identitySettings)
		if err != nil {
			return err
		}
		if err := svc.ConfigureSignIn(ctx, signInConfig.Method, ldapPassword, oidcIdentity, string(configurationID)); err != nil {
			return fmt.Errorf("configure sign-in: %w", err)
		}
		configureServicePasswords(svc, cfg.ServiceAccountKey)
		site := cfg.Management.Listen
		root := http.NewServeMux()
		root.Handle("/api/", httpapi.New(svc))
		// Selfservice writes people's passwords, so Grant applies its
		// password rules to the directory whenever selfservice is on.
		var nativeWriter *ldapreconcile.NativePersonPasswordWriter
		if cfg.SelfService != nil {
			nativeWriter = ldapreconcile.NewNativePersonPasswordWriter(cfg.SelfService.Passwords)
			nativeWriter.OnlyWhereSynced(svc.LDAPSyncedHere)
		}
		workerCtx, stopWorker := context.WithCancel(ctx)
		defer stopWorker()
		if nativeWriter != nil {
			go func() {
				schema := &grantpostgres.Gate{Name: "checking for unfinished password writes", Check: svc.Ready}
				for {
					if schema.Open(workerCtx) {
						if err := svc.FinishStalePersonPasswords(change.WithSource(workerCtx, "system")); err != nil {
							log.Printf("checking for password writes that never reported back failed: %v", err)
						}
					}
					select {
					case <-workerCtx.Done():
						return
					case <-time.After(time.Minute):
					}
				}
			}()
		}

		if nativeWriter != nil {
			// Apply the person password rules to LDAP before serving, within
			// ten seconds of a change or failure, and every five minutes to
			// repair drift. A failure is retried every ten seconds, so the
			// log says when the reason changes and when it ends, not each try.
			policySchema := &grantpostgres.Gate{Name: "applying password rules to LDAP", Check: svc.Ready}
			lastFailure := ""
			projectPolicy := func() {
				if !policySchema.Open(workerCtx) {
					return
				}
				err := svc.ReconcilePersonPasswordPolicy(workerCtx, nativeWriter)
				switch {
				case err != nil && err.Error() != lastFailure:
					lastFailure = err.Error()
					log.Printf("person password rules not applied to LDAP, retrying every 10s: %v", err)
				case err == nil && lastFailure != "":
					lastFailure = ""
					log.Printf("person password rules applied to LDAP")
				}
			}
			projectPolicy()
			go func() {
				last := time.Now()
				for {
					select {
					case <-workerCtx.Done():
						return
					case <-time.After(10 * time.Second):
					}
					policy, err := svc.PersonPasswordPolicy(workerCtx)
					if err == nil && !policy.Projected() || time.Since(last) >= 5*time.Minute {
						projectPolicy()
						last = time.Now()
					}
				}
			}()
		}

		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			ldapreconcile.NewRunner(svc, ldapConfig).Run(workerCtx)
		}()
		log.Printf("LDAP sync: interval=%s endpoint=%s groups_base=%s", ldapConfig.Interval, ldapConfig.URL, ldapConfig.GroupsBaseDN)
		// A request body must arrive within ReadTimeout, so a slow sender
		// can't hold a connection open; WriteTimeout leaves room for pages
		// that read the directory.
		server := &http.Server{Addr: site.Address, Handler: root, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
		if err := site.Configure(server); err != nil {
			return err
		}
		listener, err := net.Listen("tcp", site.Address)
		if err != nil {
			return err
		}
		errCh := make(chan error, 2)
		if cfg.SelfService != nil {
			stopSelfService, err := startSelfService(ctx, databaseURL, cfg.SelfService, accountLDAPPassword, nativeWriter, svc, errCh)
			if err != nil {
				return err
			}
			defer stopSelfService()
		} else if err := disableSelfService(ctx, databaseURL); err != nil {
			return err
		}
		// End access whose last day has passed, queue the reminders that are
		// due, and delete old sign-in events, sessions and sign-in locks: at
		// start, and every five minutes after, so access ends soon after
		// midnight UTC. Reminders need selfservice's mail, configured above.
		housekeep := func() {
			system := change.WithSource(workerCtx, "system")
			if n, err := svc.EndExpiredAccess(system); err != nil {
				log.Printf("ending expired access failed: %v", err)
			} else if n > 0 {
				log.Printf("ended %d expired memberships and role assignments", n)
			}
			if n, err := svc.QueueAccessReminders(system); err != nil {
				log.Printf("queueing access reminders failed: %v", err)
			} else if n > 0 {
				log.Printf("queued %d access reminder emails", n)
			}
			if n, err := svc.PruneSignInHistory(system, cfg.SignInHistoryDays); err != nil {
				log.Printf("deleting old sign-in events failed: %v", err)
			} else if n > 0 {
				log.Printf("deleted %d sign-in events older than %d days", n, cfg.SignInHistoryDays)
			}
			if n, err := svc.PruneExpired(system); err != nil {
				log.Printf("deleting ended sessions and sign-in locks failed: %v", err)
			} else if n > 0 {
				log.Printf("deleted %d sessions and sign-in locks that ended a day ago", n)
			}
		}
		go func() {
			schema := &grantpostgres.Gate{Name: "ending expired access and deleting old rows", Check: svc.Ready}
			for {
				if schema.Open(workerCtx) {
					housekeep()
				}
				select {
				case <-workerCtx.Done():
					return
				case <-time.After(5 * time.Minute):
				}
			}
		}()
		ldapExplorer := func(explorerContext context.Context) (ldapreconcile.ExplorerSnapshot, error) {
			return ldapreconcile.ReadExplorer(explorerContext, ldapConfig)
		}
		accountURL := ""
		if cfg.SelfService != nil {
			accountURL = cfg.SelfService.Site.Origin
		}
		ldapAccount := func(accountContext context.Context, kind, username string) (ldapreconcile.AccountEntry, error) {
			return ldapreconcile.ReadAccount(accountContext, ldapConfig, kind, username)
		}
		uiHandler, err := httpui.New(svc, httpui.Config{SecureCookies: cfg.Management.SecureCookies, LDAPExplorer: ldapExplorer, LDAPAccount: ldapAccount,
			SignInMethod: signInConfig.Method, ProviderName: signInConfig.OIDC.ProviderName, AccountURL: accountURL,
			PeopleBaseDN: cfg.LDAP.UsersBaseDN, ServiceAccountsBaseDN: cfg.LDAP.ServiceAccountsBaseDN, TrustedProxies: cfg.Management.TrustedProxies})
		if err != nil {
			return err
		}
		provider := signInConfig.Method
		if provider == "" {
			provider = "administrator-only"
		}
		log.Printf("Grant management sign-in: %s", provider)
		root.Handle("/", uiHandler)
		go func() {
			log.Printf("Grant authenticated API listening on %s", site.URL())
			errCh <- site.Serve(server, listener)
		}()
		var serveErr error
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			serveErr = server.Shutdown(shutdownCtx)
			cancel()
		case listenErr := <-errCh:
			if !errors.Is(listenErr, http.ErrServerClosed) {
				serveErr = listenErr
			}
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if server.Shutdown(shutdownCtx) != nil {
				server.Close()
			}
			cancel()
		}
		stopWorker()
		select {
		case <-workerDone:
		case <-time.After(5 * time.Second):
			log.Printf("LDAP reconciliation did not stop within the shutdown grace period")
		}
		return serveErr
	case "ldap":
		ctx = change.WithCredential(change.WithSource(ctx, "cli"), "cli", "")
		return ldapCommand(ctx, databaseURL, cfg, args)
	default:
		return errors.New(usage)
	}
}

const ldapUsage = `usage: grant ldap plan    show what the next LDAP sync would change`

const usersUsage = `usage: grant users pseudonymise <username>
                                   replace a retired person's names, in Grant and its history, with a pseudonym`

const credentialsUsage = `usage: grant credentials unlink-oidc <username>
                                   remove the person's single sign-on link
       grant credentials allow-oidc-link <username>
                                   let single sign-on link to a person who administers something, within the hour`

const adminUsage = `usage: grant admin create-token [--name NAME] [--comment TEXT]
                                   make administrator's 24-hour API token; refused while one is valid
       grant admin revoke-token    end its API token now`

// adminCommand manages the break-glass administrator's own credentials. A
// token is never replaced implicitly: create-token refuses while one is
// valid, so a new one always follows a deliberate revoke-token.
func adminCommand(ctx context.Context, databaseURL string, args []string) error {
	if len(args) == 0 || (args[0] != "create-token" && args[0] != "revoke-token") {
		return errors.New(adminUsage)
	}
	name, comment := "commissioning", ""
	if args[0] == "create-token" {
		flags := flag.NewFlagSet("grant admin create-token", flag.ContinueOnError)
		flags.SetOutput(os.Stderr)
		flags.StringVar(&name, "name", name, "short token name")
		flags.StringVar(&comment, "comment", comment, "optional reminder")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return errors.New(adminUsage)
		}
	} else if len(args) != 1 {
		return errors.New(adminUsage)
	}
	if err := grantpostgres.CheckSchema(ctx, databaseURL); err != nil {
		return err
	}
	svc, err := application.New(ctx, databaseURL, change.PostgresRecorder{})
	if err != nil {
		return err
	}
	defer svc.Close()
	switch args[0] {
	case "create-token":
		issued, err := svc.CreateAdministratorToken(ctx, name, comment)
		if err != nil {
			return err
		}
		log.Printf("API token %s for administrator is valid until %s; it is shown only now", issued.Hint, issued.ExpiresAt.UTC().Format(time.RFC3339))
		fmt.Printf("GRANT_API_TOKEN=%s\n", issued.Token)
		return nil
	case "revoke-token":
		revoked, err := svc.RevokeAdministratorToken(ctx)
		if err != nil {
			return err
		}
		if revoked {
			log.Printf("administrator's API token was revoked")
		} else {
			log.Printf("administrator had no valid API token")
		}
		return nil
	}
	return errors.New(adminUsage)
}

func ldapCommand(ctx context.Context, databaseURL string, cfg *config.Config, args []string) error {
	if len(args) != 1 || args[0] != "plan" {
		return errors.New(ldapUsage)
	}
	if err := grantpostgres.CheckSchema(ctx, databaseURL); err != nil {
		return err
	}
	svc, err := application.New(ctx, databaseURL, change.PostgresRecorder{})
	if err != nil {
		return err
	}
	defer svc.Close()
	if err := configurePOSIX(svc, cfg); err != nil {
		return err
	}
	result, err := ldapreconcile.PlanOnce(ctx, svc, cfg.LDAP)
	if err != nil {
		return err
	}
	if result.Waiting {
		fmt.Printf("Grant has not started syncing: it found %d user and %d group entries it didn't create.\n"+
			"Sync writes nothing until a root owner agrees, under System → Directory sync, to delete them:\n",
			result.ObservedUsers, result.ObservedGroups)
	} else {
		fmt.Printf("LDAP sync plan: %d changes, %d problems\n", len(result.Planned), len(result.Errors))
	}
	for _, line := range result.Planned {
		fmt.Println("  " + line)
	}
	for _, line := range result.Errors {
		fmt.Println("  problem: " + line)
	}
	return nil
}

// configureServicePasswords sets the key that encrypts service-account
// passwords. Grant never makes one itself: a new key would make every kept
// password unreadable.
func configureServicePasswords(svc *application.Service, key *passwordkey.Key) {
	if key == nil {
		log.Printf("WARNING: service_account_encryption_key is unset; Grant can't make, show, or write service-account passwords")
		return
	}
	svc.ConfigureServicePasswords(key)
	log.Printf("service-account passwords enabled (key %s)", key.ID())
}

func unlinkOIDC(ctx context.Context, databaseURL, username string) error {
	if err := grantpostgres.CheckSchema(ctx, databaseURL); err != nil {
		return err
	}
	svc, err := application.New(ctx, databaseURL, change.PostgresRecorder{})
	if err != nil {
		return err
	}
	defer svc.Close()
	if err := svc.UnlinkOIDC(ctx, username); err != nil {
		return err
	}
	log.Printf("OIDC identity for %s was unlinked; existing OIDC browser sessions were revoked", username)
	return nil
}

func pseudonymise(ctx context.Context, databaseURL, username string) error {
	if err := grantpostgres.CheckSchema(ctx, databaseURL); err != nil {
		return err
	}
	svc, err := application.New(ctx, databaseURL, change.PostgresRecorder{})
	if err != nil {
		return err
	}
	defer svc.Close()
	pseudonym, err := svc.PseudonymiseRetiredPerson(ctx, username)
	if err != nil {
		return err
	}
	log.Printf("%s is now %s, in Grant and its history; the username %s is free", username, pseudonym, username)
	return nil
}

func allowOIDCLink(ctx context.Context, databaseURL, username string) error {
	if err := grantpostgres.CheckSchema(ctx, databaseURL); err != nil {
		return err
	}
	svc, err := application.New(ctx, databaseURL, change.PostgresRecorder{})
	if err != nil {
		return err
	}
	defer svc.Close()
	until, err := svc.AllowOIDCLink(ctx, username)
	if err != nil {
		return err
	}
	log.Printf("%s's next single sign-on links to them if it comes before %s", username, until.UTC().Format(time.RFC3339))
	return nil
}

func configurePOSIX(svc *application.Service, cfg *config.Config) error {
	posixRange := application.POSIXIDRange{Minimum: application.DefaultPOSIXIDMinimum, Maximum: application.DefaultPOSIXIDMaximum}
	if cfg.POSIXIDMin != 0 {
		posixRange.Minimum = cfg.POSIXIDMin
	}
	if cfg.POSIXIDMax != 0 {
		posixRange.Maximum = cfg.POSIXIDMax
	}
	if err := svc.SetPOSIXIDRange(posixRange); err != nil {
		return fmt.Errorf("posix_ids: %w", err)
	}
	defaults := application.DefaultPOSIXDefaults()
	for _, v := range []struct {
		to    *string
		value string
	}{{&defaults.HomeBase, cfg.HomeBase}, {&defaults.Shell, cfg.Shell}, {&defaults.ServiceShell, cfg.ServiceShell}} {
		if v.value != "" {
			*v.to = v.value
		}
	}
	if err := svc.SetPOSIXDefaults(defaults); err != nil {
		return fmt.Errorf("posix_defaults.%w", err)
	}
	svc.SetReservedUsernames(cfg.ReservedUsernames)
	return nil
}

func builtinPasswordPolicy(m config.Management) (application.BuiltinPasswordPolicy, error) {
	minimumLength := application.DefaultBuiltinPasswordMinimumLength
	if m.AdminPasswordMinLength != 0 {
		minimumLength = m.AdminPasswordMinLength
	}
	policy, err := application.NewBuiltinPasswordPolicy(minimumLength, m.AdminPasswordBlocklist)
	if err != nil {
		return application.BuiltinPasswordPolicy{}, fmt.Errorf("management_ui.admin_password_min_length: %w", err)
	}
	return policy, nil
}
