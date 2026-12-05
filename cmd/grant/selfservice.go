package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"grant/internal/accounthttp"
	"grant/internal/accountmail"
	"grant/internal/accounts"
	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/config"
	"grant/internal/ldapreconcile"
	"grant/internal/signin"
)

// startSelfService runs the public selfservice pages on their own listener
// inside this process. The pages reach only the selfservice commands, which
// use their own small database pool so public traffic cannot take management's
// connections. Listener errors go to errCh. stop shuts everything down.
func startSelfService(ctx context.Context, databaseURL string, settings *config.SelfService, verifier accounts.PasswordVerifier,
	writer *ldapreconcile.NativePersonPasswordWriter, management *application.Service, errCh chan<- error) (stop func(), err error) {
	c := settings.Site
	var cleanup []func()
	stop = func() {
		for i := len(cleanup) - 1; i >= 0; i-- {
			cleanup[i]()
		}
	}
	defer func() {
		if err != nil {
			stop()
		}
	}()
	pool, err := accounts.NewPool(ctx, databaseURL, c.DatabaseConnections)
	if err != nil {
		return stop, err
	}
	cleanup = append(cleanup, pool.Close)
	service, err := accounts.New(ctx, pool, c, verifier, change.PostgresRecorder{})
	if err != nil {
		return stop, err
	}
	if settings.SignIn.Method == signin.MethodOIDC {
		service.ConfigureOIDC(selfServiceOIDC{signin.StartOIDCProvider(ctx, "selfservice_ui", settings.SignIn.OIDC)})
	}
	if err = service.ConfigurePassword(writer); err != nil {
		return stop, err
	}
	if err = service.ConfigureEnrollment(writer); err != nil {
		return stop, err
	}
	// Mail and recovery workers each get one reserved connection, so polling
	// never competes with page requests or management.
	worker := func(name string, run func(context.Context)) {
		workerCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); run(workerCtx) }()
		cleanup = append(cleanup, func() { cancel(); <-done })
		log.Printf("selfservice %s worker started", name)
	}
	store, err := accountmail.NewStore(pool, c.Origin)
	if err != nil {
		return stop, err
	}
	if err = service.ConfigureVerification(store); err != nil {
		return stop, err
	}
	management.ConfigurePersonVerification(service)
	management.ConfigurePersonOnboarding(service)
	management.ConfigureAccessNotices(service)
	// Services and requests from My account follow management's rules but
	// run on the selfservice pool and its timeouts. WithPool copies
	// management, so it comes after everything management is given.
	service.ConfigureCatalog(catalog{management.WithPool(pool)})
	mailPool, err := accounts.NewPool(ctx, databaseURL, 1)
	if err != nil {
		return stop, err
	}
	cleanup = append(cleanup, mailPool.Close)
	mailStore, err := accountmail.NewStore(mailPool, c.Origin)
	if err != nil {
		return stop, err
	}
	worker("mail", func(ctx context.Context) { mailStore.Run(ctx, settings.Mail) })
	if err = service.ConfigureRecovery(writer); err != nil {
		return stop, err
	}
	recoveryPool, err := accounts.NewPool(ctx, databaseURL, 1)
	if err != nil {
		return stop, err
	}
	cleanup = append(cleanup, recoveryPool.Close)
	worker("recovery", service.RecoveryWorker(recoveryPool).RunRecovery)

	server := accounthttp.Server(c.Listen.Address, accounthttp.New(c, service))
	if err = c.Listen.Configure(server); err != nil {
		return stop, err
	}
	listener, err := accounthttp.Listen(c.Listen.Address, c.MaxConnections)
	if err != nil {
		return stop, err
	}
	go func() {
		if err := c.Listen.Serve(server, listener); !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	cleanup = append(cleanup, func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			server.Close()
		}
	})
	log.Printf("selfservice listening on %s for %s", c.Listen.URL(), c.Origin)
	return stop, nil
}

// selfServiceOIDC hands selfservice the provider's answer in its own type.
type selfServiceOIDC struct{ *signin.OIDCProvider }

func (o selfServiceOIDC) AuthorizationURL(state, nonce, codeChallenge string) (string, error) {
	return o.OIDCProvider.AuthorizationURL(state, nonce, codeChallenge, false)
}

func (o selfServiceOIDC) ExchangeAndVerify(ctx context.Context, code, verifier, nonce string, startedAt time.Time) (accounts.OIDCIdentity, error) {
	identity, err := o.OIDCProvider.ExchangeAndVerify(ctx, code, verifier, nonce, startedAt, false)
	return accounts.OIDCIdentity{Issuer: identity.Issuer, Subject: identity.Subject, Username: identity.Username}, err
}

// disableSelfService runs when grant.yaml has no selfservice_ui, so turning
// selfservice on later revives no session, link or mail from before.
func disableSelfService(ctx context.Context, databaseURL string) error {
	pool, err := accounts.NewPool(ctx, databaseURL, 1)
	if err != nil {
		return err
	}
	defer pool.Close()
	return accounts.Disable(ctx, pool, change.PostgresRecorder{})
}
