package postgres

import (
	"context"
	"log"
	"time"
)

// Gate pauses a background worker while the database can't be used with
// this release: during an upgrade, an older instance's workers stop at their
// next run once the newer one migrates. It logs once when the worker pauses
// and once when it resumes. One goroutine uses a Gate.
type Gate struct {
	Name   string
	Check  func(context.Context) error
	paused bool
}

// SchemaGate is a Gate that checks conn's schema.
func SchemaGate(name string, conn Queryer) *Gate {
	return &Gate{Name: name, Check: func(ctx context.Context) error { return SchemaCurrent(ctx, conn) }}
}

// Open reports whether the worker may run now.
func (g *Gate) Open(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	err := g.Check(ctx)
	cancel()
	if err != nil && !g.paused {
		log.Printf("%s paused: %v", g.Name, err)
	} else if err == nil && g.paused {
		log.Printf("%s resumed", g.Name)
	}
	g.paused = err != nil
	return err == nil
}
