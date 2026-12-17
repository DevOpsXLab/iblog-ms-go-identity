// Command worker runs identity's background work: the outbox relay, Kafka
// consumers (purge command, purge saga acks, sanctions, deleted posts) and
// the overdue-saga report.
package main

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/iBlog/iblog-ms-go-identity/internal/app"
	"github.com/iBlog/iblog-ms-go-identity/internal/app/runx"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/kafkax"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/outbox"
	"github.com/iBlog/iblog-ms-go-identity/internal/interfaces/consumers"
)

func main() {
	ctx, stop := runx.SignalContext()
	defer stop()
	a, err := app.New(ctx)
	if err != nil {
		runx.Fatal("identity worker", err)
	}
	defer a.Close()

	producer, err := kafkax.NewProducer(a.Cfg.KafkaBrokers, "identity-relay")
	if err != nil {
		runx.Fatal("identity worker", err)
	}
	defer producer.Close()

	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return (&outbox.Relay{Pool: a.Pool, Producer: producer, Log: a.Log}).Run(ctx) })
	g.Go(func() error {
		return (&kafkax.Consumer{
			Brokers: a.Cfg.KafkaBrokers, Group: "identity", Topics: consumers.Topics,
			Handler: consumers.Handlers{App: a.Svc}.Handle, Log: a.Log,
		}).Run(ctx)
	})
	g.Go(func() error {
		return runx.Every(ctx, a.Log, "publish access policies", 30*time.Second, a.Svc.PublishPolicies)
	})
	g.Go(func() error { return runx.Every(ctx, a.Log, "stuck purge report", time.Hour, a.Svc.ReportStuckPurges) })
	if err := g.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		runx.Fatal("identity worker", err)
	}
}
