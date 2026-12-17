// Package runx is the shared process plumbing for service binaries: serving
// gRPC + HTTP with graceful shutdown, health endpoints, periodic jobs and
// goose migrations.
package runx

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx driver for goose
	"github.com/pressly/goose/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// SignalContext is cancelled on SIGINT/SIGTERM.
func SignalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// Fatal prints err and exits 1; for main before a logger exists.
func Fatal(name string, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
	os.Exit(1)
}

// Health serves /healthz (process up) and /readyz (DB reachable), plus any
// extra routes the service registers on mux.
func Health(pool *pgxpool.Pool, extra func(mux *http.ServeMux)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			http.Error(w, "db unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	if extra != nil {
		extra(mux)
	}
	return mux
}

// Serve runs the gRPC server (with the standard health service) and the HTTP
// handler until ctx ends, then drains both.
func Serve(ctx context.Context, log *slog.Logger, grpcAddr string, gs *grpc.Server, httpAddr string, h http.Handler) error {
	healthpb.RegisterHealthServer(gs, health.NewServer())
	hs := &http.Server{Addr: httpAddr, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	errc := make(chan error, 2)
	go func() {
		lis, err := net.Listen("tcp", grpcAddr)
		if err != nil {
			errc <- err
			return
		}
		log.Info("grpc listening", "addr", grpcAddr)
		errc <- gs.Serve(lis)
	}()
	go func() {
		log.Info("http listening", "addr", httpAddr)
		if err := hs.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			errc <- err
			return
		}
		errc <- nil
	}()
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	gs.GracefulStop()
	_ = hs.Shutdown(sctx)
	return err
}

// Every runs fn now and then every d until ctx ends, logging failures.
func Every(ctx context.Context, log *slog.Logger, name string, d time.Duration, fn func(context.Context) error) error {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		if err := fn(ctx); err != nil && ctx.Err() == nil {
			log.ErrorContext(ctx, name, "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Migrate runs `goose <args[0]>` (default "up") over DB_DSN with the
// service's embedded migrations.
func Migrate(migrations fs.FS, args []string) error {
	dsn := os.Getenv("DB_DSN")
	if dsn == "" {
		return errors.New("DB_DSN is required")
	}
	cmd := "up"
	if len(args) > 0 {
		cmd = args[0]
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	goose.SetBaseFS(migrations)
	goose.SetTableName("migration_version")
	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}
	return goose.RunContext(context.Background(), cmd, db, ".", args[min(1, len(args)):]...)
}
