// Package app wires identity's adapters to its use cases. The cmd binaries
// call New and run the parts they need.
package app

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"

	"github.com/iBlog/iblog-ms-go-identity/internal/app/config"
	"github.com/iBlog/iblog-ms-go-identity/internal/application"
	"github.com/iBlog/iblog-ms-go-identity/internal/domain/shared/ddd"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/cachex"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/crypto"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/jwtx"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/pgxx"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/postgres"
	identityredis "github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/redis"
)

type Config struct {
	config.Base
	// PKCS#8 PEM Ed25519 private key.
	JWTPrivateKey string        `env:"JWT_PRIVATE_KEY,required"`
	AccessTTL     time.Duration `env:"ACCESS_TTL" envDefault:"10m"`
	// base64 of 32 random bytes; seals TOTP secrets.
	MFAKey string `env:"MFA_KEY,required"`
}

type App struct {
	Cfg    Config
	Log    *slog.Logger
	Pool   *pgxpool.Pool
	Redis  goredis.UniversalClient
	Cache  *cachex.Cache
	Signer *jwtx.Signer
	Svc    *application.Service
}

func New(ctx context.Context) (*App, error) {
	cfg, err := config.Load[Config]()
	if err != nil {
		return nil, err
	}
	log := cfg.Logger()

	key, err := jwtx.ParsePrivateKey([]byte(cfg.JWTPrivateKey))
	if err != nil {
		return nil, fmt.Errorf("JWT_PRIVATE_KEY: %w", err)
	}
	mfaKey, err := base64.StdEncoding.DecodeString(cfg.MFAKey)
	if err != nil {
		return nil, fmt.Errorf("MFA_KEY: %w", err)
	}
	aead, err := crypto.NewAEAD(mfaKey)
	if err != nil {
		return nil, err
	}

	pool, err := pgxx.Open(ctx, cfg.DBDSN)
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}
	ropt, err := goredis.ParseURL(cfg.RedisURL)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("REDIS_URL: %w", err)
	}
	rdb := goredis.NewClient(ropt)
	cache := cachex.New(rdb, cfg.Service)
	signer := jwtx.NewSigner(key, cfg.AccessTTL)

	svc := &application.Service{
		Users:       &postgres.Users{Pool: pool},
		Sessions:    &postgres.Sessions{Pool: pool},
		Purges:      &postgres.Purges{Pool: pool},
		Sanctions:   &postgres.Sanctions{Pool: pool},
		Hasher:      crypto.Argon2{},
		Tokens:      signer,
		MFA:         &crypto.MFA{Pool: pool, AEAD: aead},
		Actions:     &postgres.Tokens{Pool: pool},
		Revocations: identityredis.Revocations{Cache: cache},
		Attempts:    identityredis.Attempts{Cache: cache},
		Access:      &postgres.Access{Pool: pool},
		Policies:    identityredis.PolicyFeed{Cache: cache},
		Cache:       identityredis.UserCache{Cache: cache, Log: log},
		Clock:       ddd.SystemClock{},
		Log:         log,
	}
	return &App{Cfg: cfg, Log: log, Pool: pool, Redis: rdb, Cache: cache, Signer: signer, Svc: svc}, nil
}

func (a *App) Close() {
	_ = a.Redis.Close()
	a.Pool.Close()
}
