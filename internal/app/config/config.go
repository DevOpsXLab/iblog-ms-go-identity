// Package config loads a service's settings from the environment and fails
// fast on anything missing.
package config

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/caarlos0/env/v11"
)

// Base is embedded by every service's config.
type Base struct {
	Service      string   `env:"SERVICE_NAME,required"`
	GRPCAddr     string   `env:"GRPC_ADDR" envDefault:":9090"`
	HTTPAddr     string   `env:"HTTP_ADDR" envDefault:":8080"`
	DBDSN        string   `env:"DB_DSN,required"`
	RedisURL     string   `env:"REDIS_URL,required"`
	KafkaBrokers []string `env:"KAFKA_BROKERS,required" envSeparator:","`
	JWKSURL      string   `env:"JWKS_URL"`
	// Shared secret for service-to-service calls (internal RPCs). Unset:
	// internal RPCs are refused and outgoing calls carry no token.
	InternalToken string `env:"INTERNAL_TOKEN"`
	LogLevel      string `env:"LOG_LEVEL" envDefault:"info"`
}

// Load parses the environment into T.
func Load[T any]() (T, error) {
	var c T
	if err := env.Parse(&c); err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

// Logger returns a JSON logger tagged with the service name.
func (b Base) Logger() *slog.Logger {
	var lvl slog.Level
	_ = lvl.UnmarshalText([]byte(b.LogLevel))
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl})).With("service", b.Service)
}
