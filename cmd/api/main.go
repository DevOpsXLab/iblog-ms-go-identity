// Command api serves identity's gRPC API plus JWKS and health over HTTP.
package main

import (
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/accessrules"
	"net/http"

	identityv1 "github.com/iBlog/iblog-ms-go-identity/gen/iblog/identity/v1"
	"github.com/iBlog/iblog-ms-go-identity/internal/app"
	"github.com/iBlog/iblog-ms-go-identity/internal/app/runx"
	"github.com/iBlog/iblog-ms-go-identity/internal/infrastructure/jwtx"
	"github.com/iBlog/iblog-ms-go-identity/internal/interfaces/grpcapi"
	"github.com/iBlog/iblog-ms-go-identity/internal/interfaces/grpcx"
	"github.com/iBlog/iblog-ms-go-identity/internal/interfaces/httpapi"
)

func main() {
	ctx, stop := runx.SignalContext()
	defer stop()
	a, err := app.New(ctx)
	if err != nil {
		runx.Fatal("identity api", err)
	}
	defer a.Close()

	// identity verifies its own tokens with its own key: no JWKS round trip.
	rules := &accessrules.Store{Redis: a.Redis, Log: a.Log}
	go rules.Run(ctx)
	gs := grpcx.NewServer(grpcx.ServerOptions{Policies: rules.Policies, Verifier: jwtx.NewStaticVerifier(a.Signer.PublicKey()), Log: a.Log,
		Internal: []string{identityv1.IdentityService_GetUsers_FullMethodName, identityv1.AccessService_GetAccessRules_FullMethodName}, InternalToken: a.Cfg.InternalToken})
	identityv1.RegisterIdentityServiceServer(gs, &grpcapi.Server{App: a.Svc, Cache: a.Cache})
	identityv1.RegisterAccessServiceServer(gs, &grpcapi.AccessServer{App: a.Svc})

	h := runx.Health(a.Pool, func(mux *http.ServeMux) { httpapi.Register(mux, a.Signer.JWKS()) })
	if err := runx.Serve(ctx, a.Log, a.Cfg.GRPCAddr, gs, a.Cfg.HTTPAddr, h); err != nil {
		runx.Fatal("identity api", err)
	}
}
