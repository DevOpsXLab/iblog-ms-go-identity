// Package httpapi serves identity's only HTTP route besides health: the JWKS
// the gateway and other services verify access tokens with. Product APIs are
// gRPC; the gateway transcodes them to REST.
package httpapi

import "net/http"

// Register adds GET /.well-known/jwks.json to mux.
func Register(mux *http.ServeMux, jwks []byte) {
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(jwks)
	})
}
