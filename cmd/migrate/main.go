// Command migrate applies identity's goose migrations to DB_DSN.
// Usage: migrate [up|down|status]  (default up)
package main

import (
	"os"

	"github.com/iBlog/iblog-ms-go-identity/internal/app/runx"
	"github.com/iBlog/iblog-ms-go-identity/migrations"
)

func main() {
	if err := runx.Migrate(migrations.FS, os.Args[1:]); err != nil {
		runx.Fatal("identity migrate", err)
	}
}
