// Package migrations embeds identity's goose migrations.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
