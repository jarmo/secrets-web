// Package assets embeds the public web resources in the executable.
package assets

import "embed"

//go:embed css img js favicon.png manifest.json
var Files embed.FS
