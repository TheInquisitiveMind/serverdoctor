// Command serverdoctor is a read-only Linux diagnostics agent that speaks
// MCP over STDIO (locally or through SSH) and has a CLI for use without AI.
package main

import (
	"os"

	"github.com/TheInquisitiveMind/serverdoctor/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	os.Exit(cli.Main(os.Args[1:], cli.Env{
		Stdin:   os.Stdin,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Version: version,
		Real:    true,
	}))
}
