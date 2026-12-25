// Command busybody-agent runs the Busybody honeypot agent.
package main

import (
	"os"

	"github.com/busybody-dev/agent/internal/command"
)

// version is set by the pipeline when it builds a release.
var version = "dev"

// exit is replaced in tests.
var exit = os.Exit

func main() { exit(command.Run(os.Args[1:], os.Environ(), version, os.Stderr)) }
