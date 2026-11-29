// Command rivex is the Rivex CLI — a REST API wrapper for local and CI use.
package main

import (
	"errors"
	"os"

	"github.com/Rivex-Security/rivex-cli/cmd"
)

func main() {
	cmd.RemoveStaleUpdate()
	root := cmd.NewRootCmd()
	if err := root.Execute(); err != nil {
		var exitErr *cmd.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.Code)
		}
		os.Exit(1)
	}
}
