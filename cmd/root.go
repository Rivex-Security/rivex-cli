// Package cmd implements the Rivex CLI command tree.
package cmd

import (
	"time"

	"github.com/spf13/cobra"
)

// Version is printed by `rivex --version`. Release builds set it with
// -ldflags "-X <module>/cmd.Version=<tag>"; a plain `go build` or `go install` keeps "dev",
// which `rivex update` refuses to replace (Feature #231).
var Version = "dev"

// NewRootCmd returns the root Cobra command for the rivex CLI.
func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:     "rivex",
		Short:   "Rivex — Dockerfile hardening CLI",
		Version: Version,
	}
	root.PersistentFlags().String("api-url", "https://api.rivexsecurity.com", "Base URL of the Rivex API")
	root.PersistentFlags().String("api-key", "", "API key; sent as X-API-Key header when non-empty (default: $RIVEX_API_KEY, unless --token is set)")
	root.PersistentFlags().String("token", "", "JWT token; sent as Authorization: Bearer <token> when non-empty and --api-key is empty")
	root.PersistentFlags().Duration("timeout", 30*time.Second, "request timeout for API calls")
	root.AddCommand(newHardenCmd())
	root.AddCommand(newCICmd())
	root.AddCommand(newUpdateCmd())
	return root
}
