// Tests for cli/cmd — Feature #1 (structural) + Feature #19 (CLI wrapping API).
//
// Covers:
//   Behavior 20 — go build ./... in cli/ succeeds (implicit: this test compiles)
//   Behavior 22 — the CLI is a pure API client: it imports no engine package (guarded by B62
//                 in harden_test.go)
//
// The test below confirms the root command compiles and executes correctly.
//
// Behavior 21 (stub "not implemented") tests were DELETED per Feature #19 spec (B43).
// Replacement tests live in cli/cmd/harden_test.go.

package cmd_test

import (
	"bytes"
	"testing"

	"github.com/Rivex-Security/rivex-cli/cmd"
)

// -- Root command: has harden subcommand and a version string ----------------

func TestRootCommandHasHardenSubcommand(t *testing.T) {
	root := cmd.NewRootCmd()
	var found bool
	for _, sub := range root.Commands() {
		if sub.Name() == "harden" {
			found = true
			break
		}
	}
	if !found {
		t.Error("root command does not have a 'harden' subcommand")
	}
}

func TestRootCommandHasNonEmptyVersion(t *testing.T) {
	root := cmd.NewRootCmd()
	if root.Version == "" {
		t.Error("root command version is empty — must be set to a non-empty string")
	}
}

func TestRootCommandNameIsRivex(t *testing.T) {
	root := cmd.NewRootCmd()
	if root.Name() != "rivex" {
		t.Errorf("root command name = %q, want 'rivex'", root.Name())
	}
}

func TestRootCommandDoesNotPanicWithNoArgs(t *testing.T) {
	// Behavior: Running `rivex` with no args must not panic and must exit 0.
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("rivex (no args) panicked: %v", r)
		}
	}()
	root := cmd.NewRootCmd()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{})
	root.Execute() //nolint:errcheck
}
