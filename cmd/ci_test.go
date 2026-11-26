// Tests for cli/cmd/ci.go — Feature #22: Multi-platform CI support.
//
// Tests use NewRootCmd() with captured stdout/stderr buffers, following
// the same pattern as harden_test.go. All stdout/stderr capture uses
// cmd.SetOut / cmd.SetErr on a fresh root command.
//
// exitCode() and findSubCommand() are defined in harden_test.go in this
// package — they are shared across test files and must NOT be redeclared here.
//
// All tests fail pre-implementation because:
//   - "ci" is not registered as a subcommand in NewRootCmd() → B1, B2, B3, etc.
//   - Calling runCI() with any args returns Cobra's "unknown command" error
//   - os.ReadFile("ci.go") in TestB24 fails with "no such file or directory"
//
// That IS the expected TDD state: compile succeeds, tests fail at runtime.

package cmd_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rivex-Security/rivex-cli/cmd"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// runCI executes `rivex ci [args...]` and returns stdout, stderr, and error.
func runCI(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	root := cmd.NewRootCmd()
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetArgs(append([]string{"ci"}, args...))
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

// ---------------------------------------------------------------------------
// B1–B3: Command registration and SilenceUsage
// ---------------------------------------------------------------------------

// TestB1_CI_SubcommandRegistered: root.Commands() must include a command named "ci".
func TestB1_CI_SubcommandRegistered(t *testing.T) {
	root := cmd.NewRootCmd()
	var found bool
	for _, sub := range root.Commands() {
		if sub.Name() == "ci" {
			found = true
			break
		}
	}
	if !found {
		t.Error("root command does not have a 'ci' subcommand")
	}
}

// TestB2_CI_HasInitSubcommand: the "ci" command must have exactly one subcommand named "init".
func TestB2_CI_HasInitSubcommand(t *testing.T) {
	root := cmd.NewRootCmd()
	ci := findSubCommand(t, root, "ci")
	var found bool
	for _, sub := range ci.Commands() {
		if sub.Name() == "init" {
			found = true
			break
		}
	}
	if !found {
		t.Error("ci command does not have an 'init' subcommand")
	}
}

// TestB3_CI_SilenceUsage: the "ci" parent command must have SilenceUsage: true.
func TestB3_CI_SilenceUsage(t *testing.T) {
	root := cmd.NewRootCmd()
	ci := findSubCommand(t, root, "ci")
	if !ci.SilenceUsage {
		t.Error("ci command: SilenceUsage must be true — runtime errors must not dump usage text")
	}
}

// TestB3_CIInit_SilenceUsage: "ci init" must have SilenceUsage: true.
func TestB3_CIInit_SilenceUsage(t *testing.T) {
	root := cmd.NewRootCmd()
	ci := findSubCommand(t, root, "ci")
	ciInit := findSubCommand(t, ci, "init")
	if !ciInit.SilenceUsage {
		t.Error("ci init command: SilenceUsage must be true — runtime errors must not dump usage text")
	}
}

// TestB3_InvalidInvocation_NoUsageOnStderr: an invalid invocation must NOT print usage text.
func TestB3_InvalidInvocation_NoUsageOnStderr(t *testing.T) {
	_, stderr, err := runCI(t, "init", "--platform", "bogus")
	// Pre-implementation this fails because exitCode is -1 (unknown command), not 1.
	if exitCode(err) != 1 {
		t.Errorf("want exit code 1, got %d; stderr: %s", exitCode(err), stderr)
	}
	// Post-implementation: usage text must not appear in stderr.
	if strings.Contains(stderr, "Usage:") {
		t.Errorf("stderr must not contain Usage: text when SilenceUsage is true, got:\n%s", stderr)
	}
}

// ---------------------------------------------------------------------------
// B4–B7: Flag surface
// ---------------------------------------------------------------------------

// TestB4_CIInit_PlatformFlag_DefaultEmpty: --platform string flag with default "".
func TestB4_CIInit_PlatformFlag_DefaultEmpty(t *testing.T) {
	root := cmd.NewRootCmd()
	ci := findSubCommand(t, root, "ci")
	ciInit := findSubCommand(t, ci, "init")
	f := ciInit.Flags().Lookup("platform")
	if f == nil {
		t.Fatal("--platform flag not registered on ci init sub-command")
	}
	if f.DefValue != "" {
		t.Errorf("--platform default = %q, want empty string", f.DefValue)
	}
}

// TestB5_CIInit_OutputFlag_DefaultEmpty: --output string flag with default "".
func TestB5_CIInit_OutputFlag_DefaultEmpty(t *testing.T) {
	root := cmd.NewRootCmd()
	ci := findSubCommand(t, root, "ci")
	ciInit := findSubCommand(t, ci, "init")
	f := ciInit.Flags().Lookup("output")
	if f == nil {
		t.Fatal("--output flag not registered on ci init sub-command")
	}
	if f.DefValue != "" {
		t.Errorf("--output default = %q, want empty string", f.DefValue)
	}
}

// TestB5_CIInit_OutputFlag_ShorthandO: --output must have -o shorthand.
func TestB5_CIInit_OutputFlag_ShorthandO(t *testing.T) {
	root := cmd.NewRootCmd()
	ci := findSubCommand(t, root, "ci")
	ciInit := findSubCommand(t, ci, "init")
	f := ciInit.Flags().ShorthandLookup("o")
	if f == nil {
		t.Fatal("--output / -o shorthand not registered on ci init sub-command")
	}
}

// TestB6_CIInit_Platform_NoShorthand: --platform must NOT have a shorthand.
func TestB6_CIInit_Platform_NoShorthand(t *testing.T) {
	root := cmd.NewRootCmd()
	ci := findSubCommand(t, root, "ci")
	ciInit := findSubCommand(t, ci, "init")
	f := ciInit.Flags().Lookup("platform")
	if f == nil {
		t.Fatal("--platform flag not registered on ci init sub-command")
	}
	if f.Shorthand != "" {
		t.Errorf("--platform must have no shorthand, got %q", f.Shorthand)
	}
}

// TestB7_CIInit_InheritsRootPersistentFlags: ci init must inherit --api-url, --api-key, --token.
func TestB7_CIInit_InheritsRootPersistentFlags(t *testing.T) {
	root := cmd.NewRootCmd()
	ci := findSubCommand(t, root, "ci")
	ciInit := findSubCommand(t, ci, "init")
	for _, flagName := range []string{"api-url", "api-key", "token"} {
		f := ciInit.InheritedFlags().Lookup(flagName)
		if f == nil {
			t.Errorf("ci init must inherit root persistent flag --%s", flagName)
		}
	}
}

// ---------------------------------------------------------------------------
// B8–B10: Validation (validate-before-side-effects)
// ---------------------------------------------------------------------------

// TestB8_CIInit_InvalidPlatform_ExitsOne: unknown platform → exit 1 + valid-platforms in stderr.
func TestB8_CIInit_InvalidPlatform_ExitsOne(t *testing.T) {
	for _, platform := range []string{"github", "circleci", "travis", "unknown", "AWS", "docker"} {
		t.Run(platform, func(t *testing.T) {
			_, stderr, err := runCI(t, "init", "--platform", platform)
			if exitCode(err) != 1 {
				t.Errorf("--platform %q: want exit code 1, got %d", platform, exitCode(err))
			}
			if !strings.Contains(stderr, "valid platforms: azure, bitbucket, gitlab, jenkins") {
				t.Errorf("--platform %q: stderr must contain valid-platforms list, got:\n%s", platform, stderr)
			}
		})
	}
}

// TestB9_CIInit_InvalidPlatform_NoOutputFileCreated: validate before side-effects —
// output file must NOT be created when --platform is invalid.
func TestB9_CIInit_InvalidPlatform_NoOutputFileCreated(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "snippet.yaml")
	_, _, err := runCI(t, "init", "--platform", "bogus", "--output", outPath)
	if exitCode(err) != 1 {
		t.Errorf("want exit code 1, got %d", exitCode(err))
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Error("output file must NOT be created when --platform is invalid (validate-before-side-effects)")
	}
}

// TestB10_CIInit_EmptyPlatform_ErrorMsgContainsValidPlatforms: --platform not provided (default "")
// takes the same invalid-platform path as a wrong value.
func TestB10_CIInit_EmptyPlatform_ErrorMsgContainsValidPlatforms(t *testing.T) {
	_, stderr, err := runCI(t, "init")
	if exitCode(err) != 1 {
		t.Errorf("want exit code 1, got %d", exitCode(err))
	}
	if !strings.Contains(stderr, "valid platforms: azure, bitbucket, gitlab, jenkins") {
		t.Errorf("stderr must contain valid-platforms list when --platform is empty, got:\n%s", stderr)
	}
}

// ---------------------------------------------------------------------------
// B11–B16: Happy paths — stdout
// ---------------------------------------------------------------------------

// TestB11_CIInit_Gitlab_StdoutContainsSnippetSubstrings: all [TEST-GL-*] assertions.
func TestB11_CIInit_Gitlab_StdoutContainsSnippetSubstrings(t *testing.T) {
	stdout, stderr, err := runCI(t, "init", "--platform", "gitlab")
	if exitCode(err) != 0 {
		t.Fatalf("want exit 0, got exit %d; stderr: %s", exitCode(err), stderr)
	}
	checks := []struct {
		tag  string
		want string
	}{
		{"GL-1", "rivex-harden:"},
		{"GL-2", "image: alpine:3.20"},
		{"GL-3", "wget -q https://github.com/Rivex-Security/rivex-cli/releases/latest/download/rivex_linux_amd64 https://github.com/Rivex-Security/rivex-cli/releases/latest/download/checksums.txt"},
		{"GL-3b", `grep ' rivex_linux_amd64$' checksums.txt | sha256sum -c -`},
		{"GL-4", "./rivex harden Dockerfile -o Dockerfile.hardened"},
		{"GL-5", "RIVEX_API_KEY"},
		{"GL-6", "https://api.rivexsecurity.com"},
	}
	for _, c := range checks {
		if !strings.Contains(stdout, c.want) {
			t.Errorf("[TEST-%s] stdout does not contain %q", c.tag, c.want)
		}
	}
}

// TestB12_CIInit_Jenkins_StdoutContainsSnippetSubstrings: all [TEST-JK-*] assertions.
func TestB12_CIInit_Jenkins_StdoutContainsSnippetSubstrings(t *testing.T) {
	stdout, stderr, err := runCI(t, "init", "--platform", "jenkins")
	if exitCode(err) != 0 {
		t.Fatalf("want exit 0, got exit %d; stderr: %s", exitCode(err), stderr)
	}
	checks := []struct {
		tag  string
		want string
	}{
		{"JK-1", "stage('Rivex Harden')"},
		{"JK-2", "withCredentials"},
		{"JK-3", "credentialsId: 'rivex-api-key'"},
		{"JK-4", "wget -q https://github.com/Rivex-Security/rivex-cli/releases/latest/download/rivex_linux_amd64 https://github.com/Rivex-Security/rivex-cli/releases/latest/download/checksums.txt"},
		{"JK-4b", `grep ' rivex_linux_amd64$' checksums.txt | sha256sum -c -`},
		{"JK-5", "./rivex harden Dockerfile -o Dockerfile.hardened"},
		{"JK-6", "https://api.rivexsecurity.com"},
	}
	for _, c := range checks {
		if !strings.Contains(stdout, c.want) {
			t.Errorf("[TEST-%s] stdout does not contain %q", c.tag, c.want)
		}
	}
}

// TestB13_CIInit_Azure_StdoutContainsSnippetSubstrings: all [TEST-AZ-*] assertions.
func TestB13_CIInit_Azure_StdoutContainsSnippetSubstrings(t *testing.T) {
	stdout, stderr, err := runCI(t, "init", "--platform", "azure")
	if exitCode(err) != 0 {
		t.Fatalf("want exit 0, got exit %d; stderr: %s", exitCode(err), stderr)
	}
	checks := []struct {
		tag  string
		want string
	}{
		{"AZ-1", "- script: |"},
		{"AZ-2", "chmod +x rivex_linux_amd64 && mv rivex_linux_amd64 rivex"},
		{"AZ-3", "wget -q https://github.com/Rivex-Security/rivex-cli/releases/latest/download/rivex_linux_amd64 https://github.com/Rivex-Security/rivex-cli/releases/latest/download/checksums.txt"},
		{"AZ-3b", `grep ' rivex_linux_amd64$' checksums.txt | sha256sum -c -`},
		{"AZ-4", "./rivex harden Dockerfile -o Dockerfile.hardened"},
		{"AZ-5", "$(RIVEX_API_KEY)"},
		{"AZ-6", "https://api.rivexsecurity.com"},
	}
	for _, c := range checks {
		if !strings.Contains(stdout, c.want) {
			t.Errorf("[TEST-%s] stdout does not contain %q", c.tag, c.want)
		}
	}
}

// TestB14_CIInit_Bitbucket_StdoutContainsSnippetSubstrings: all [TEST-BB-*] assertions.
func TestB14_CIInit_Bitbucket_StdoutContainsSnippetSubstrings(t *testing.T) {
	stdout, stderr, err := runCI(t, "init", "--platform", "bitbucket")
	if exitCode(err) != 0 {
		t.Fatalf("want exit 0, got exit %d; stderr: %s", exitCode(err), stderr)
	}
	checks := []struct {
		tag  string
		want string
	}{
		{"BB-1", "pipelines:"},
		{"BB-2", "image: alpine:3.20"},
		{"BB-3", "wget -q https://github.com/Rivex-Security/rivex-cli/releases/latest/download/rivex_linux_amd64 https://github.com/Rivex-Security/rivex-cli/releases/latest/download/checksums.txt"},
		{"BB-3b", `grep ' rivex_linux_amd64$' checksums.txt | sha256sum -c -`},
		{"BB-4", "./rivex harden Dockerfile -o Dockerfile.hardened"},
		{"BB-5", "RIVEX_API_KEY"},
		{"BB-6", "https://api.rivexsecurity.com"},
	}
	for _, c := range checks {
		if !strings.Contains(stdout, c.want) {
			t.Errorf("[TEST-%s] stdout does not contain %q", c.tag, c.want)
		}
	}
}

// TestB15_CIInit_SnippetWrittenViaFprint: output must end with exactly one \n (fmt.Fprint, not Fprintln).
func TestB15_CIInit_SnippetWrittenViaFprint(t *testing.T) {
	for _, platform := range []string{"gitlab", "jenkins", "azure", "bitbucket"} {
		t.Run(platform, func(t *testing.T) {
			stdout, _, err := runCI(t, "init", "--platform", platform)
			if exitCode(err) != 0 {
				t.Fatalf("want exit 0, got %d", exitCode(err))
			}
			if !strings.HasSuffix(stdout, "\n") {
				t.Errorf("platform %q: stdout must end with \\n", platform)
			}
			// fmt.Fprintln would add an extra \n after the const's own trailing \n
			if strings.HasSuffix(stdout, "\n\n") {
				t.Errorf("platform %q: stdout ends with \\n\\n — use fmt.Fprint (not Fprintln); trailing \\n is in the const", platform)
			}
		})
	}
}

// TestB16_CIInit_SuccessStderrEmpty: stderr must be empty on any successful invocation.
func TestB16_CIInit_SuccessStderrEmpty(t *testing.T) {
	for _, platform := range []string{"gitlab", "jenkins", "azure", "bitbucket"} {
		t.Run(platform, func(t *testing.T) {
			_, stderr, err := runCI(t, "init", "--platform", platform)
			if exitCode(err) != 0 {
				t.Fatalf("want exit 0, got %d", exitCode(err))
			}
			if stderr != "" {
				t.Errorf("platform %q: stderr must be empty on success, got:\n%s", platform, stderr)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// B17–B20: Happy paths — file output
// ---------------------------------------------------------------------------

// TestB17_CIInit_Gitlab_OutputFile: --output writes snippet to file, stdout is empty.
func TestB17_CIInit_Gitlab_OutputFile(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "gitlab-ci.yml")
	stdout, stderr, err := runCI(t, "init", "--platform", "gitlab", "--output", outPath)
	if exitCode(err) != 0 {
		t.Fatalf("want exit 0, got exit %d; stderr: %s", exitCode(err), stderr)
	}
	if stdout != "" {
		t.Errorf("stdout must be empty when --output is used, got: %q", stdout)
	}
	content, readErr := os.ReadFile(outPath)
	if readErr != nil {
		t.Fatalf("output file not created: %v", readErr)
	}
	fileContent := string(content)
	for _, want := range []string{"rivex-harden:", "alpine:3.20", "https://api.rivexsecurity.com"} {
		if !strings.Contains(fileContent, want) {
			t.Errorf("output file does not contain %q", want)
		}
	}
}

// TestB18_CIInit_AllPlatforms_OutputFile: all four platforms write correct snippet to file.
func TestB18_CIInit_AllPlatforms_OutputFile(t *testing.T) {
	cases := []struct {
		platform string
		marker   string
	}{
		{"gitlab", "rivex-harden:"},
		{"jenkins", "stage('Rivex Harden')"},
		{"azure", "displayName: 'Rivex Harden'"},
		{"bitbucket", "pipelines:"},
	}
	for _, c := range cases {
		t.Run(c.platform, func(t *testing.T) {
			outPath := filepath.Join(t.TempDir(), "snippet.txt")
			stdout, stderr, err := runCI(t, "init", "--platform", c.platform, "--output", outPath)
			if exitCode(err) != 0 {
				t.Fatalf("want exit 0, got %d; stderr: %s", exitCode(err), stderr)
			}
			if stdout != "" {
				t.Errorf("stdout must be empty when --output is used, got: %q", stdout)
			}
			data, readErr := os.ReadFile(outPath)
			if readErr != nil {
				t.Fatalf("output file not created: %v", readErr)
			}
			if !strings.Contains(string(data), c.marker) {
				t.Errorf("output file does not contain %q", c.marker)
			}
		})
	}
}

// TestB19_CIInit_OutputShorthand: -o shorthand is equivalent to --output.
func TestB19_CIInit_OutputShorthand(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "jenkins.txt")
	stdout, stderr, err := runCI(t, "init", "--platform", "jenkins", "-o", outPath)
	if exitCode(err) != 0 {
		t.Fatalf("want exit 0, got %d; stderr: %s", exitCode(err), stderr)
	}
	if stdout != "" {
		t.Errorf("stdout must be empty when -o is used, got: %q", stdout)
	}
	data, readErr := os.ReadFile(outPath)
	if readErr != nil {
		t.Fatalf("output file not created: %v", readErr)
	}
	if !strings.Contains(string(data), "stage('Rivex Harden')") {
		t.Error("output file does not contain jenkins snippet marker")
	}
}

// TestB20_CIInit_OutputFile_StdoutEmpty: when --output is set and write succeeds, stdout is empty.
func TestB20_CIInit_OutputFile_StdoutEmpty(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "out.txt")
	stdout, _, err := runCI(t, "init", "--platform", "azure", "--output", outPath)
	if exitCode(err) != 0 {
		t.Fatalf("want exit 0, got %d", exitCode(err))
	}
	if stdout != "" {
		t.Errorf("stdout must be empty when --output is set, got: %q", stdout)
	}
}

// ---------------------------------------------------------------------------
// B21: File-write error
// ---------------------------------------------------------------------------

// TestB21_CIInit_BadOutputPath_ExitsOne: unwritable path → exit 1 + error message on stderr.
func TestB21_CIInit_BadOutputPath_ExitsOne(t *testing.T) {
	// Use a path inside a non-existent subdirectory — os.WriteFile will fail.
	outPath := filepath.Join(t.TempDir(), "nonexistent", "snippet.txt")
	_, stderr, err := runCI(t, "init", "--platform", "gitlab", "--output", outPath)
	if exitCode(err) != 1 {
		t.Errorf("want exit code 1 on write failure, got %d; stderr: %s", exitCode(err), stderr)
	}
	if stderr == "" {
		t.Error("stderr must contain an error message on write failure")
	}
}

// ---------------------------------------------------------------------------
// B22–B23: Stream discipline
// ---------------------------------------------------------------------------

// TestB22_CIInit_SnippetNotInStderr: snippet content must appear on stdout, never on stderr.
func TestB22_CIInit_SnippetNotInStderr(t *testing.T) {
	snippetMarkers := map[string]string{
		"gitlab":    "rivex-harden:",
		"jenkins":   "stage('Rivex Harden')",
		"azure":     "displayName: 'Rivex Harden'",
		"bitbucket": "pipelines:",
	}
	for platform, marker := range snippetMarkers {
		t.Run(platform, func(t *testing.T) {
			stdout, stderr, err := runCI(t, "init", "--platform", platform)
			if exitCode(err) != 0 {
				t.Fatalf("want exit 0, got %d", exitCode(err))
			}
			if strings.Contains(stderr, marker) {
				t.Errorf("snippet marker %q must not appear in stderr — snippets go to stdout only", marker)
			}
			if !strings.Contains(stdout, marker) {
				t.Errorf("snippet marker %q must appear in stdout", marker)
			}
		})
	}
}

// TestB23_CIInit_ErrorNotInStdout: error messages must appear on stderr, never on stdout.
func TestB23_CIInit_ErrorNotInStdout(t *testing.T) {
	stdout, stderr, err := runCI(t, "init", "--platform", "invalid")
	if exitCode(err) != 1 {
		t.Fatalf("want exit 1, got %d", exitCode(err))
	}
	if strings.Contains(stdout, "valid platforms") {
		t.Errorf("error message must not appear in stdout, got stdout: %q", stdout)
	}
	if !strings.Contains(stderr, "valid platforms") {
		t.Errorf("error message must appear in stderr, got stderr: %q", stderr)
	}
}

// ---------------------------------------------------------------------------
// B24: ci.go must NOT import rivex.dev/engine
// ---------------------------------------------------------------------------

// TestB24_CIGo_NoEngineImport: ci.go must not contain the string "rivex.dev/engine".
// Pre-implementation this fails because ci.go does not exist yet.
func TestB24_CIGo_NoEngineImport(t *testing.T) {
	content, err := os.ReadFile("ci.go")
	if err != nil {
		t.Fatalf("cannot read ci.go: %v", err)
	}
	if strings.Contains(string(content), "rivex.dev/engine") {
		t.Error("ci.go must NOT import rivex.dev/engine or its sub-packages")
	}
}

// B25: cli/go.mod has no new require lines — already guarded by TestB41_GoMod_NoNewRequireLines
// in harden_test.go. No duplicate test written here.

// ---------------------------------------------------------------------------
// B26–B28: Help text
// ---------------------------------------------------------------------------

// TestB26_RootHelp_ContainsCI: rivex --help Available Commands section must list "ci".
// We check for the Cobra command-listing format "  ci " (indented, followed by space)
// to avoid false positives from substrings like "specified" in other help text.
func TestB26_RootHelp_ContainsCI(t *testing.T) {
	stdout := &bytes.Buffer{}
	root := cmd.NewRootCmd()
	root.SetOut(stdout)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"--help"})
	root.Execute() //nolint:errcheck
	// Cobra formats available commands as "  <name>  <short>" — look for the indented entry.
	if !strings.Contains(stdout.String(), "  ci ") {
		t.Errorf("rivex --help Available Commands must list 'ci' (as '  ci ...'), got:\n%s", stdout.String())
	}
}

// TestB27_CIHelp_ContainsInit: rivex ci --help must mention "init".
func TestB27_CIHelp_ContainsInit(t *testing.T) {
	stdout := &bytes.Buffer{}
	root := cmd.NewRootCmd()
	root.SetOut(stdout)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"ci", "--help"})
	root.Execute() //nolint:errcheck
	if !strings.Contains(stdout.String(), "init") {
		t.Errorf("rivex ci --help must contain 'init', got:\n%s", stdout.String())
	}
}

// TestB28_CIInitHelp_ContainsFlagNames: rivex ci init --help must mention --platform and --output.
func TestB28_CIInitHelp_ContainsFlagNames(t *testing.T) {
	stdout := &bytes.Buffer{}
	root := cmd.NewRootCmd()
	root.SetOut(stdout)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"ci", "init", "--help"})
	root.Execute() //nolint:errcheck
	helpText := stdout.String()
	for _, flag := range []string{"--platform", "--output"} {
		if !strings.Contains(helpText, flag) {
			t.Errorf("rivex ci init --help must contain %q, got:\n%s", flag, helpText)
		}
	}
}

// ---------------------------------------------------------------------------
// E1–E10: Edge cases
// ---------------------------------------------------------------------------

// TestE1_CIInit_WrongCasePlatform_ExitsOne: platform names are case-sensitive.
func TestE1_CIInit_WrongCasePlatform_ExitsOne(t *testing.T) {
	for _, platform := range []string{"GitLab", "JENKINS", "Azure", "Bitbucket", "AZURE", "GitLab"} {
		t.Run(platform, func(t *testing.T) {
			_, stderr, err := runCI(t, "init", "--platform", platform)
			if exitCode(err) != 1 {
				t.Errorf("--platform %q: want exit 1, got %d", platform, exitCode(err))
			}
			if !strings.Contains(stderr, "valid platforms: azure, bitbucket, gitlab, jenkins") {
				t.Errorf("--platform %q: stderr must contain valid-platforms list, got:\n%s", platform, stderr)
			}
		})
	}
}

// TestE2_CIInit_PlatformWithLeadingSpace_ExitsOne: leading space is not trimmed; fires invalid-platform path.
func TestE2_CIInit_PlatformWithLeadingSpace_ExitsOne(t *testing.T) {
	_, stderr, err := runCI(t, "init", "--platform", " gitlab")
	if exitCode(err) != 1 {
		t.Errorf("want exit 1, got %d", exitCode(err))
	}
	if !strings.Contains(stderr, "valid platforms: azure, bitbucket, gitlab, jenkins") {
		t.Errorf("stderr must contain valid-platforms list, got:\n%s", stderr)
	}
}

// TestE3_CIInit_OutputIsDirectory_ExitsOne: os.WriteFile on a directory path returns an error.
func TestE3_CIInit_OutputIsDirectory_ExitsOne(t *testing.T) {
	dirPath := t.TempDir()
	_, stderr, err := runCI(t, "init", "--platform", "gitlab", "--output", dirPath)
	if exitCode(err) != 1 {
		t.Errorf("want exit 1, got %d; stderr: %s", exitCode(err), stderr)
	}
	if stderr == "" {
		t.Error("stderr must contain an error message when output path is a directory")
	}
}

// TestE4_CIInit_OutputNonExistentDirectory_ExitsOne: parent directory does not exist → exit 1.
func TestE4_CIInit_OutputNonExistentDirectory_ExitsOne(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "nodir", "snippet.yaml")
	_, stderr, err := runCI(t, "init", "--platform", "bitbucket", "--output", outPath)
	if exitCode(err) != 1 {
		t.Errorf("want exit 1, got %d; stderr: %s", exitCode(err), stderr)
	}
	if stderr == "" {
		t.Error("stderr must contain an error message when output directory does not exist")
	}
}

// TestE5_CIInit_FlagOrderDoesNotMatter: --output before --platform is valid (Cobra parses flags independently).
func TestE5_CIInit_FlagOrderDoesNotMatter(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "out.yml")
	stdout, stderr, err := runCI(t, "init", "--output", outPath, "--platform", "gitlab")
	if exitCode(err) != 0 {
		t.Fatalf("want exit 0, got %d; stderr: %s", exitCode(err), stderr)
	}
	if stdout != "" {
		t.Errorf("stdout must be empty when --output is used, got: %q", stdout)
	}
	data, readErr := os.ReadFile(outPath)
	if readErr != nil {
		t.Fatalf("output file not created: %v", readErr)
	}
	if !strings.Contains(string(data), "rivex-harden:") {
		t.Error("output file does not contain gitlab snippet")
	}
}

// E6: --platform gitlab --output /dev/stdout — platform-dependent; skipped per spec (E6).

// TestE7_CI_NoSubcommand_ExitsZero: `rivex ci` with no subcommand must not panic and must exit 0.
func TestE7_CI_NoSubcommand_ExitsZero(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("rivex ci (no subcommand) panicked: %v", r)
		}
	}()
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	root := cmd.NewRootCmd()
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetArgs([]string{"ci"})
	err := root.Execute()
	if err != nil {
		t.Errorf("rivex ci with no subcommand must exit 0, got error: %v", err)
	}
}

// TestE8_CIInit_InvalidPlatform_ExactErrorSubstring: exact substring check for the valid-platforms list.
// "valid platforms: azure, bitbucket, gitlab, jenkins" — alphabetical, comma-space-separated, no trailing comma.
func TestE8_CIInit_InvalidPlatform_ExactErrorSubstring(t *testing.T) {
	_, stderr, err := runCI(t, "init", "--platform", "fakeplatform")
	if exitCode(err) != 1 {
		t.Fatalf("want exit 1, got %d", exitCode(err))
	}
	const want = "valid platforms: azure, bitbucket, gitlab, jenkins"
	if !strings.Contains(stderr, want) {
		t.Errorf("stderr must contain exact substring %q\ngot:\n%s", want, stderr)
	}
}

// TestE9_CIInit_SnippetBytesEndWithSingleNewline: snippet consts end with exactly one \n.
func TestE9_CIInit_SnippetBytesEndWithSingleNewline(t *testing.T) {
	for _, platform := range []string{"gitlab", "jenkins", "azure", "bitbucket"} {
		t.Run(platform, func(t *testing.T) {
			stdout, _, err := runCI(t, "init", "--platform", platform)
			if exitCode(err) != 0 {
				t.Fatalf("want exit 0, got %d", exitCode(err))
			}
			if len(stdout) == 0 {
				t.Fatal("stdout is empty — snippet was not written")
			}
			if !strings.HasSuffix(stdout, "\n") {
				t.Errorf("snippet must end with \\n")
			}
			if strings.HasSuffix(stdout, "\n\n") {
				t.Errorf("snippet must not end with \\n\\n (double newline), platform: %s", platform)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// F64/F187: no `go install` fetch in snippets
// ---------------------------------------------------------------------------

// TestF64_CIInit_NoHijackableFetch: no platform snippet fetches code via `go install`, a git clone or the
// old domain. Each downloads the released binary from the public repo, checks it against the release's
// checksums.txt, then hardens, in that order, with the key from RIVEX_API_KEY.
func TestF64_CIInit_NoHijackableFetch(t *testing.T) {
	download := "wget -q https://github.com/Rivex-Security/rivex-cli/releases/latest/download/rivex_linux_amd64 https://github.com/Rivex-Security/rivex-cli/releases/latest/download/checksums.txt"
	check := `grep ' rivex_linux_amd64$' checksums.txt | sha256sum -c -`
	for _, platform := range []string{"gitlab", "jenkins", "azure", "bitbucket"} {
		t.Run(platform, func(t *testing.T) {
			stdout, _, err := runCI(t, "init", "--platform", platform)
			if exitCode(err) != 0 {
				t.Fatalf("want exit 0, got %d", exitCode(err))
			}
			for _, banned := range []string{"go install", "go build", "git clone", "rivex" + ".dev"} {
				if strings.Contains(stdout, banned) {
					t.Errorf("snippet must not contain %q:\n%s", banned, stdout)
				}
			}
			if strings.Count(stdout, "github.com/") != strings.Count(stdout, "github.com/Rivex-Security/rivex-cli/") {
				t.Errorf("snippet may only fetch from github.com/Rivex-Security/rivex-cli:\n%s", stdout)
			}
			// The key comes from RIVEX_API_KEY, never a flag, so it stays off the command line.
			harden := "./rivex harden Dockerfile -o Dockerfile.hardened --api-url https://api.rivexsecurity.com"
			if strings.Contains(stdout, "--api-key") {
				t.Errorf("snippet must not pass --api-key:\n%s", stdout)
			}
			id, ic, ih := strings.Index(stdout, download), strings.Index(stdout, check), strings.Index(stdout, harden)
			if id < 0 || ic < 0 || ih < 0 {
				t.Fatalf("missing download(%d)/check(%d)/harden(%d) line in:\n%s", id, ic, ih, stdout)
			}
			if !(id < ic && ic < ih) {
				t.Errorf("want download < check < harden, got %d, %d, %d", id, ic, ih)
			}
		})
	}
}

// TestE10_CIInit_UnwritableOutputFile_ExitsOne: permission-denied on --output file → exit 1.
func TestE10_CIInit_UnwritableOutputFile_ExitsOne(t *testing.T) {
	// Skip when running as root — root can write to mode-0000 files.
	if os.Getuid() == 0 {
		t.Skip("skipping unwritable-file test when running as root")
	}
	outPath := filepath.Join(t.TempDir(), "unwritable.yml")
	if err := os.WriteFile(outPath, []byte("placeholder"), 0o000); err != nil {
		t.Fatalf("setup: cannot create unwritable file: %v", err)
	}
	_, stderr, err := runCI(t, "init", "--platform", "gitlab", "--output", outPath)
	if exitCode(err) != 1 {
		t.Errorf("want exit 1 on permission failure, got %d; stderr: %s", exitCode(err), stderr)
	}
	if stderr == "" {
		t.Error("stderr must contain an error message on permission failure")
	}
}
