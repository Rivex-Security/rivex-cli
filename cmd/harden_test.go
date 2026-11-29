// Tests for cli/cmd/harden.go — Feature #19: CLI tool (Go CLI wrapping API).
//
// All tests use net/http/httptest.NewServer for a fake API server and
// root.SetArgs / root.SetOut / root.SetErr for isolated Cobra execution.
//
// Exit-code verification: errors.As(err, &cliErr) where cliErr is *cmd.ExitError.
//
// NOTE: This file will NOT compile until the dev agent implements Feature #19
// (ExitError type + persistent flags + harden implementation). That is expected —
// the compile error IS the "failing test" for TDD.

package cmd_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/Rivex-Security/rivex-cli/cmd"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// mockHardenResponse builds a minimal valid hardenResponse JSON body.
func mockHardenResponse(hardenedDockerfile string) string {
	b, _ := json.Marshal(map[string]interface{}{
		"hardened_dockerfile":    hardenedDockerfile,
		"findings":               nil,
		"suggested_dockerignore": nil,
		"verified":               nil,
		"verification_error":     nil,
		"sbom":                   nil,
		"sbom_error":             nil,
		"attestation":            nil,
		"attestation_error":      nil,
	})
	return string(b)
}

// hardenServer creates an httptest.Server that returns the given JSON body and
// status code for POST /v1/harden. Caller must defer srv.Close().
func hardenServer(t *testing.T, statusCode int, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		fmt.Fprint(w, body)
	}))
}

// writeTempDockerfile writes content to a temp file and returns its path.
// The file is removed after the test completes.
func writeTempDockerfile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "Dockerfile*")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer f.Close()
	if _, err := f.WriteString(content); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	return f.Name()
}

// runHarden executes `rivex [rootFlags...] harden [hardenFlags...] arg` and
// returns stdout bytes, stderr bytes, and the RunE error.
func runHarden(t *testing.T, rootFlags []string, hardenFlags []string, arg string) (string, string, error) {
	t.Helper()
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	root := cmd.NewRootCmd()
	root.SetOut(stdout)
	root.SetErr(stderr)

	args := append(rootFlags, "harden")
	args = append(args, hardenFlags...)
	if arg != "" {
		args = append(args, arg)
	}
	root.SetArgs(args)

	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

// exitCode extracts the Code from an *cmd.ExitError, or returns -1 if err is nil or
// not an ExitError.
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *cmd.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.Code
	}
	return -1
}

// ---------------------------------------------------------------------------
// B1-B3: Root persistent flags
// ---------------------------------------------------------------------------

func TestB1_ApiUrlPersistentFlag_DefaultProductionAPI(t *testing.T) {
	root := cmd.NewRootCmd()
	f := root.PersistentFlags().Lookup("api-url")
	if f == nil {
		t.Fatal("--api-url flag not registered on root command")
	}
	if f.DefValue != "https://api.rivexsecurity.com" {
		t.Errorf("--api-url default = %q, want %q", f.DefValue, "https://api.rivexsecurity.com")
	}
}

func TestB2_ApiKeyPersistentFlag_DefaultEmpty(t *testing.T) {
	root := cmd.NewRootCmd()
	f := root.PersistentFlags().Lookup("api-key")
	if f == nil {
		t.Fatal("--api-key flag not registered on root command")
	}
	if f.DefValue != "" {
		t.Errorf("--api-key default = %q, want empty string", f.DefValue)
	}
}

func TestB3_TokenPersistentFlag_DefaultEmpty(t *testing.T) {
	root := cmd.NewRootCmd()
	f := root.PersistentFlags().Lookup("token")
	if f == nil {
		t.Fatal("--token flag not registered on root command")
	}
	if f.DefValue != "" {
		t.Errorf("--token default = %q, want empty string", f.DefValue)
	}
}

// ---------------------------------------------------------------------------
// B4-B5: Harden sub-command flags
// ---------------------------------------------------------------------------

func TestB4_HardenOutputFlag_DefaultEmpty(t *testing.T) {
	root := cmd.NewRootCmd()
	harden := findSubCommand(t, root, "harden")
	f := harden.Flags().Lookup("output")
	if f == nil {
		t.Fatal("--output flag not registered on harden sub-command")
	}
	if f.DefValue != "" {
		t.Errorf("--output default = %q, want empty string", f.DefValue)
	}
}

func TestB4_HardenOutputFlag_ShorthandO(t *testing.T) {
	root := cmd.NewRootCmd()
	harden := findSubCommand(t, root, "harden")
	f := harden.Flags().ShorthandLookup("o")
	if f == nil {
		t.Fatal("--output / -o shorthand not registered on harden sub-command")
	}
}

func TestB5_HardenFailOnFlag_DefaultNone(t *testing.T) {
	root := cmd.NewRootCmd()
	harden := findSubCommand(t, root, "harden")
	f := harden.Flags().Lookup("fail-on")
	if f == nil {
		t.Fatal("--fail-on flag not registered on harden sub-command")
	}
	if f.DefValue != "none" {
		t.Errorf("--fail-on default = %q, want %q", f.DefValue, "none")
	}
}

// findSubCommand finds a named sub-command on parent; fatally fails if absent.
func findSubCommand(t *testing.T, parent *cobra.Command, name string) *cobra.Command {
	t.Helper()
	for _, c := range parent.Commands() {
		if c.Name() == name {
			return c
		}
	}
	t.Fatalf("sub-command %q not found", name)
	return nil
}

// ---------------------------------------------------------------------------
// B6-B7: Help output
// ---------------------------------------------------------------------------

func TestB6_RootHelp_ListsHardenSubcommand(t *testing.T) {
	root := cmd.NewRootCmd()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs([]string{"--help"})
	root.Execute() //nolint:errcheck
	if !strings.Contains(buf.String(), "harden") {
		t.Errorf("root --help does not mention 'harden': %q", buf.String())
	}
}

func TestB7_HardenHelp_ListsExpectedFlags(t *testing.T) {
	root := cmd.NewRootCmd()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs([]string{"harden", "--help"})
	root.Execute() //nolint:errcheck
	helpText := buf.String()
	for _, flag := range []string{"--output", "--fail-on", "--api-url", "--api-key", "--token"} {
		if !strings.Contains(helpText, flag) {
			t.Errorf("harden --help does not mention %q; full output:\n%s", flag, helpText)
		}
	}
}

// ---------------------------------------------------------------------------
// B10: Missing positional argument → exit 1
// ---------------------------------------------------------------------------

func TestB10_NoPositionalArg_ExitCode1(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, "")
	if exitCode(err) != 1 {
		t.Errorf("expected exit code 1 for missing positional arg, got %d (err=%v)", exitCode(err), err)
	}
}

func TestB10_NoPositionalArg_NoHttpRequest(t *testing.T) {
	requestMade := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMade = true
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	_, _, _ = runHarden(t, []string{"--api-url", srv.URL}, nil, "")
	if requestMade {
		t.Error("expected no HTTP request when positional arg is missing, but a request was made")
	}
}

// ---------------------------------------------------------------------------
// B11: Non-existent file → exit 1
// ---------------------------------------------------------------------------

func TestB11_NonExistentFile_ExitCode1(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, "/tmp/no-such-dockerfile-xyz-rivex-test")
	if exitCode(err) != 1 {
		t.Errorf("expected exit code 1 for non-existent file, got %d (err=%v)", exitCode(err), err)
	}
}

func TestB11_NonExistentFile_NoHttpRequest(t *testing.T) {
	requestMade := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMade = true
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	_, _, _ = runHarden(t, []string{"--api-url", srv.URL}, nil, "/tmp/no-such-dockerfile-xyz-rivex-test")
	if requestMade {
		t.Error("expected no HTTP request for non-existent file, but a request was made")
	}
}

// ---------------------------------------------------------------------------
// B12: Unreadable file → exit 1
// ---------------------------------------------------------------------------

func TestB12_UnreadableFile_ExitCode1(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read any file; skip unreadable-file test")
	}
	f, err := os.CreateTemp(t.TempDir(), "unreadable*")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	f.Close()
	if err := os.Chmod(f.Name(), 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	defer os.Chmod(f.Name(), 0o600) //nolint:errcheck

	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	_, _, runErr := runHarden(t, []string{"--api-url", srv.URL}, nil, f.Name())
	if exitCode(runErr) != 1 {
		t.Errorf("expected exit code 1 for unreadable file, got %d (err=%v)", exitCode(runErr), runErr)
	}
}

// ---------------------------------------------------------------------------
// B8: Reads file by path; B14: POST with correct Content-Type and body
// ---------------------------------------------------------------------------

func TestB8_B14_ReadsFileAndPostsJSON(t *testing.T) {
	const dockerfileContent = "FROM ubuntu:22.04\nRUN apt-get update"
	tmpFile := writeTempDockerfile(t, dockerfileContent)

	var gotMethod, gotContentType, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		var buf bytes.Buffer
		buf.ReadFrom(r.Body)
		gotBody = buf.String()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM ubuntu:22.04"))
	}))
	defer srv.Close()

	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if gotMethod != "POST" {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if !strings.Contains(gotContentType, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", gotContentType)
	}
	var reqBody map[string]interface{} // #230: the body also carries the verify_build bool
	if err := json.Unmarshal([]byte(gotBody), &reqBody); err != nil {
		t.Fatalf("request body is not valid JSON: %v — body: %q", err, gotBody)
	}
	if reqBody["dockerfile"] != dockerfileContent {
		t.Errorf("dockerfile field = %q, want %q", reqBody["dockerfile"], dockerfileContent)
	}
}

// ---------------------------------------------------------------------------
// B9: Reads from stdin when arg is "-"
// ---------------------------------------------------------------------------

func TestB9_StdinRead_DashArg(t *testing.T) {
	const dockerfileContent = "FROM alpine:3.18"

	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		buf.ReadFrom(r.Body)
		gotBody = buf.String()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine:3.18"))
	}))
	defer srv.Close()

	root := cmd.NewRootCmd()
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetIn(strings.NewReader(dockerfileContent))
	root.SetArgs([]string{"--api-url", srv.URL, "harden", "-"})

	if err := root.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var reqBody map[string]interface{} // #230: the body also carries the verify_build bool
	if err := json.Unmarshal([]byte(gotBody), &reqBody); err != nil {
		t.Fatalf("request body not valid JSON: %v", err)
	}
	if reqBody["dockerfile"] != dockerfileContent {
		t.Errorf("dockerfile from stdin = %q, want %q", reqBody["dockerfile"], dockerfileContent)
	}
}

// ---------------------------------------------------------------------------
// B13: Trailing slash in --api-url is normalized
// ---------------------------------------------------------------------------

func TestB13_TrailingSlashNormalized(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	// Pass api-url WITH trailing slash
	apiURL := srv.URL + "/"
	_, _, err := runHarden(t, []string{"--api-url", apiURL}, nil, tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotPath != "/v1/harden" {
		t.Errorf("request path = %q, want /v1/harden (double-slash not normalized)", gotPath)
	}
}

// ---------------------------------------------------------------------------
// B15: --api-key → X-API-Key, no Authorization
// ---------------------------------------------------------------------------

func TestB15_ApiKey_SetsXApiKeyHeader_NoAuthHeader(t *testing.T) {
	var gotXApiKey, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXApiKey = r.Header.Get("X-API-Key")
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--api-key", "testapikey123"},
		nil, tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotXApiKey != "testapikey123" {
		t.Errorf("X-API-Key = %q, want %q", gotXApiKey, "testapikey123")
	}
	if gotAuth != "" {
		t.Errorf("Authorization header = %q, want empty (should not be set when --api-key given)", gotAuth)
	}
}

// ---------------------------------------------------------------------------
// B16: --token → Authorization: Bearer, no X-API-Key
// ---------------------------------------------------------------------------

func TestB16_Token_SetsAuthorizationHeader_NoXApiKey(t *testing.T) {
	var gotAuth, gotXApiKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotXApiKey = r.Header.Get("X-API-Key")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--token", "jwt.test.token"},
		nil, tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotAuth != "Bearer jwt.test.token" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer jwt.test.token")
	}
	if gotXApiKey != "" {
		t.Errorf("X-API-Key = %q, want empty (should not be set when only --token given)", gotXApiKey)
	}
}

// ---------------------------------------------------------------------------
// B17 / E1: Both --api-key and --token → only X-API-Key sent
// ---------------------------------------------------------------------------

func TestB17_BothApiKeyAndToken_OnlyXApiKeyHeaderSent(t *testing.T) {
	var gotXApiKey, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXApiKey = r.Header.Get("X-API-Key")
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--api-key", "thekey", "--token", "thetoken"},
		nil, tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotXApiKey != "thekey" {
		t.Errorf("X-API-Key = %q, want %q", gotXApiKey, "thekey")
	}
	if gotAuth != "" {
		t.Errorf("Authorization = %q, want empty when --api-key takes precedence", gotAuth)
	}
}

// ---------------------------------------------------------------------------
// B18: Neither --api-key nor --token → no auth headers
// ---------------------------------------------------------------------------

func TestB18_NoAuth_NoAuthHeaders(t *testing.T) {
	t.Setenv("RIVEX_API_KEY", "")
	var gotXApiKey, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXApiKey = r.Header.Get("X-API-Key")
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotXApiKey != "" {
		t.Errorf("X-API-Key = %q, want empty (no auth)", gotXApiKey)
	}
	if gotAuth != "" {
		t.Errorf("Authorization = %q, want empty (no auth)", gotAuth)
	}
}

// ---------------------------------------------------------------------------
// B20: hardened_dockerfile written to stdout (not stderr)
// ---------------------------------------------------------------------------

func TestB20_HardenedDockerfile_WrittenToStdout(t *testing.T) {
	const hardened = "FROM alpine:3.18@sha256:abc123\nUSER nonroot"
	srv := hardenServer(t, 200, mockHardenResponse(hardened))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine:3.18")
	stdout, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if stdout != hardened {
		t.Errorf("stdout = %q, want %q", stdout, hardened)
	}
	if strings.Contains(stderr, hardened) {
		t.Errorf("hardened dockerfile must NOT appear in stderr, but it does")
	}
}

// ---------------------------------------------------------------------------
// B21: --output flag writes to file, nothing to stdout
// ---------------------------------------------------------------------------

func TestB21_OutputFlag_WritesToFile_NotStdout(t *testing.T) {
	const hardened = "FROM alpine:3.18"
	srv := hardenServer(t, 200, mockHardenResponse(hardened))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM ubuntu")
	outPath := filepath.Join(t.TempDir(), "out.Dockerfile")

	stdout, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--output", outPath},
		tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty when --output is set", stdout)
	}
	data, readErr := os.ReadFile(outPath)
	if readErr != nil {
		t.Fatalf("--output file not created: %v", readErr)
	}
	if string(data) != hardened {
		t.Errorf("--output file content = %q, want %q", string(data), hardened)
	}
}

// ---------------------------------------------------------------------------
// B22: --output to unwritable path → exit 1
// ---------------------------------------------------------------------------

func TestB22_OutputUnwritable_ExitCode1(t *testing.T) {
	const hardened = "FROM alpine:3.18"
	srv := hardenServer(t, 200, mockHardenResponse(hardened))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM ubuntu")
	// Use a path inside a non-existent directory
	badPath := filepath.Join(t.TempDir(), "nonexistent-dir", "out.Dockerfile")

	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--output", badPath},
		tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("expected exit code 1 for unwritable --output path, got %d (err=%v)", exitCode(err), err)
	}
}

// ---------------------------------------------------------------------------
// B23: Findings summary written to stderr (not stdout)
// ---------------------------------------------------------------------------

func TestB23_FindingsSummary_WrittenToStderr(t *testing.T) {
	findingsJSON := `[{"rule":"non-root-user","severity":"high","message":"No USER directive","stage_idx":0,"injected":true}]`
	body := fmt.Sprintf(`{"hardened_dockerfile":"FROM alpine","findings":%s,"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`, findingsJSON)
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	stdout, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(stdout, "non-root-user") {
		t.Error("finding rule must NOT appear in stdout")
	}
	if !strings.Contains(stderr, "non-root-user") {
		t.Errorf("finding rule must appear in stderr, but stderr = %q", stderr)
	}
}

// ---------------------------------------------------------------------------
// B26 / E4: 2xx with all null supply-chain + --fail-on none → exit 0
// ---------------------------------------------------------------------------

func TestB26_NullSupplyChain_FailOnNone_ExitZero(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if err != nil {
		t.Errorf("expected nil error (exit 0), got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// B27: Transport error → exit 2
// ---------------------------------------------------------------------------

func TestB27_TransportError_ExitCode2(t *testing.T) {
	// Point to a port that is not listening
	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", "http://127.0.0.1:19999"},
		nil, tmpFile)
	if exitCode(err) != 2 {
		t.Errorf("expected exit code 2 for transport error, got %d (err=%v)", exitCode(err), err)
	}
}

// ---------------------------------------------------------------------------
// B28: Non-2xx response → exit 3, extracts detail field
// ---------------------------------------------------------------------------

func TestB28_Non2xx_ExitCode3(t *testing.T) {
	srv := hardenServer(t, 422, `{"detail":"Invalid Dockerfile"}`)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if exitCode(err) != 3 {
		t.Errorf("expected exit code 3 for 422 response, got %d (err=%v)", exitCode(err), err)
	}
	if !strings.Contains(stderr, "Invalid Dockerfile") {
		t.Errorf("detail from 422 body should appear in stderr, got %q", stderr)
	}
}

func TestB28_Non2xx_NoDetailField_StatusOnStderr(t *testing.T) {
	srv := hardenServer(t, 500, `{"error":"internal"}`)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if exitCode(err) != 3 {
		t.Errorf("expected exit code 3 for 500 response, got %d (err=%v)", exitCode(err), err)
	}
	// Without a "detail" field, the raw status should appear on stderr
	if !strings.Contains(stderr, "500") && !strings.Contains(stderr, "Internal Server Error") {
		t.Errorf("HTTP status should appear in stderr when no detail field, got %q", stderr)
	}
}

// E10: Non-2xx response without detail field
func TestE10_Non2xx_NoDetailField_RawStatusOnStderr(t *testing.T) {
	srv := hardenServer(t, 400, `{"error":"parse failed"}`)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "")
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if exitCode(err) != 3 {
		t.Errorf("expected exit code 3, got %d (err=%v)", exitCode(err), err)
	}
	// Should contain status code or reason phrase
	if !strings.Contains(stderr, "400") && !strings.Contains(stderr, "Bad Request") {
		t.Errorf("HTTP 400 status should appear in stderr, got %q", stderr)
	}
}

// E11: HTTP 504 → exit 3
func TestE11_HTTP504_ExitCode3(t *testing.T) {
	srv := hardenServer(t, 504, `{"detail":"engine timeout"}`)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if exitCode(err) != 3 {
		t.Errorf("expected exit code 3 for 504, got %d", exitCode(err))
	}
	if !strings.Contains(stderr, "engine timeout") {
		t.Errorf("504 detail should appear in stderr, got %q", stderr)
	}
}

// ---------------------------------------------------------------------------
// B29: 2xx with non-JSON body → exit 2
// ---------------------------------------------------------------------------

func TestB29_2xxNonJsonBody_ExitCode2(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(200)
		fmt.Fprint(w, "this is not JSON at all")
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if exitCode(err) != 2 {
		t.Errorf("expected exit code 2 for 2xx non-JSON body, got %d (err=%v)", exitCode(err), err)
	}
}

// ---------------------------------------------------------------------------
// B30: --fail-on none → exit 0 even with critical findings
// ---------------------------------------------------------------------------

func TestB30_FailOnNone_AlwaysExitZero(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":[{"rule":"secret-leak","severity":"critical","message":"secret","stage_idx":0,"injected":false}],"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "none"},
		tmpFile)
	if err != nil {
		t.Errorf("--fail-on none should always exit 0, got err: %v", err)
	}
}

// ---------------------------------------------------------------------------
// B32: --fail-on threshold triggered → exit 4
// ---------------------------------------------------------------------------

func TestB32_FailOnHigh_CriticalFinding_ExitCode4(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":[{"rule":"secret-leak","severity":"critical","message":"secret","stage_idx":0,"injected":false}],"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "high"},
		tmpFile)
	if exitCode(err) != 4 {
		t.Errorf("expected exit code 4 when --fail-on high and critical finding, got %d", exitCode(err))
	}
}

func TestB32_FailOnCritical_OnlyCriticalTriggers(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":[{"rule":"non-root-user","severity":"high","message":"no user","stage_idx":0,"injected":true}],"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "critical"},
		tmpFile)
	// high finding with --fail-on critical: should NOT trigger exit 4
	if exitCode(err) != 0 {
		t.Errorf("expected exit 0 (high finding, --fail-on critical), got %d (err=%v)", exitCode(err), err)
	}
}

// ---------------------------------------------------------------------------
// B33: exit 4 triggered but output still written to stdout
// ---------------------------------------------------------------------------

func TestB33_FailOnTriggered_OutputStillWritten(t *testing.T) {
	const hardened = "FROM alpine:3.18"
	body := fmt.Sprintf(`{"hardened_dockerfile":%q,"findings":[{"rule":"secret-leak","severity":"critical","message":"s","stage_idx":0,"injected":false}],"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`, hardened)
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	stdout, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "critical"},
		tmpFile)
	if exitCode(err) != 4 {
		t.Fatalf("expected exit 4, got %d", exitCode(err))
	}
	if stdout != hardened {
		t.Errorf("stdout = %q, want %q (output must still be written even on exit 4)", stdout, hardened)
	}
}

// ---------------------------------------------------------------------------
// B34 / E5: Invalid --fail-on value → exit 1, no HTTP request
// ---------------------------------------------------------------------------

func TestB34_InvalidFailOnValue_ExitCode1_NoRequest(t *testing.T) {
	requestMade := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMade = true
		w.WriteHeader(200)
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "blocker"},
		tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("expected exit 1 for invalid --fail-on, got %d (err=%v)", exitCode(err), err)
	}
	if requestMade {
		t.Error("expected no HTTP request for invalid --fail-on, but a request was made")
	}
}

// E9: --fail-on case-sensitive: "High" is invalid
func TestE9_FailOnCaseSensitive_HighCapitalized_ExitCode1(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "High"},
		tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("expected exit 1 for --fail-on High (wrong case), got %d", exitCode(err))
	}
}

// ---------------------------------------------------------------------------
// B35: findings null with --fail-on → exit 0
// ---------------------------------------------------------------------------

func TestB35_FindingsNull_FailOnLow_ExitZero(t *testing.T) {
	// findings: null
	body := `{"hardened_dockerfile":"FROM alpine","findings":null,"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "low"},
		tmpFile)
	if err != nil {
		t.Errorf("findings null with --fail-on low should exit 0, got err: %v", err)
	}
}

// ---------------------------------------------------------------------------
// B36: findings empty slice → --fail-on not triggered
// ---------------------------------------------------------------------------

func TestB36_FindingsEmpty_FailOnLow_ExitZero(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":[],"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "low"},
		tmpFile)
	if err != nil {
		t.Errorf("empty findings with --fail-on low should exit 0, got err: %v", err)
	}
}

// ---------------------------------------------------------------------------
// B37-B38: Stream separation
// ---------------------------------------------------------------------------

func TestB37_HardenedDockerfile_NeverOnStderr(t *testing.T) {
	const hardened = "FROM alpine:3.18\nUSER nonroot"
	srv := hardenServer(t, 200, mockHardenResponse(hardened))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(stderr, hardened) {
		t.Error("hardened dockerfile must NOT appear in stderr")
	}
	if strings.Contains(stderr, "FROM alpine:3.18") {
		t.Error("hardened dockerfile content must NOT appear in stderr")
	}
}

func TestB38_ErrorMessages_NeverOnStdout(t *testing.T) {
	srv := hardenServer(t, 500, `{"detail":"internal server error"}`)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	stdout, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if exitCode(err) != 3 {
		t.Fatalf("expected exit 3, got %d", exitCode(err))
	}
	if strings.Contains(stdout, "internal server error") {
		t.Error("error message must NOT appear in stdout")
	}
}

// ---------------------------------------------------------------------------
// B40: harden.go must NOT import rivex.dev/engine
// ---------------------------------------------------------------------------

func TestB40_HardenGo_NoEngineImport(t *testing.T) {
	content, err := os.ReadFile("harden.go")
	if err != nil {
		t.Fatalf("cannot read harden.go: %v", err)
	}
	src := string(content)
	if strings.Contains(src, "rivex.dev/engine") {
		t.Error("harden.go must NOT import rivex.dev/engine or its sub-packages")
	}
}

// ---------------------------------------------------------------------------
// B41: cli/go.mod has no new require lines (only cobra + engine)
// ---------------------------------------------------------------------------

func TestB41_GoMod_NoNewRequireLines(t *testing.T) {
	content, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatalf("cannot read cli/go.mod: %v", err)
	}
	src := string(content)
	// Allowed requires (pre-existing): cobra, engine, and their transitive deps
	// Disallowed: any NEW top-level require not present in Feature #1
	lines := strings.Split(src, "\n")
	inRequire := false
	var newRequires []string
	allowed := map[string]bool{
		"github.com/spf13/cobra":               true,
		"rivex.dev/engine":                     true,
		"github.com/spf13/pflag":               true, // cobra transitive dep
		"github.com/inconshreveable/mousetrap": true, // cobra on Windows
		"github.com/moby/patternmatcher":       true, // #228: Docker's .dockerignore matcher (Apache-2.0)
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "require (" {
			inRequire = true
			continue
		}
		if inRequire && trimmed == ")" {
			inRequire = false
			continue
		}
		if inRequire && trimmed != "" && !strings.HasPrefix(trimmed, "//") {
			parts := strings.Fields(trimmed)
			if len(parts) >= 1 {
				pkg := parts[0]
				if !allowed[pkg] {
					newRequires = append(newRequires, trimmed)
				}
			}
		}
	}
	if len(newRequires) > 0 {
		t.Errorf("cli/go.mod has unexpected require entries (spec B41: stdlib only + existing deps):\n%s",
			strings.Join(newRequires, "\n"))
	}
}

// ---------------------------------------------------------------------------
// B44: Happy path — replacement for Behavior 21 stub tests
// ---------------------------------------------------------------------------

func TestB44_HappyPath_FileArg_ExitZeroAndStdoutIsHardened(t *testing.T) {
	const hardened = "FROM alpine:3.18"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse(hardened))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM ubuntu:latest")

	root := cmd.NewRootCmd()
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetArgs([]string{"--api-url", srv.URL, "harden", tmpFile})

	err := root.Execute()
	if err != nil {
		t.Fatalf("expected exit 0, got err: %v (stderr: %q)", err, stderr.String())
	}
	if stdout.String() != hardened {
		t.Errorf("stdout = %q, want %q", stdout.String(), hardened)
	}
}

// ---------------------------------------------------------------------------
// E2: Trailing slash in --api-url (duplicate of B13, from edge-case list)
// ---------------------------------------------------------------------------

func TestE2_TrailingSlash_NormalizedUrl(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t, []string{"--api-url", srv.URL + "/"}, nil, tmpFile)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotPath == "//v1/harden" {
		t.Error("double-slash: trailing slash in --api-url must be trimmed before appending /v1/harden")
	}
	if gotPath != "/v1/harden" {
		t.Errorf("request path = %q, want /v1/harden", gotPath)
	}
}

// ---------------------------------------------------------------------------
// E3: findings null with --fail-on low → exit 0
// ---------------------------------------------------------------------------

func TestE3_FindingsNull_FailOnLow_ExitZero(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":null,"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "low"},
		tmpFile)
	if err != nil {
		t.Errorf("findings null + --fail-on low must exit 0, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// E6: --output is a directory → exit 1
// ---------------------------------------------------------------------------

func TestE6_OutputIsDirectory_ExitCode1(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	dirPath := t.TempDir() // directories already exist

	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--output", dirPath},
		tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("expected exit 1 when --output is a directory, got %d (err=%v)", exitCode(err), err)
	}
}

// ---------------------------------------------------------------------------
// E7: stdin "-" with empty content → request sent (server likely 422)
// ---------------------------------------------------------------------------

func TestE7_StdinEmpty_RequestSent(t *testing.T) {
	requestReceived := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestReceived = true
		w.Header().Set("Content-Type", "application/json")
		// Simulate server returning 422 for empty dockerfile
		w.WriteHeader(422)
		fmt.Fprint(w, `{"detail":"dockerfile is empty"}`)
	}))
	defer srv.Close()

	root := cmd.NewRootCmd()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetIn(strings.NewReader("")) // empty stdin
	root.SetArgs([]string{"--api-url", srv.URL, "harden", "-"})
	root.Execute() //nolint:errcheck

	if !requestReceived {
		t.Error("expected HTTP request for empty stdin content (no pre-send validation)")
	}
}

// ---------------------------------------------------------------------------
// E8: 2xx with non-JSON body → exit 2
// ---------------------------------------------------------------------------

func TestE8_2xxNonJson_ExitCode2(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, "<html>not json</html>")
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if exitCode(err) != 2 {
		t.Errorf("expected exit 2 for 2xx non-JSON body, got %d", exitCode(err))
	}
}

// ---------------------------------------------------------------------------
// E12: hardened_dockerfile empty string → write empty to stdout, exit 0
// ---------------------------------------------------------------------------

func TestE12_EmptyHardenedDockerfile_ExitZero(t *testing.T) {
	body := `{"hardened_dockerfile":"","findings":null,"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	stdout, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if err != nil {
		t.Errorf("empty hardened_dockerfile should exit 0, got: %v", err)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty string", stdout)
	}
}

// ---------------------------------------------------------------------------
// E13: --fail-on high with only medium/low findings → exit 0
// ---------------------------------------------------------------------------

func TestE13_FailOnHigh_OnlyMediumFindings_ExitZero(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":[{"rule":"some-rule","severity":"medium","message":"m","stage_idx":0,"injected":false},{"rule":"other","severity":"low","message":"l","stage_idx":0,"injected":false}],"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "high"},
		tmpFile)
	if err != nil {
		t.Errorf("--fail-on high with medium/low findings only should exit 0, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// E14: --fail-on exit 4 but --output file still created
// ---------------------------------------------------------------------------

func TestE14_FailOnExit4_OutputFileWritten(t *testing.T) {
	const hardened = "FROM alpine:3.18"
	body := fmt.Sprintf(`{"hardened_dockerfile":%q,"findings":[{"rule":"secret-leak","severity":"critical","message":"s","stage_idx":0,"injected":false}],"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`, hardened)
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	outPath := filepath.Join(t.TempDir(), "hardened.Dockerfile")

	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "critical", "--output", outPath},
		tmpFile)
	if exitCode(err) != 4 {
		t.Fatalf("expected exit 4, got %d", exitCode(err))
	}
	data, readErr := os.ReadFile(outPath)
	if readErr != nil {
		t.Fatalf("--output file should still be created on exit 4, but got: %v", readErr)
	}
	if string(data) != hardened {
		t.Errorf("--output file content = %q, want %q", string(data), hardened)
	}
}

// ---------------------------------------------------------------------------
// E15: suggested_dockerignore null → no error, exit 0
// ---------------------------------------------------------------------------

func TestE15_SuggestedDockerignoreNull_ExitZero(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":null,"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if err != nil {
		t.Errorf("suggested_dockerignore null should not cause an error, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Severity ladder completeness: --fail-on medium triggers on high/critical,
// not on low.
// ---------------------------------------------------------------------------

func TestSeverityLadder_FailOnMedium_HighTriggers(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":[{"rule":"r","severity":"high","message":"m","stage_idx":0,"injected":false}],"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "medium"},
		tmpFile)
	if exitCode(err) != 4 {
		t.Errorf("--fail-on medium with high finding: expected exit 4, got %d", exitCode(err))
	}
}

func TestSeverityLadder_FailOnMedium_LowNotTriggers(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":[{"rule":"r","severity":"low","message":"m","stage_idx":0,"injected":false}],"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "medium"},
		tmpFile)
	if err != nil {
		t.Errorf("--fail-on medium with low finding: expected exit 0, got err: %v", err)
	}
}

func TestSeverityLadder_FailOnLow_LowTriggers(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":[{"rule":"r","severity":"low","message":"m","stage_idx":0,"injected":false}],"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--fail-on", "low"},
		tmpFile)
	if exitCode(err) != 4 {
		t.Errorf("--fail-on low with low finding: expected exit 4, got %d", exitCode(err))
	}
}

// ---------------------------------------------------------------------------
// ExitError type: exported, has Code field, implements error interface
// ---------------------------------------------------------------------------

func TestExitError_IsExportedType(t *testing.T) {
	// This test confirms cmd.ExitError is a concrete exported type.
	// It fails to compile until ExitError is defined in package cmd.
	e := &cmd.ExitError{Code: 3, Err: fmt.Errorf("test")}
	if e.Code != 3 {
		t.Errorf("ExitError.Code = %d, want 3", e.Code)
	}
	if e.Error() == "" {
		t.Error("ExitError.Error() must return a non-empty string")
	}
}

func TestExitError_Unwrap_ReturnsUnderlyingError(t *testing.T) {
	inner := fmt.Errorf("inner error")
	e := &cmd.ExitError{Code: 1, Err: inner}
	if !errors.Is(e, inner) {
		t.Error("errors.Is(exitError, inner) should be true via Unwrap()")
	}
}

// ---------------------------------------------------------------------------
// Unknown JSON fields in response are silently ignored (extra="ignore")
// ---------------------------------------------------------------------------

func TestUnknownJSONFields_Ignored(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM alpine","findings":null,"suggested_dockerignore":null,"verified":null,"verification_error":null,"sbom":null,"sbom_error":null,"attestation":null,"attestation_error":null,"unknown_future_field":"should be ignored"}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if err != nil {
		t.Errorf("unknown JSON field should be silently ignored, got: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Feature #21: --policy-id flag (B60–B62)
// ---------------------------------------------------------------------------

// B60: --policy-id <uuid> serializes "policy_id": "<uuid>" in the JSON body.
func TestB60_PolicyIDFlag_SerializedInBody(t *testing.T) {
	// FAILS before implementation: --policy-id flag does not exist;
	// hardenRequest.PolicyID field does not exist.
	const policyID = "11111111-2222-3333-4444-555555555555"
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		buf.ReadFrom(r.Body)
		gotBody = buf.String()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine:3.18"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine:3.18")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		[]string{"--policy-id", policyID},
		tmpFile,
	)
	if err != nil {
		t.Fatalf("B60: unexpected error with --policy-id: %v", err)
	}

	var reqBody map[string]interface{}
	if err := json.Unmarshal([]byte(gotBody), &reqBody); err != nil {
		t.Fatalf("B60: request body is not valid JSON: %v — body: %q", err, gotBody)
	}
	gotPolicyID, ok := reqBody["policy_id"]
	if !ok {
		t.Fatalf("B60: 'policy_id' key missing from request body; body: %s", gotBody)
	}
	if gotPolicyID != policyID {
		t.Errorf("B60: policy_id = %q, want %q", gotPolicyID, policyID)
	}
}

// B61: Without --policy-id, policy_id is absent from the JSON body (omitempty).
func TestB61_NoPolicyIDFlag_OmittedFromBody(t *testing.T) {
	// FAILS before implementation: hardenRequest.PolicyID with omitempty doesn't exist.
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		buf.ReadFrom(r.Body)
		gotBody = buf.String()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine:3.18"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine:3.18")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL},
		nil, // no --policy-id flag
		tmpFile,
	)
	if err != nil {
		t.Fatalf("B61: unexpected error: %v", err)
	}

	var reqBody map[string]interface{}
	if err := json.Unmarshal([]byte(gotBody), &reqBody); err != nil {
		t.Fatalf("B61: request body is not valid JSON: %v — body: %q", err, gotBody)
	}
	if _, ok := reqBody["policy_id"]; ok {
		t.Errorf("B61: 'policy_id' key must be absent from JSON body when --policy-id not used; body: %s", gotBody)
	}
}

// B61: policy_id must not serialize as null when absent (omitempty on *string).
func TestB61_NoPolicyIDFlag_NullNotPresent(t *testing.T) {
	// FAILS before implementation.
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		buf.ReadFrom(r.Body)
		gotBody = buf.String()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine:3.18"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine:3.18")
	runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile) //nolint — just capture body

	if strings.Contains(gotBody, `"policy_id"`) {
		t.Errorf("B61: body must not contain 'policy_id' key when flag not set; got: %s", gotBody)
	}
}

// B62: the CLI is a pure API client (2026-11-26): no source file of the module, and not go.mod, may
// reference rivex.dev/engine. The engine never ships in a CLI binary. (Test files may name it in guards.)
func TestB62_CLIDoesNotImportEnginePackage(t *testing.T) {
	var files []string
	for _, pattern := range []string{"*.go", "../*.go", "../go.mod"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("B62: glob %s: %v", pattern, err)
		}
		files = append(files, m...)
	}
	if len(files) < 4 {
		t.Fatalf("B62: expected the CLI sources and go.mod, found %v", files)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("B62: cannot read %s: %v", file, err)
		}
		if strings.Contains(string(content), "rivex.dev/engine") {
			t.Errorf("B62: %s references rivex.dev/engine; the CLI must stay a pure API client", file)
		}
	}
}

// ---------------------------------------------------------------------------
// F62: CLI response body cap (cliMaxResponseBytes = 8 MiB)
// ---------------------------------------------------------------------------

// TestF62_CliMaxResponseBytesConstantExists verifies the unexported constant
// cliMaxResponseBytes is declared in harden.go.
// FAILS before F62: string "cliMaxResponseBytes" absent from harden.go source.
func TestF62_CliMaxResponseBytesConstantExists(t *testing.T) {
	source, err := os.ReadFile("harden.go")
	if err != nil {
		t.Fatalf("F62: cannot read harden.go: %v", err)
	}
	if !strings.Contains(string(source), "cliMaxResponseBytes") {
		t.Fatal("F62: cliMaxResponseBytes constant not found in harden.go — implement F62 first")
	}
}

// TestF62_CliMaxResponseBytesIs8MiB verifies the constant expression is 8 * 1024 * 1024.
// FAILS before F62: constant does not exist / does not have the expected expression.
func TestF62_CliMaxResponseBytesIs8MiB(t *testing.T) {
	source, err := os.ReadFile("harden.go")
	if err != nil {
		t.Fatalf("F62: cannot read harden.go: %v", err)
	}
	if !strings.Contains(string(source), "8 * 1024 * 1024") {
		t.Fatal("F62: cliMaxResponseBytes must be 8 * 1024 * 1024 in harden.go")
	}
}

// TestF62_LimitReaderUsedAtBothCallSites verifies io.LimitReader appears at both
// the error-body and success-body read sites.
// FAILS before F62: LimitReader not yet present in harden.go source.
func TestF62_LimitReaderUsedAtBothCallSites(t *testing.T) {
	source, err := os.ReadFile("harden.go")
	if err != nil {
		t.Fatalf("F62: cannot read harden.go: %v", err)
	}
	count := strings.Count(string(source), "LimitReader")
	if count < 2 {
		t.Fatalf("F62: io.LimitReader must appear at 2 call sites in harden.go; found %d", count)
	}
}

// TestF62_2xxBodyJustOverCap_ExitCode2 verifies that a 2xx response whose body
// is cliMaxResponseBytes + 2 bytes (valid JSON but truncated by LimitReader) causes
// exit 2 with "error decoding response" on stderr.
//
// Body construction:
//
//	prefix = `{"hardened_dockerfile":"` = 22 bytes
//	padding = (8*1024*1024 + 2) - 22 - 2 = 8388586 bytes of "a"
//	suffix = `"}` = 2 bytes
//	total  = 8388610 bytes (valid JSON when read in full)
//
// With LimitReader(8388609):
//
//	Reads prefix(22) + padding(8388586) + first byte of suffix(") = 8388609 bytes.
//	Decoder gets EOF before "}" closes the object → "unexpected EOF in JSON input" → exit 2.
//
// Without LimitReader (before F62):
//
//	Decoder reads all 8388610 bytes → valid JSON → exit 0 → test FAILS.
func TestF62_2xxBodyJustOverCap_ExitCode2(t *testing.T) {
	const maxBytes = 8 * 1024 * 1024

	prefix := `{"hardened_dockerfile":"`
	suffix := `"}`
	paddingSize := maxBytes + 2 - len(prefix) - len(suffix)
	if paddingSize <= 0 {
		t.Fatalf("F62: test setup error: paddingSize = %d; check constant sizes", paddingSize)
	}
	body := prefix + strings.Repeat("a", paddingSize) + suffix
	if len(body) != maxBytes+2 {
		t.Fatalf("F62: body len = %d, want %d", len(body), maxBytes+2)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if exitCode(err) != 2 {
		t.Errorf("F62: 2xx body at cliMaxResponseBytes+2: want exit 2, got %d (err=%v)", exitCode(err), err)
	}
	if !strings.Contains(stderr, "error decoding response") {
		t.Errorf("F62: stderr must contain 'error decoding response'; got: %q", stderr)
	}
}

// TestF62_Non2xxOversizedBody_ExitCode3 verifies a non-2xx response with a body
// larger than cliMaxResponseBytes still exits 3.
// Regression guard — passes before and after F62.
func TestF62_Non2xxOversizedBody_ExitCode3(t *testing.T) {
	// Body is 8 MiB + 100 bytes of non-JSON (non-2xx path reads with LimitReader).
	const overSize = 8*1024*1024 + 100
	body := strings.Repeat("x", overSize)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(500)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if exitCode(err) != 3 {
		t.Errorf("F62: non-2xx oversized body: want exit 3, got %d", exitCode(err))
	}
}

// runGoCommand is a helper that runs a Go tool command and returns stdout.
func runGoCommand(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	// Run from project root (two levels up from cli/cmd/).
	projectRoot := filepath.Join("..", "..")
	cmd := exec.Command(name, args...) //nolint:gosec
	cmd.Dir = projectRoot
	out, err := cmd.Output()
	return string(out), err
}

// ---------------------------------------------------------------------------
// Feature #65: CLI HTTP timeout and strict argument validation
// ---------------------------------------------------------------------------
//
// B65_01–B65_25: All tests FAIL before implementation (--timeout flag absent,
// os.Stat check absent, per-invocation client absent, context-aware request absent).

// B65_01: --timeout persistent flag registered on root
func TestF65_B01_TimeoutFlagRegisteredOnRoot(t *testing.T) {
	root := cmd.NewRootCmd()
	f := root.PersistentFlags().Lookup("timeout")
	if f == nil {
		t.Fatal("F65: --timeout flag not registered on root command's PersistentFlags()")
	}
}

// B65_02: Default value is 30s
func TestF65_B02_TimeoutDefaultIs30s(t *testing.T) {
	root := cmd.NewRootCmd()
	f := root.PersistentFlags().Lookup("timeout")
	if f == nil {
		t.Fatal("F65: --timeout flag not registered")
	}
	if f.DefValue != "30s" {
		t.Errorf("F65: --timeout default = %q, want %q", f.DefValue, "30s")
	}
}

// B65_03: harden --help includes --timeout
func TestF65_B03_HardenHelp_IncludesTimeout(t *testing.T) {
	root := cmd.NewRootCmd()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs([]string{"harden", "--help"})
	root.Execute() //nolint:errcheck
	if !strings.Contains(buf.String(), "--timeout") {
		t.Errorf("F65: 'rivex harden --help' does not mention --timeout; output:\n%s", buf.String())
	}
}

// B65_04: ci init --help inherits --timeout from root's PersistentFlags
func TestF65_B04_CiInitHelp_IncludesTimeout(t *testing.T) {
	root := cmd.NewRootCmd()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs([]string{"ci", "init", "--help"})
	root.Execute() //nolint:errcheck
	if !strings.Contains(buf.String(), "--timeout") {
		t.Errorf("F65: 'rivex ci init --help' does not mention --timeout; output:\n%s", buf.String())
	}
}

// B65_05: --timeout 0 → Code: 1, no file I/O or HTTP request
func TestF65_B05_TimeoutZero_ExitCode1_NoRequest(t *testing.T) {
	requestMade := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMade = true
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--timeout", "0"},
		nil, tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("F65: --timeout 0 should exit 1, got %d (err=%v)", exitCode(err), err)
	}
	if requestMade {
		t.Error("F65: --timeout 0 must not make an HTTP request")
	}
	if !strings.Contains(stderr, "--timeout must be greater than zero") {
		t.Errorf("F65: stderr must contain '--timeout must be greater than zero'; got: %q", stderr)
	}
}

// B65_05: --timeout 0 stderr message exact
func TestF65_B05_TimeoutZero_StderrMessage(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, _ := runHarden(t,
		[]string{"--api-url", srv.URL, "--timeout", "0"},
		nil, tmpFile)
	want := "error: --timeout must be greater than zero"
	if !strings.Contains(stderr, want) {
		t.Errorf("F65: stderr = %q, want substring %q", stderr, want)
	}
}

// B65_07: invalid --api-url (unparseable) → Code: 1, no request
func TestF65_B07_InvalidApiUrl_ParseError_ExitCode1_NoRequest(t *testing.T) {
	requestMade := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMade = true
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t,
		[]string{"--api-url", "not-a-url-at-all"},
		nil, tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("F65: unparseable --api-url should exit 1, got %d (err=%v)", exitCode(err), err)
	}
	if requestMade {
		t.Error("F65: unparseable --api-url must not make an HTTP request")
	}
	if !strings.Contains(stderr, "error: invalid --api-url:") {
		t.Errorf("F65: stderr must contain 'error: invalid --api-url:'; got: %q", stderr)
	}
}

// B65_08: valid parse but wrong scheme → Code: 1, scheme error message
func TestF65_B08_WrongScheme_ExitCode1(t *testing.T) {
	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t,
		[]string{"--api-url", "ftp://api.rivexsecurity.com"},
		nil, tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("F65: ftp:// scheme should exit 1, got %d (err=%v)", exitCode(err), err)
	}
	if !strings.Contains(stderr, "scheme must be http or https") {
		t.Errorf("F65: stderr must contain 'scheme must be http or https'; got: %q", stderr)
	}
}

// B65_08: wrong scheme does not make an HTTP request
func TestF65_B08_WrongScheme_NoRequest(t *testing.T) {
	requestMade := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMade = true
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	runHarden(t, []string{"--api-url", "ftp://api.rivexsecurity.com"}, nil, tmpFile) //nolint:errcheck
	if requestMade {
		t.Error("F65: wrong-scheme --api-url must not make an HTTP request")
	}
}

// B65_09: http scheme passes validation
func TestF65_B09_HttpScheme_PassesValidation(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, nil, tmpFile)
	if err != nil {
		t.Errorf("F65: valid http:// URL should pass validation, got err: %v", err)
	}
}

// B65_10: ci init does NOT validate --api-url; exits 0 with invalid URL
func TestF65_B10_CiInit_IgnoresApiUrl(t *testing.T) {
	root := cmd.NewRootCmd()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"--api-url", "not-a-url", "ci", "init", "--platform", "gitlab"})
	err := root.Execute()
	if err != nil {
		t.Errorf("F65: ci init must ignore invalid --api-url, got err: %v", err)
	}
}

// B65_11: nonexistent file → "error: dockerfile not found: <path>", Code: 1
func TestF65_B11_NonExistentFile_ErrorMessage(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	path := "/tmp/no-such-dockerfile-f65-rivex-test-xyz.dockerfile"
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, path)
	if exitCode(err) != 1 {
		t.Errorf("F65: nonexistent file should exit 1, got %d", exitCode(err))
	}
	want := "error: dockerfile not found: " + path
	if !strings.Contains(stderr, want) {
		t.Errorf("F65: stderr = %q, want substring %q", stderr, want)
	}
}

// B65_11: nonexistent file → no HTTP request
func TestF65_B11_NonExistentFile_NoRequest(t *testing.T) {
	requestMade := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMade = true
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	path := "/tmp/no-such-dockerfile-f65-rivex-test-xyz2.dockerfile"
	runHarden(t, []string{"--api-url", srv.URL}, nil, path) //nolint:errcheck
	if requestMade {
		t.Error("F65: nonexistent file path must not make an HTTP request")
	}
}

// B65_12: directory path → "error: dockerfile path is a directory, not a file: <path>", Code: 1
func TestF65_B12_DirectoryPath_ErrorMessage(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	dirPath := t.TempDir()
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, dirPath)
	if exitCode(err) != 1 {
		t.Errorf("F65: directory path should exit 1, got %d", exitCode(err))
	}
	want := "error: dockerfile path is a directory, not a file: " + dirPath
	if !strings.Contains(stderr, want) {
		t.Errorf("F65: stderr = %q, want substring %q", stderr, want)
	}
}

// B65_12: directory path → no HTTP request
func TestF65_B12_DirectoryPath_NoRequest(t *testing.T) {
	requestMade := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestMade = true
		w.WriteHeader(200)
		fmt.Fprint(w, mockHardenResponse("FROM alpine"))
	}))
	defer srv.Close()

	dirPath := t.TempDir()
	runHarden(t, []string{"--api-url", srv.URL}, nil, dirPath) //nolint:errcheck
	if requestMade {
		t.Error("F65: directory path must not make an HTTP request")
	}
}

// B65_13: stdin "-" skips stat check (no stat-related error)
func TestF65_B13_Stdin_NoStatCheck(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	root := cmd.NewRootCmd()
	root.SetOut(&bytes.Buffer{})
	errBuf := &bytes.Buffer{}
	root.SetErr(errBuf)
	root.SetIn(strings.NewReader("FROM alpine"))
	root.SetArgs([]string{"--api-url", srv.URL, "harden", "-"})
	err := root.Execute()
	if err != nil {
		t.Errorf("F65: stdin '-' should not trigger stat check, got err: %v (stderr: %q)", err, errBuf.String())
	}
	// Must not contain "dockerfile not found" or "is a directory"
	stderr := errBuf.String()
	if strings.Contains(stderr, "dockerfile not found") || strings.Contains(stderr, "is a directory") {
		t.Errorf("F65: stat-related error for stdin '-' path: %q", stderr)
	}
}

// B65_16: per-invocation http.Client (not package-level http.DefaultClient) — source guard
func TestF65_B16_PerInvocationHttpClient_SourceGuard(t *testing.T) {
	source, err := os.ReadFile("harden.go")
	if err != nil {
		t.Fatalf("F65: cannot read harden.go: %v", err)
	}
	src := string(source)
	// Must use http.Client{} or &http.Client{} inside the RunE body (not DefaultClient)
	if !strings.Contains(src, "http.Client{") {
		t.Error("F65: harden.go must create a per-invocation http.Client{} with Timeout inside RunE")
	}
}

// B65_17: http.NewRequestWithContext used — source guard
func TestF65_B17_NewRequestWithContext_SourceGuard(t *testing.T) {
	source, err := os.ReadFile("harden.go")
	if err != nil {
		t.Fatalf("F65: cannot read harden.go: %v", err)
	}
	if !strings.Contains(string(source), "http.NewRequestWithContext") {
		t.Error("F65: harden.go must use http.NewRequestWithContext (not http.NewRequest)")
	}
}

// B65_18: context.WithTimeout used — source guard
func TestF65_B18_ContextWithTimeout_SourceGuard(t *testing.T) {
	source, err := os.ReadFile("harden.go")
	if err != nil {
		t.Fatalf("F65: cannot read harden.go: %v", err)
	}
	if !strings.Contains(string(source), "context.WithTimeout") {
		t.Error("F65: harden.go must use context.WithTimeout")
	}
}

// B65_19: http.DefaultClient NOT used for harden request — source guard
func TestF65_B19_DefaultClientNotUsed_SourceGuard(t *testing.T) {
	source, err := os.ReadFile("harden.go")
	if err != nil {
		t.Fatalf("F65: cannot read harden.go: %v", err)
	}
	if strings.Contains(string(source), "http.DefaultClient") {
		t.Error("F65: harden.go must NOT use http.DefaultClient for the harden request (use per-invocation client)")
	}
}

// B65_20: timeout fires → exit 2, message "error: request timed out after <timeout>: <url>"
func TestF65_B20_TimeoutFires_ExitCode2_Message(t *testing.T) {
	// Server that hangs for 200ms — far longer than the 20ms test timeout.
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	// LIFO: runs before srv.Close, unblocking the handler so Close does not wait on it.
	defer close(done)

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--timeout", "20ms"},
		nil, tmpFile)
	if exitCode(err) != 2 {
		t.Errorf("F65: timeout should exit 2, got %d (err=%v, stderr=%q)", exitCode(err), err, stderr)
	}
	if !strings.Contains(stderr, "error: request timed out after 20ms:") {
		t.Errorf("F65: stderr must contain 'error: request timed out after 20ms:'; got: %q", stderr)
	}
	if !strings.Contains(stderr, srv.URL) {
		t.Errorf("F65: stderr must contain the target URL %q; got: %q", srv.URL, stderr)
	}
}

// B65_21: non-deadline transport error → existing "error: HTTP transport failure" path, exit 2
func TestF65_B21_TransportFailure_NonDeadline_ExitCode2(t *testing.T) {
	// Point to a port not listening (connection refused, not deadline exceeded)
	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t,
		[]string{"--api-url", "http://127.0.0.1:19998", "--timeout", "5s"},
		nil, tmpFile)
	if exitCode(err) != 2 {
		t.Errorf("F65: transport failure should exit 2, got %d (err=%v)", exitCode(err), err)
	}
	// Must NOT be the timeout message
	if strings.Contains(stderr, "request timed out after") {
		t.Errorf("F65: connection refused must not produce timeout message; got: %q", stderr)
	}
}

// B65_23: ci init --timeout 0 exits 0 (ci init never reads the timeout flag)
func TestF65_B23_CiInit_TimeoutZero_ExitZero(t *testing.T) {
	root := cmd.NewRootCmd()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"--timeout", "0", "ci", "init", "--platform", "gitlab"})
	err := root.Execute()
	if err != nil {
		t.Errorf("F65: 'ci init --timeout 0' must exit 0 (ci init ignores --timeout), got err: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Feature #65: Edge cases
// ---------------------------------------------------------------------------

// EC65_01: --timeout 0 (exactly zero) → Code: 1
func TestF65_EC01_TimeoutExactlyZero_ExitCode1(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--timeout", "0"},
		nil, tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("F65 EC01: --timeout 0 should exit 1, got %d", exitCode(err))
	}
}

// EC65_02: --timeout -1s → Code: 1
func TestF65_EC02_TimeoutNegative_ExitCode1(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--timeout", "-1s"},
		nil, tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("F65 EC02: --timeout -1s should exit 1, got %d", exitCode(err))
	}
}

// EC65_03: timeout ≤ 0 AND nonexistent file → timeout error fires first, no stat call
func TestF65_EC03_TimeoutZeroAndNonexistentFile_TimeoutErrorFirst(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	nonExistentPath := "/tmp/no-such-f65-ec03-xyz.dockerfile"
	_, stderr, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--timeout", "0"},
		nil, nonExistentPath)
	if exitCode(err) != 1 {
		t.Errorf("F65 EC03: should exit 1, got %d", exitCode(err))
	}
	// timeout error must appear, not the file-not-found message
	if !strings.Contains(stderr, "--timeout must be greater than zero") {
		t.Errorf("F65 EC03: timeout error must fire before stat; stderr = %q", stderr)
	}
	if strings.Contains(stderr, "dockerfile not found") {
		t.Errorf("F65 EC03: stat must not be called when timeout ≤ 0; stderr = %q", stderr)
	}
}

// EC65_04: invalid api-url AND nonexistent file → api-url error fires first
func TestF65_EC04_InvalidApiUrlAndNonexistentFile_ApiUrlErrorFirst(t *testing.T) {
	nonExistentPath := "/tmp/no-such-f65-ec04-xyz.dockerfile"
	_, stderr, err := runHarden(t,
		[]string{"--api-url", "not-a-url"},
		nil, nonExistentPath)
	if exitCode(err) != 1 {
		t.Errorf("F65 EC04: should exit 1, got %d", exitCode(err))
	}
	if !strings.Contains(stderr, "error: invalid --api-url:") {
		t.Errorf("F65 EC04: api-url error must fire before stat; stderr = %q", stderr)
	}
	if strings.Contains(stderr, "dockerfile not found") {
		t.Errorf("F65 EC04: stat must not be called when api-url invalid; stderr = %q", stderr)
	}
}

// EC65_05: timeout ≤ 0 AND invalid api-url → timeout error fires first
func TestF65_EC05_TimeoutZeroAndInvalidApiUrl_TimeoutFirst(t *testing.T) {
	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t,
		[]string{"--api-url", "not-a-url", "--timeout", "0"},
		nil, tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("F65 EC05: should exit 1, got %d", exitCode(err))
	}
	if !strings.Contains(stderr, "--timeout must be greater than zero") {
		t.Errorf("F65 EC05: timeout error must fire before api-url check; stderr = %q", stderr)
	}
	if strings.Contains(stderr, "invalid --api-url") {
		t.Errorf("F65 EC05: api-url error must not appear when timeout fires first; stderr = %q", stderr)
	}
}

// EC65_06: stdin with short timeout → times out, exit 2
func TestF65_EC06_StdinWithTimeout_TimesOut(t *testing.T) {
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	// LIFO: runs before srv.Close, unblocking the handler so Close does not wait on it.
	defer close(done)

	root := cmd.NewRootCmd()
	root.SetOut(&bytes.Buffer{})
	stderrBuf := &bytes.Buffer{}
	root.SetErr(stderrBuf)
	root.SetIn(strings.NewReader("FROM alpine"))
	root.SetArgs([]string{"--api-url", srv.URL, "--timeout", "20ms", "harden", "-"})
	err := root.Execute()

	if exitCode(err) != 2 {
		t.Errorf("F65 EC06: stdin timeout should exit 2, got %d (stderr: %q)", exitCode(err), stderrBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), "request timed out after 20ms:") {
		t.Errorf("F65 EC06: timeout message must appear; stderr = %q", stderrBuf.String())
	}
}

// EC65_07: ftp:// scheme → Code: 1, "scheme must be http or https"
func TestF65_EC07_FtpScheme_ExitCode1_SchemeMessage(t *testing.T) {
	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t,
		[]string{"--api-url", "ftp://api.rivexsecurity.com"},
		nil, tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("F65 EC07: ftp:// should exit 1, got %d", exitCode(err))
	}
	if !strings.Contains(stderr, "scheme must be http or https") {
		t.Errorf("F65 EC07: stderr must contain 'scheme must be http or https'; got: %q", stderr)
	}
}

// EC65_08: no-scheme URL → Code: 1, "error: invalid --api-url:" prefix
func TestF65_EC08_NoSchemeUrl_ExitCode1(t *testing.T) {
	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t,
		[]string{"--api-url", "no-scheme-at-all"},
		nil, tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("F65 EC08: URL with no scheme should exit 1, got %d", exitCode(err))
	}
	if !strings.Contains(stderr, "error: invalid --api-url:") {
		t.Errorf("F65 EC08: stderr must contain 'error: invalid --api-url:'; got: %q", stderr)
	}
}

// EC65_09: http:// with empty host → exit 1, contains "invalid --api-url"
func TestF65_EC09_EmptyHost_ExitCode1(t *testing.T) {
	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t,
		[]string{"--api-url", "http://"},
		nil, tmpFile)
	if exitCode(err) != 1 {
		t.Errorf("F65 EC09: http:// (empty host) should exit 1, got %d (stderr: %q)", exitCode(err), stderr)
	}
	if !strings.Contains(stderr, "invalid --api-url") {
		t.Errorf("F65 EC09: stderr must contain 'invalid --api-url'; got: %q", stderr)
	}
}

// EC65_11: timeout 100ms, server responds in 30ms → request succeeds, exit 0
func TestF65_EC11_TimeoutNotReached_Success(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, _, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--timeout", "5s"},
		nil, tmpFile)
	if err != nil {
		t.Errorf("F65 EC11: request that completes before timeout should succeed, got err: %v", err)
	}
}

// EC65_12: 1ms timeout, server takes 200ms → exit 2, "error: request timed out after 1ms:"
func TestF65_EC12_ShortTimeout_TimesOut_MessageContainsUrl(t *testing.T) {
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	// LIFO: runs before srv.Close, unblocking the handler so Close does not wait on it.
	defer close(done)

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--timeout", "1ms"},
		nil, tmpFile)
	if exitCode(err) != 2 {
		t.Errorf("F65 EC12: 1ms timeout should exit 2, got %d (stderr: %q)", exitCode(err), stderr)
	}
	if !strings.Contains(stderr, "error: request timed out after 1ms:") {
		t.Errorf("F65 EC12: stderr must contain 'error: request timed out after 1ms:'; got: %q", stderr)
	}
	// URL must appear in the message
	if !strings.Contains(stderr, srv.URL+"/v1/harden") {
		t.Errorf("F65 EC12: stderr must contain the target URL; got: %q", stderr)
	}
}

// EC65_13: timeout message format uses timeout.String() — "20ms", "30s", "1m30s"
func TestF65_EC13_TimeoutMessageUsesString_20ms(t *testing.T) {
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	// LIFO: runs before srv.Close, unblocking the handler so Close does not wait on it.
	defer close(done)

	tmpFile := writeTempDockerfile(t, "FROM alpine")
	_, stderr, _ := runHarden(t,
		[]string{"--api-url", srv.URL, "--timeout", "20ms"},
		nil, tmpFile)
	if !strings.Contains(stderr, "20ms") {
		t.Errorf("F65 EC13: timeout message must use duration string '20ms'; got: %q", stderr)
	}
}

// EC65_14: ci init --timeout -1s --platform gitlab → exits 0 (ci init ignores timeout)
func TestF65_EC14_CiInit_NegativeTimeout_ExitZero(t *testing.T) {
	root := cmd.NewRootCmd()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"--timeout", "-1s", "ci", "init", "--platform", "gitlab"})
	err := root.Execute()
	if err != nil {
		t.Errorf("F65 EC14: 'ci init --timeout -1s --platform gitlab' must exit 0; got err: %v", err)
	}
}

// EC65_15: directory as Dockerfile arg with valid URL and positive timeout → Code: 1, directory message
func TestF65_EC15_DirectoryArg_ValidUrlAndTimeout_DirectoryError(t *testing.T) {
	srv := hardenServer(t, 200, mockHardenResponse("FROM alpine"))
	defer srv.Close()

	dirPath := t.TempDir()
	_, stderr, err := runHarden(t,
		[]string{"--api-url", srv.URL, "--timeout", "30s"},
		nil, dirPath)
	if exitCode(err) != 1 {
		t.Errorf("F65 EC15: directory path should exit 1, got %d", exitCode(err))
	}
	if !strings.Contains(stderr, "dockerfile path is a directory, not a file:") {
		t.Errorf("F65 EC15: stderr must contain directory error; got: %q", stderr)
	}
}

// ---------------------------------------------------------------------------
// Feature #202 — L-44..L-47: "not verifiable offline" build verification state
// ---------------------------------------------------------------------------

const (
	f202OfflineHost = "dl-cdn.alpinelinux.org"
	f202StatusLine  = "Build verified: not verifiable offline (line 4: dl-cdn.alpinelinux.org has no offline cache)"
	f202BareLine    = "Build verified: not verifiable offline"
	f202Hardened    = "FROM alpine:3.20\nUSER nonroot\n"
)

// f202Run posts a response built from base + over to a fake server and returns
// stdout, stderr and the exit code.
func f202Run(t *testing.T, over map[string]interface{}) (string, string, int) {
	t.Helper()
	body := map[string]interface{}{
		"hardened_dockerfile":    f202Hardened,
		"findings":               nil,
		"suggested_dockerignore": nil,
		"verified":               nil,
		"verification_error":     nil,
		"sbom":                   nil,
		"sbom_error":             nil,
		"attestation":            nil,
		"attestation_error":      nil,
	}
	for k, v := range over {
		body[k] = v
	}
	b, _ := json.Marshal(body)
	srv := hardenServer(t, 200, string(b))
	defer srv.Close()
	path := writeTempDockerfile(t, "FROM alpine:3.20\n")
	stdout, stderr, err := runHarden(t, []string{"--api-url", srv.URL, "--api-key", "k"}, nil, path)
	return stdout, stderr, exitCode(err)
}

func f202Lines(s string) []string { return strings.Split(s, "\n") }

func f202HasLine(s, want string) bool {
	for _, l := range f202Lines(s) {
		if l == want {
			return true
		}
	}
	return false
}

func TestF202_L44_OfflineLine_ExactWithLineAndHost(t *testing.T) {
	_, stderr, _ := f202Run(t, map[string]interface{}{
		"verification_status":       "not_verifiable_offline",
		"verification_offline_line": 4,
		"verification_offline_host": f202OfflineHost,
	})
	if !f202HasLine(stderr, f202StatusLine) {
		t.Errorf("L-44: stderr must contain exact line %q; got: %q", f202StatusLine, stderr)
	}
	if strings.Contains(stderr, "Build verified: (not run)") {
		t.Errorf("L-44: the offline line must replace '(not run)'; got: %q", stderr)
	}
}

func TestF202_L44_OfflineLine_SitsInSupplyChainSection(t *testing.T) {
	_, stderr, _ := f202Run(t, map[string]interface{}{
		"verification_status":       "not_verifiable_offline",
		"verification_offline_line": 4,
		"verification_offline_host": f202OfflineHost,
	})
	i := strings.Index(stderr, "--- Supply Chain ---")
	j := strings.Index(stderr, f202StatusLine)
	k := strings.Index(stderr, "SBOM: (not run)")
	if i < 0 || j < i || k < j {
		t.Errorf("L-44: offline line must sit between the Supply Chain header and the SBOM line; got: %q", stderr)
	}
}

func TestF202_L45_OfflineLine_FallbackWhenLineOrHostMissing(t *testing.T) {
	cases := []struct {
		name string
		over map[string]interface{}
	}{
		{"both absent", map[string]interface{}{}},
		{"both null", map[string]interface{}{"verification_offline_line": nil, "verification_offline_host": nil}},
		{"line null", map[string]interface{}{"verification_offline_line": nil, "verification_offline_host": f202OfflineHost}},
		{"host null", map[string]interface{}{"verification_offline_line": 4, "verification_offline_host": nil}},
		{"host empty", map[string]interface{}{"verification_offline_line": 4, "verification_offline_host": ""}},
		{"line absent", map[string]interface{}{"verification_offline_host": f202OfflineHost}},
		{"host absent", map[string]interface{}{"verification_offline_line": 4}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			over := map[string]interface{}{"verification_status": "not_verifiable_offline"}
			for k, v := range c.over {
				over[k] = v
			}
			_, stderr, _ := f202Run(t, over)
			if !f202HasLine(stderr, f202BareLine) {
				t.Errorf("L-45: stderr must contain exact line %q; got: %q", f202BareLine, stderr)
			}
			if strings.Contains(stderr, "(not run)\nSBOM") || strings.Contains(stderr, "Build verified: (not run)") {
				t.Errorf("L-45: '(not run)' must not be printed for the offline status; got: %q", stderr)
			}
		})
	}
}

// L-46: for every other status, and for an older server without the field,
// stdout and stderr are what today's code prints.
func TestF202_L46_OtherStatuses_ByteIdentical(t *testing.T) {
	verifiedErr := "Build verification failed"
	cases := []struct {
		name       string
		over       map[string]interface{}
		wantVerify string
	}{
		{"verified true", map[string]interface{}{"verified": true, "verification_status": "verified"}, "Build verified: true\n"},
		{"verified false", map[string]interface{}{"verified": false, "verification_error": verifiedErr, "verification_status": "failed"},
			"Build verified: false\n  Verification error: " + verifiedErr + "\n"},
		{"disabled", map[string]interface{}{"verification_status": "disabled"}, "Build verified: (not run)\n"},
		{"old server true", map[string]interface{}{"verified": true}, "Build verified: true\n"},
		{"old server false", map[string]interface{}{"verified": false, "verification_error": verifiedErr},
			"Build verified: false\n  Verification error: " + verifiedErr + "\n"},
		{"old server not run", map[string]interface{}{}, "Build verified: (not run)\n"},
		{"offline fields without offline status", map[string]interface{}{
			"verification_status": "disabled", "verification_offline_line": 4, "verification_offline_host": f202OfflineHost,
		}, "Build verified: (not run)\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stdout, stderr, _ := f202Run(t, c.over)
			if stdout != f202Hardened {
				t.Errorf("L-46: stdout must be the hardened Dockerfile only; got: %q", stdout)
			}
			want := "\n--- Supply Chain ---\n" + c.wantVerify + "SBOM: (not run)\n"
			if !strings.Contains(stderr, want) {
				t.Errorf("L-46: stderr must contain %q; got: %q", want, stderr)
			}
			if strings.Contains(stderr, "not verifiable offline") {
				t.Errorf("L-46: must not print the offline text; got: %q", stderr)
			}
		})
	}
}

func TestF202_L46_StdoutUnchangedByOfflineStatus(t *testing.T) {
	stdout, _, _ := f202Run(t, map[string]interface{}{
		"verification_status":       "not_verifiable_offline",
		"verification_offline_line": 4,
		"verification_offline_host": f202OfflineHost,
	})
	if stdout != f202Hardened {
		t.Errorf("L-46: stdout must be the hardened Dockerfile only; got: %q", stdout)
	}
}

func TestF202_L47_ExitCode_SameAsDisabled(t *testing.T) {
	findings := []map[string]interface{}{
		{"rule": "HARD-X", "severity": "critical", "message": "m", "stage_idx": 0},
	}
	for _, failOn := range []string{"none", "high", "critical"} {
		t.Run("fail-on "+failOn, func(t *testing.T) {
			run := func(status string) int {
				body := map[string]interface{}{
					"hardened_dockerfile": f202Hardened, "findings": findings,
					"verified": nil, "verification_error": nil,
					"verification_status": status,
				}
				if status == "not_verifiable_offline" {
					body["verification_offline_line"] = 4
					body["verification_offline_host"] = f202OfflineHost
				}
				b, _ := json.Marshal(body)
				srv := hardenServer(t, 200, string(b))
				defer srv.Close()
				path := writeTempDockerfile(t, "FROM alpine:3.20\n")
				_, _, err := runHarden(t, []string{"--api-url", srv.URL, "--api-key", "k"},
					[]string{"--fail-on", failOn}, path)
				return exitCode(err)
			}
			if got, want := run("not_verifiable_offline"), run("disabled"); got != want {
				t.Errorf("L-47: exit code %d for offline must equal %d for disabled", got, want)
			}
		})
	}
}

func TestF202_L47_StdoutNeverContainsPkgDev(t *testing.T) {
	stdout, _, _ := f202Run(t, map[string]interface{}{
		"verification_status":       "not_verifiable_offline",
		"verification_offline_line": 4,
		"verification_offline_host": f202OfflineHost,
	})
	if strings.Contains(stdout, "pkg.dev") {
		t.Errorf("L-47: stdout must never contain pkg.dev; got: %q", stdout)
	}
}
