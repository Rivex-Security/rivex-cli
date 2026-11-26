// Tests for Feature #219 — CLI: RIVEX_REGISTRY_AUTH (spec L1–L6).
//
// Black-box tests through the Cobra command (package cmd_test). parseRegistryAuth itself is
// covered in f219_parse_test.go (package cmd).
//
// FAIL before implementation: harden never reads RIVEX_REGISTRY_AUTH, so no request carries
// registry_auth and a malformed value is not rejected.
package cmd_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/Rivex-Security/rivex-cli/cmd"
)

const envRegistryAuth = "RIVEX_REGISTRY_AUTH"

// capture records every request body the fake API receives.
type f219Capture struct {
	mu     sync.Mutex
	bodies []map[string]json.RawMessage
}

func (c *f219Capture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.bodies)
}

func f219Server(t *testing.T, status int, body string) (*httptest.Server, *f219Capture) {
	t.Helper()
	c := &f219Capture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]json.RawMessage
		_ = json.Unmarshal(raw, &m)
		c.mu.Lock()
		c.bodies = append(c.bodies, m)
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, c
}

func f219Harden(t *testing.T, srvURL string, env *string, extraRoot []string, arg string) (string, string, error) {
	t.Helper()
	if env == nil {
		t.Setenv(envRegistryAuth, "")
		os.Unsetenv(envRegistryAuth)
	} else {
		t.Setenv(envRegistryAuth, *env)
	}
	root := append([]string{"--api-url", srvURL, "--token", "x"}, extraRoot...)
	return runHarden(t, root, nil, arg)
}

func strp(s string) *string { return &s }

type authEntry struct {
	Host     string `json:"host"`
	Username string `json:"username"`
	Secret   string `json:"secret"`
}

// L1 — unset, empty or whitespace-only: no registry_auth key at all.
func TestF219_L1_NoRegistryAuthKeyWhenEnvUnsetOrBlank(t *testing.T) {
	cases := map[string]*string{"unset": nil, "empty": strp(""), "spaces": strp("   "), "newlines": strp("\n\t\n")}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			srv, cap := f219Server(t, 200, mockHardenResponse("FROM alpine\n"))
			file := writeTempDockerfile(t, "FROM alpine\n")
			_, stderr, err := f219Harden(t, srv.URL, env, nil, file)
			if exitCode(err) != 0 {
				t.Fatalf("want exit 0, got %d: %s", exitCode(err), stderr)
			}
			if cap.count() != 1 {
				t.Fatalf("want 1 request, got %d", cap.count())
			}
			if _, ok := cap.bodies[0]["registry_auth"]; ok {
				t.Errorf("registry_auth key present: %v", cap.bodies[0])
			}
			if _, ok := cap.bodies[0]["dockerfile"]; !ok {
				t.Error("dockerfile key missing")
			}
		})
	}
}

// L2 — space or newline separated entries, first '=' and first ':' split, order kept.
func TestF219_L2_EntriesParsedInOrder(t *testing.T) {
	want := []authEntry{
		{"ghcr.io", "me", "tok1"},
		{"quay.io", "bot+x", "a:b=c"},
	}
	for name, env := range map[string]string{
		"spaces":   "ghcr.io=me:tok1 quay.io=bot+x:a:b=c",
		"newlines": "ghcr.io=me:tok1\nquay.io=bot+x:a:b=c\n",
		"mixed":    "  ghcr.io=me:tok1 \n quay.io=bot+x:a:b=c  ",
	} {
		t.Run(name, func(t *testing.T) {
			srv, cap := f219Server(t, 200, mockHardenResponse("FROM alpine\n"))
			file := writeTempDockerfile(t, "FROM alpine\n")
			_, stderr, err := f219Harden(t, srv.URL, strp(env), nil, file)
			if exitCode(err) != 0 {
				t.Fatalf("want exit 0, got %d: %s", exitCode(err), stderr)
			}
			if cap.count() != 1 {
				t.Fatalf("want 1 request, got %d", cap.count())
			}
			raw, ok := cap.bodies[0]["registry_auth"]
			if !ok {
				t.Fatal("registry_auth missing from request body")
			}
			var got []authEntry
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatalf("bad registry_auth JSON %s: %v", raw, err)
			}
			if len(got) != len(want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
				}
			}
		})
	}
}

func TestF219_L2_RequestKeysAreExactlyHostUsernameSecret(t *testing.T) {
	srv, cap := f219Server(t, 200, mockHardenResponse("FROM alpine\n"))
	file := writeTempDockerfile(t, "FROM alpine\n")
	if _, stderr, err := f219Harden(t, srv.URL, strp("ghcr.io=me:tok1"), nil, file); exitCode(err) != 0 {
		t.Fatalf("exit %d: %s", exitCode(err), stderr)
	}
	var generic []map[string]interface{}
	if err := json.Unmarshal(cap.bodies[0]["registry_auth"], &generic); err != nil || len(generic) != 1 {
		t.Fatalf("registry_auth not a 1-element list: %s", cap.bodies[0]["registry_auth"])
	}
	if len(generic[0]) != 3 {
		t.Errorf("entry keys = %v, want host, username, secret", generic[0])
	}
}

// L3 — malformed entries: exit 1, exact message, no HTTP request, no value in stderr.
func TestF219_L3_MalformedEntries(t *testing.T) {
	cases := []struct {
		env string
		n   int
	}{
		{"ghcr.io", 1},
		{"ghcr.io=tok", 1},
		{"=me:tok", 1},
		{"ghcr.io=:tok", 1},
		{"ghcr.io=me:", 1},
		{"ghcr.io=me:ok quay.io", 2},
		{"ghcr.io=me:ok\nquay.io=bot\ndocker.io=a:b", 2},
	}
	for _, c := range cases {
		t.Run(c.env, func(t *testing.T) {
			srv, cap := f219Server(t, 200, mockHardenResponse("FROM alpine\n"))
			file := writeTempDockerfile(t, "FROM alpine\n")
			_, stderr, err := f219Harden(t, srv.URL, strp(c.env), nil, file)
			if exitCode(err) != 1 {
				t.Fatalf("want exit 1, got %d (err=%v)", exitCode(err), err)
			}
			want := "error: RIVEX_REGISTRY_AUTH entry " + string(rune('0'+c.n)) + " is malformed; expected host=username:secret\n"
			if stderr != want {
				t.Errorf("stderr = %q, want %q", stderr, want)
			}
			if cap.count() != 0 {
				t.Errorf("want no HTTP request, got %d", cap.count())
			}
		})
	}
}

func TestF219_L3_StderrNeverEchoesTheValue(t *testing.T) {
	srv, cap := f219Server(t, 200, mockHardenResponse("FROM alpine\n"))
	file := writeTempDockerfile(t, "FROM alpine\n")
	_, stderr, err := f219Harden(t, srv.URL, strp("ghcr.io=SUPERSECRET123"), nil, file)
	if exitCode(err) != 1 {
		t.Fatalf("want exit 1, got %d", exitCode(err))
	}
	for _, leak := range []string{"SUPERSECRET123", "SUPERSECRET", "ghcr.io"} {
		if strings.Contains(stderr, leak) {
			t.Errorf("stderr leaks %q: %q", leak, stderr)
		}
	}
	if err != nil && strings.Contains(err.Error(), "SUPERSECRET123") {
		t.Errorf("error value leaks the secret: %v", err)
	}
	if cap.count() != 0 {
		t.Errorf("want no HTTP request")
	}
}

// L4 — parsed after the existing flag checks, before the Dockerfile is read.
func TestF219_L4_ParsedBeforeDockerfileIsRead(t *testing.T) {
	srv, cap := f219Server(t, 200, mockHardenResponse("FROM alpine\n"))
	_, stderr, err := f219Harden(t, srv.URL, strp("ghcr.io"), nil, "/nonexistent/Dockerfile.f219")
	if exitCode(err) != 1 {
		t.Fatalf("want exit 1, got %d", exitCode(err))
	}
	if !strings.Contains(stderr, "RIVEX_REGISTRY_AUTH entry 1 is malformed") {
		t.Errorf("want the malformed-entry error before the file read; stderr = %q", stderr)
	}
	if strings.Contains(stderr, "dockerfile not found") {
		t.Errorf("Dockerfile was read before the env var was parsed: %q", stderr)
	}
	if cap.count() != 0 {
		t.Error("unexpected HTTP request")
	}
}

func TestF219_L4_ExistingFlagChecksStillWin(t *testing.T) {
	srv, _ := f219Server(t, 200, mockHardenResponse("FROM alpine\n"))
	t.Setenv(envRegistryAuth, "ghcr.io")
	file := writeTempDockerfile(t, "FROM alpine\n")
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL, "--token", "x"}, []string{"--fail-on", "bogus"}, file)
	if exitCode(err) != 1 {
		t.Fatalf("want exit 1, got %d", exitCode(err))
	}
	if !strings.Contains(stderr, "--fail-on") || strings.Contains(stderr, "RIVEX_REGISTRY_AUTH") {
		t.Errorf("--fail-on check must run first; stderr = %q", stderr)
	}
}

func TestF219_L4_ValidValueDoesNotDisturbMissingFileError(t *testing.T) {
	srv, _ := f219Server(t, 200, mockHardenResponse("FROM alpine\n"))
	_, stderr, err := f219Harden(t, srv.URL, strp("ghcr.io=me:tok1"), nil, "/nonexistent/Dockerfile.f219")
	if exitCode(err) != 1 || !strings.Contains(stderr, "dockerfile not found") {
		t.Errorf("want the file-not-found error, got exit %d: %q", exitCode(err), stderr)
	}
}

// L5 — no flag; documented.
func TestF219_L5_NoRegistryAuthFlag(t *testing.T) {
	root := cmd.NewRootCmd()
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		check := func(f *pflag.Flag) {
			if strings.Contains(strings.ToLower(f.Name), "registry") {
				t.Errorf("command %q has flag --%s; credentials must come from the environment only", c.Name(), f.Name)
			}
		}
		c.Flags().VisitAll(check)
		c.PersistentFlags().VisitAll(check)
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

func TestF219_L5_HelpDoesNotMentionAFlag(t *testing.T) {
	root := cmd.NewRootCmd()
	out := &strings.Builder{}
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{"harden", "--help"})
	_ = root.Execute()
	help := out.String()
	if strings.Contains(help, "--registry-auth") || strings.Contains(help, "--registry") {
		t.Errorf("help mentions a registry flag:\n%s", help)
	}
}

func TestF219_L6_ServerRejectionExits3(t *testing.T) {
	for _, status := range []int{400, 422} {
		srv, cap := f219Server(t, status, `{"detail":"registry credentials are turned off on this server"}`)
		file := writeTempDockerfile(t, "FROM alpine\n")
		_, stderr, err := f219Harden(t, srv.URL, strp("ghcr.io=me:shortish-token"), nil, file)
		if exitCode(err) != 3 {
			t.Errorf("status %d: want exit 3, got %d", status, exitCode(err))
		}
		if cap.count() != 1 {
			t.Errorf("status %d: want the request to be sent once, got %d", status, cap.count())
		}
		if strings.Contains(stderr, "shortish-token") {
			t.Errorf("status %d: stderr leaks the secret", status)
		}
	}
}
