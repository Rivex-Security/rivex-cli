// Feature #230 — `rivex harden --verify-build[=true|false]`, RIVEX_VERIFY_BUILD and CI detection.

package cmd_test

import (
	"os"
	"strings"
	"testing"
)

// The CI variables are cleared for the whole package: the self-hosted runner sets CI=true, and the
// harden tests written before #230 expect a hand-run default (verification on, --build-context sent).
func TestMain(m *testing.M) {
	for _, k := range f230EnvVars {
		os.Unsetenv(k)
	}
	os.Exit(m.Run())
}

var f230EnvVars = []string{"CI", "TF_BUILD", "JENKINS_URL", "RIVEX_VERIFY_BUILD"}

const (
	f230SkippedText = "Build verification: not run — skipped for this run."
	f230CIText      = "Build verification: not run — skipped in CI. To build it in the sandbox, add --verify-build (uses one of this month's verified builds)."
)

// f230Run runs harden against a recording server with env set (others cleared) and returns the request
// bodies, stderr and the error.
func f230Run(t *testing.T, env map[string]string, flags []string, over map[string]interface{}) ([]map[string]interface{}, string, error) {
	t.Helper()
	for _, k := range f230EnvVars {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	srv, bodies := f228Server(t, over)
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, flags, writeTempDockerfile(t, "FROM alpine\n"))
	return *bodies, stderr, err
}

func f230Sent(t *testing.T, bodies []map[string]interface{}) bool {
	t.Helper()
	if len(bodies) != 1 {
		t.Fatalf("want 1 request, got %d", len(bodies))
	}
	v, ok := bodies[0]["verify_build"]
	if !ok {
		t.Fatalf("request has no verify_build field: %v", bodies[0])
	}
	b, ok := v.(bool)
	if !ok {
		t.Fatalf("verify_build is %T, want a bool", v)
	}
	return b
}

func TestF230_DefaultPerEnvironment(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"none", nil, true},
		{"CI=true", map[string]string{"CI": "true"}, false},
		{"CI=1", map[string]string{"CI": "1"}, false},
		{"CI=TRUE", map[string]string{"CI": "TRUE"}, false},
		{"CI=false", map[string]string{"CI": "false"}, true},
		{"CI=0", map[string]string{"CI": "0"}, true},
		{"CI empty", map[string]string{"CI": ""}, true},
		{"TF_BUILD", map[string]string{"TF_BUILD": "True"}, false},
		{"JENKINS_URL", map[string]string{"JENKINS_URL": "https://jenkins.example.com/"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bodies, stderr, err := f230Run(t, c.env, nil, nil)
			if exitCode(err) != 0 {
				t.Fatalf("exit %d; stderr: %s", exitCode(err), stderr)
			}
			if got := f230Sent(t, bodies); got != c.want {
				t.Errorf("verify_build = %v, want %v", got, c.want)
			}
		})
	}
}

func TestF230_Precedence(t *testing.T) {
	cases := []struct {
		name  string
		env   map[string]string
		flags []string
		want  bool
	}{
		{"flag on in CI", map[string]string{"CI": "true"}, []string{"--verify-build"}, true},
		{"flag =true in CI", map[string]string{"CI": "true"}, []string{"--verify-build=true"}, true},
		{"flag =false by hand", nil, []string{"--verify-build=false"}, false},
		{"env true in CI", map[string]string{"CI": "true", "RIVEX_VERIFY_BUILD": "true"}, nil, true},
		{"env false by hand", map[string]string{"RIVEX_VERIFY_BUILD": "false"}, nil, false},
		{"env true in Jenkins", map[string]string{"JENKINS_URL": "x", "RIVEX_VERIFY_BUILD": "true"}, nil, true},
		{"flag beats env (off)", map[string]string{"RIVEX_VERIFY_BUILD": "true"}, []string{"--verify-build=false"}, false},
		{"flag beats env (on)", map[string]string{"RIVEX_VERIFY_BUILD": "false", "CI": "true"}, []string{"--verify-build"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bodies, stderr, err := f230Run(t, c.env, c.flags, nil)
			if exitCode(err) != 0 {
				t.Fatalf("exit %d; stderr: %s", exitCode(err), stderr)
			}
			if got := f230Sent(t, bodies); got != c.want {
				t.Errorf("verify_build = %v, want %v", got, c.want)
			}
		})
	}
}

func TestF230_InvalidEnvValueIsExit1BeforeAnyRequest(t *testing.T) {
	bodies, stderr, err := f230Run(t, map[string]string{"RIVEX_VERIFY_BUILD": "maybe"}, nil, nil)
	if exitCode(err) != 1 {
		t.Fatalf("exit %d, want 1; stderr: %s", exitCode(err), stderr)
	}
	if len(bodies) != 0 {
		t.Error("no request may be sent")
	}
	if !strings.Contains(stderr, "RIVEX_VERIFY_BUILD") {
		t.Errorf("stderr must name RIVEX_VERIFY_BUILD: %s", stderr)
	}
}

func TestF230_InvalidFlagValueIsExit1(t *testing.T) {
	bodies, _, err := f230Run(t, nil, []string{"--verify-build=maybe"}, nil)
	if exitCode(err) == 0 {
		t.Fatal("want a non-zero exit")
	}
	if len(bodies) != 0 {
		t.Error("no request may be sent")
	}
}

func TestF230_ContextNotSentWhenOff(t *testing.T) {
	dir := f228Tree(t, map[string]string{"backend/app.py": "print(1)\n"})
	cases := []struct {
		name  string
		env   map[string]string
		flags []string
	}{
		{"flag off", nil, []string{"--verify-build=false", "--build-context", dir}},
		{"CI", map[string]string{"CI": "true"}, []string{"--build-context", dir}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bodies, stderr, err := f230Run(t, c.env, c.flags, nil)
			if exitCode(err) != 0 {
				t.Fatalf("exit %d; stderr: %s", exitCode(err), stderr)
			}
			if f230Sent(t, bodies) {
				t.Error("verify_build must be false")
			}
			if _, ok := bodies[0]["build_context"]; ok {
				t.Error("build_context must not be sent when verification is off")
			}
			if strings.Contains(stderr, "Sending build context") {
				t.Error("must not say it sends the build context")
			}
			if !strings.Contains(stderr, "Build context not sent: build verification is off for this run.") {
				t.Errorf("stderr must say the build context is not sent:\n%s", stderr)
			}
		})
	}
}

func TestF230_ContextSentWhenOn(t *testing.T) {
	dir := f228Tree(t, map[string]string{"backend/app.py": "print(1)\n"})
	bodies, stderr, err := f230Run(t, map[string]string{"CI": "true"}, []string{"--verify-build", "--build-context", dir}, nil)
	if exitCode(err) != 0 {
		t.Fatalf("exit %d; stderr: %s", exitCode(err), stderr)
	}
	if !f230Sent(t, bodies) {
		t.Error("verify_build must be true")
	}
	if _, ok := bodies[0]["build_context"].(string); !ok {
		t.Error("build_context must be sent")
	}
}

func TestF230_NoContextNoteWithoutTheFlag(t *testing.T) {
	_, stderr, _ := f230Run(t, map[string]string{"CI": "true"}, nil, nil)
	if strings.Contains(stderr, "Build context not sent") {
		t.Errorf("no note when --build-context was not given:\n%s", stderr)
	}
}

func TestF230_SkippedText(t *testing.T) {
	skipped := map[string]interface{}{"verification_status": "skipped", "verified": nil}
	cases := []struct {
		name  string
		env   map[string]string
		flags []string
		want  string
	}{
		{"by hand", nil, []string{"--verify-build=false"}, f230SkippedText},
		{"CI", map[string]string{"CI": "true"}, nil, f230CIText},
		{"Azure", map[string]string{"TF_BUILD": "True"}, nil, f230CIText},
		{"Jenkins", map[string]string{"JENKINS_URL": "x"}, nil, f230CIText},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, stderr, err := f230Run(t, c.env, c.flags, skipped)
			if exitCode(err) != 0 {
				t.Fatalf("exit %d (skipped is not a failure)", exitCode(err))
			}
			if got := f228VerificationLine(stderr); got != c.want {
				t.Errorf("got  %q\nwant %q", got, c.want)
			}
		})
	}
}

func TestF230_SkippedKeepsFailOnExitCode(t *testing.T) {
	over := map[string]interface{}{
		"verification_status": "skipped",
		"findings":            []map[string]interface{}{{"rule": "r", "severity": "high", "message": "m"}},
	}
	_, _, err := f230Run(t, map[string]string{"CI": "true"}, []string{"--fail-on", "high"}, over)
	if exitCode(err) != 4 {
		t.Fatalf("exit %d, want 4", exitCode(err))
	}
}

func TestF230_HelpDocumentsTheFlag(t *testing.T) {
	stdout, _, _ := runHarden(t, nil, []string{"--help"}, "")
	for _, want := range []string{"--verify-build", "RIVEX_VERIFY_BUILD"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("harden --help must mention %s", want)
		}
	}
}

// rivex ci init: unchanged hardening line, plus a comment showing how to verify.
func TestF230_CIInitSnippetsShowVerifyBuild(t *testing.T) {
	for _, platform := range []string{"gitlab", "jenkins", "azure", "bitbucket"} {
		t.Run(platform, func(t *testing.T) {
			stdout, _, err := runCI(t, "init", "--platform", platform)
			if exitCode(err) != 0 {
				t.Fatalf("exit %d", exitCode(err))
			}
			var comment, harden string
			for _, l := range strings.Split(stdout, "\n") {
				s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "- "))
				if strings.HasPrefix(s, "#") && strings.Contains(s, "--verify-build --build-context .") {
					comment = s
				}
				if strings.HasPrefix(s, "./rivex harden ") {
					harden = s
				}
			}
			if comment == "" {
				t.Errorf("no comment line showing --verify-build --build-context .:\n%s", stdout)
			}
			if harden != "./rivex harden Dockerfile -o Dockerfile.hardened --api-url https://api.rivexsecurity.com" {
				t.Errorf("hardening line changed: %q", harden)
			}
		})
	}
}
