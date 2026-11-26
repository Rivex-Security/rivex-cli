// Feature #223 — CLI text for the `too_large` SBOM status (spec B27, B30).
// All dashes are U+2014 with a space on each side.

package cmd_test

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	f223Hardened = "FROM node:22\nUSER node\n"
	f223Generic  = "SBOM: skipped — the image is over the size limit."
	f223RefOnly  = "SBOM: skipped — node:22 is over the size limit."
	f223Sized    = "SBOM: skipped — node:22 is 408 MB compressed, over the size limit."
	f223Slim     = f223Sized + " Slim variants such as node:22-slim fit."
)

// f223Run runs `harden` against a fake API whose response is the base body plus `over`.
func f223Run(t *testing.T, over map[string]interface{}) (string, string, error) {
	t.Helper()
	var body map[string]interface{}
	if err := json.Unmarshal([]byte(mockHardenResponse(f223Hardened)), &body); err != nil {
		t.Fatal(err)
	}
	for k, v := range over {
		body[k] = v
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	srv := hardenServer(t, 200, string(b))
	defer srv.Close()
	return runHarden(t, []string{"--api-url", srv.URL}, nil, writeTempDockerfile(t, "FROM node:22\n"))
}

func f223SbomLine(stderr string) string {
	for _, l := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(l, "SBOM: ") {
			return l
		}
	}
	return ""
}

func TestF223_B27_TooLargeText(t *testing.T) {
	cases := []struct {
		name   string
		detail interface{} // nil = JSON null
		want   string
	}{
		{"size and slim", "node:22, 408 MB compressed, node:22-slim", f223Slim},
		{"size", "node:22, 408 MB compressed", f223Sized},
		{"ref only", "node:22", f223RefOnly},
		{"null", nil, f223Generic},
		{"empty", "", f223Generic},
		{"bad size", "node:22, big", f223RefOnly},
		{"size with junk prefix", "node:22, about 408 MB compressed", f223RefOnly},
		{"size with junk suffix", "node:22, 408 MB compressed or so", f223RefOnly},
		{"empty third part", "node:22, 408 MB compressed, ", f223Sized},
		{"four parts", "node:22, 408 MB compressed, a, b", f223RefOnly},
		{"empty ref", ", 408 MB compressed", f223Generic},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stdout, stderr, err := f223Run(t, map[string]interface{}{
				"sbom_error":  "SBOM skipped: image too large",
				"sbom_status": "too_large",
				"sbom_detail": c.detail,
			})
			if err != nil {
				t.Fatalf("exit must stay 0; got %v", err)
			}
			if stdout != f223Hardened {
				t.Errorf("stdout must be the hardened Dockerfile only; got %q", stdout)
			}
			if got := f223SbomLine(stderr); got != c.want {
				t.Errorf("SBOM line = %q, want %q", got, c.want)
			}
			if strings.Contains(stderr, "SBOM: (not run)") || strings.Contains(strings.ToLower(stderr), "try again") {
				t.Errorf("too_large must not print (not run) or try again; got %q", stderr)
			}
		})
	}
}

func TestF223_B27_DetailAbsent(t *testing.T) {
	_, stderr, _ := f223Run(t, map[string]interface{}{"sbom_status": "too_large"})
	if got := f223SbomLine(stderr); got != f223Generic {
		t.Errorf("SBOM line = %q, want %q", got, f223Generic)
	}
}

// B30: every other status, and an older server without the field, prints today's line.
func TestF223_B30_OtherStatusesStayNotRun(t *testing.T) {
	for _, status := range []interface{}{"disabled", "failed", "busy", "timeout", "unresolved", "blocked", nil} {
		_, stderr, err := f223Run(t, map[string]interface{}{
			"sbom_status": status, "sbom_detail": "node:22, 408 MB compressed",
		})
		if err != nil {
			t.Fatalf("status %v: %v", status, err)
		}
		if got := f223SbomLine(stderr); got != "SBOM: (not run)" {
			t.Errorf("status %v: SBOM line = %q, want (not run)", status, got)
		}
	}
}

// B30: exit codes are unchanged — --fail-on still exits 4 after the too_large line.
func TestF223_B30_FailOnStillExits4(t *testing.T) {
	body := `{"hardened_dockerfile":"FROM node:22\n","findings":[{"rule":"r","severity":"high","message":"m","stage_idx":0,"injected":false}],` +
		`"sbom":null,"sbom_status":"too_large","sbom_detail":"node:22"}`
	srv := hardenServer(t, 200, body)
	defer srv.Close()
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, []string{"--fail-on", "high"},
		writeTempDockerfile(t, "FROM node:22\n"))
	if exitCode(err) != 4 {
		t.Errorf("exit code = %d, want 4", exitCode(err))
	}
	if got := f223SbomLine(stderr); got != f223RefOnly {
		t.Errorf("SBOM line = %q, want %q", got, f223RefOnly)
	}
}
