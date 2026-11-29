// Feature #229 — the allowance_used text: this month's verified builds are used up.

package cmd_test

import (
	"encoding/json"
	"strings"
	"testing"
)

func f229Body(t *testing.T, over map[string]interface{}) string {
	t.Helper()
	var base map[string]interface{}
	_ = json.Unmarshal([]byte(mockHardenResponse("FROM alpine\n")), &base)
	base["verified"] = nil
	base["verification_error"] = nil
	base["verification_status"] = "allowance_used"
	for k, v := range over {
		base[k] = v
	}
	b, _ := json.Marshal(base)
	return string(b)
}

func TestF229_AllowanceUsedText(t *testing.T) {
	cases := []struct {
		name string
		over map[string]interface{}
		want string
	}{
		{"limit and renewal", map[string]interface{}{
			"verification_allowance_limit": 5, "verification_allowance_renews_on": "2026-12-01"},
			"Build verification: not run — this month's verified builds are used up (5 of 5). They renew on December 1, 2026."},
		{"january", map[string]interface{}{
			"verification_allowance_limit": 50, "verification_allowance_renews_on": "2027-01-01"},
			"Build verification: not run — this month's verified builds are used up (50 of 50). They renew on January 1, 2027."},
		{"no fields", map[string]interface{}{},
			"Build verification: not run — this month's verified builds are used up."},
		{"bad date", map[string]interface{}{
			"verification_allowance_limit": 5, "verification_allowance_renews_on": "<b>soon</b>"},
			"Build verification: not run — this month's verified builds are used up (5 of 5)."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := hardenServer(t, 200, f229Body(t, c.over))
			defer srv.Close()
			_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, writeTempDockerfile(t, "FROM alpine\n"))
			if exitCode(err) != 0 {
				t.Fatalf("exit %d, want 0 (not a failure)", exitCode(err))
			}
			got := f228VerificationLine(stderr)
			if got != c.want {
				t.Errorf("got  %q\nwant %q", got, c.want)
			}
			if strings.Contains(strings.ToLower(got), "fail") {
				t.Error("allowance_used must not read as a failure")
			}
		})
	}
}

func TestF229_AllowanceUsedKeepsFailOnExitCode(t *testing.T) {
	body := f229Body(t, map[string]interface{}{
		"findings":                     []map[string]interface{}{{"rule": "r", "severity": "high", "message": "m"}},
		"verification_allowance_limit": 5,
	})
	srv := hardenServer(t, 200, body)
	defer srv.Close()
	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, []string{"--fail-on", "high"}, writeTempDockerfile(t, "FROM alpine\n"))
	if exitCode(err) != 4 {
		t.Fatalf("exit %d, want 4", exitCode(err))
	}
}
