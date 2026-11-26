// RIVEX_API_KEY supplies the API key when neither --api-key nor --token is given, so the key
// stays off the command line. An explicit flag always wins.

package cmd_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestApiKeyEnv_Precedence(t *testing.T) {
	for _, c := range []struct {
		name, env    string
		flags        []string
		wantKey      string
		wantAuthHead string
	}{
		{"env only", "envkey", nil, "envkey", ""},
		{"--api-key wins over env", "envkey", []string{"--api-key", "flagkey"}, "flagkey", ""},
		{"--token wins over env", "envkey", []string{"--token", "jwt"}, "", "Bearer jwt"},
		{"empty env sends nothing", "", nil, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("RIVEX_API_KEY", c.env)
			var gotKey, gotAuth string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotKey, gotAuth = r.Header.Get("X-API-Key"), r.Header.Get("Authorization")
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, mockHardenResponse("FROM alpine"))
			}))
			defer srv.Close()

			args := append([]string{"--api-url", srv.URL}, c.flags...)
			if _, _, err := runHarden(t, args, nil, writeTempDockerfile(t, "FROM alpine")); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotKey != c.wantKey || gotAuth != c.wantAuthHead {
				t.Errorf("X-API-Key = %q, Authorization = %q; want %q, %q", gotKey, gotAuth, c.wantKey, c.wantAuthHead)
			}
		})
	}
}
