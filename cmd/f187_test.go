package cmd_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Rivex-Security/rivex-cli/cmd"
)

// F187 — domain move. These tests mutate http.DefaultTransport, so none may call t.Parallel().

type recordingTransport struct {
	requests []*http.Request
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.requests = append(r.requests, req)
	body := `{"hardened_dockerfile":"FROM scratch\n","findings":[]}`
	return &http.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func swapDefaultTransport(t *testing.T) *recordingTransport {
	t.Helper()
	rec := &recordingTransport{}
	orig := http.DefaultTransport
	http.DefaultTransport = rec
	t.Cleanup(func() { http.DefaultTransport = orig })
	return rec
}

// B7 (spec): the --api-url default is the production API host.
func TestF187_B7_ApiUrlDefaultIsProductionHost(t *testing.T) {
	root := cmd.NewRootCmd()
	f := root.PersistentFlags().Lookup("api-url")
	if f == nil {
		t.Fatal("--api-url flag not registered")
	}
	if f.DefValue != "https://api.rivexsecurity.com" {
		t.Errorf("--api-url default = %q, want https://api.rivexsecurity.com", f.DefValue)
	}
}

// B8 (spec): with no --api-url, harden POSTs once to the production host.
func TestF187_B8_HardenWithoutApiUrl_PostsToProductionHost(t *testing.T) {
	rec := swapDefaultTransport(t)
	file := writeTempDockerfile(t, "FROM alpine\n")
	_, stderr, err := runHarden(t, []string{"--token", "x"}, nil, file)
	if exitCode(err) != 0 {
		t.Fatalf("want exit 0, got %d; stderr: %s", exitCode(err), stderr)
	}
	if len(rec.requests) != 1 {
		t.Fatalf("want exactly 1 request, got %d", len(rec.requests))
	}
	req := rec.requests[0]
	if req.Method != http.MethodPost {
		t.Errorf("method = %s, want POST", req.Method)
	}
	if got := req.URL.String(); got != "https://api.rivexsecurity.com/v1/harden" {
		t.Errorf("URL = %q, want https://api.rivexsecurity.com/v1/harden", got)
	}
}

// Control: an explicit --api-url is honoured, proving the transport swap observes the flag.
func TestF187_B8_HardenWithExplicitApiUrl_PostsToThatHost(t *testing.T) {
	rec := swapDefaultTransport(t)
	file := writeTempDockerfile(t, "FROM alpine\n")
	_, stderr, err := runHarden(t, []string{"--token", "x", "--api-url", "http://example.invalid"}, nil, file)
	if exitCode(err) != 0 {
		t.Fatalf("want exit 0, got %d; stderr: %s", exitCode(err), stderr)
	}
	if len(rec.requests) != 1 {
		t.Fatalf("want exactly 1 request, got %d", len(rec.requests))
	}
	if got := rec.requests[0].URL.String(); got != "http://example.invalid/v1/harden" {
		t.Errorf("URL = %q, want http://example.invalid/v1/harden", got)
	}
}
