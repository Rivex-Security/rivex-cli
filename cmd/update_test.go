// Feature #231 — `rivex update`: download the latest release and check it against checksums.txt.
//
// A TLS httptest server stands in for github.com and a second one for GitHub's release-asset
// CDN; the binary to replace is a file in a temp dir.

package cmd_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/Rivex-Security/rivex-cli/cmd"
)

const f231Repo = "/Rivex-Security/rivex-cli"

// f231Fake is a fake GitHub (gh) plus a fake asset CDN (cdn).
type f231Fake struct {
	gh, cdn   *httptest.Server
	latest    string            // tag /releases/latest redirects to
	assets    map[string][]byte // served by the CDN, by asset name
	mu        sync.Mutex
	downloads int           // asset requests reaching gh or the CDN
	headers   []http.Header // every request's headers, both servers
	// latestLocation / assetLocation override the redirects when non-empty.
	latestLocation string
	latestStatus   int // when non-zero, /releases/latest answers this status instead of 302
	assetLocation  func(name string) string
	// serve overrides the CDN handler for one asset when non-nil.
	serve func(w http.ResponseWriter, name string) bool
}

func f231Sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// newF231Fake serves release `latest` holding the binary newBin and a matching checksums.txt.
func newF231Fake(t *testing.T, latest string, newBin []byte) *f231Fake {
	t.Helper()
	f := &f231Fake{latest: latest, assets: map[string][]byte{}}
	name := cmd.UpdateAssetName()
	f.assets[name] = newBin
	f.assets["checksums.txt"] = []byte(fmt.Sprintf("%s  rivex_other_os\n%s  %s\n", f231Sum([]byte("x")), f231Sum(newBin), name))
	record := func(r *http.Request) {
		f.mu.Lock()
		f.headers = append(f.headers, r.Header.Clone())
		f.mu.Unlock()
	}
	f.cdn = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		name := strings.TrimPrefix(r.URL.Path, "/asset/")
		f.mu.Lock()
		f.downloads++
		f.mu.Unlock()
		if f.serve != nil && f.serve(w, name) {
			return
		}
		b, ok := f.assets[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(f.cdn.Close)
	f.gh = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		switch {
		case r.URL.Path == f231Repo+"/releases/latest":
			loc := f.latestLocation
			if loc == "" {
				loc = f.gh.URL + f231Repo + "/releases/tag/" + f.latest
			}
			if f.latestStatus != 0 { // a non-redirect answer that still carries a Location
				w.Header().Set("Location", loc)
				w.WriteHeader(f.latestStatus)
				return
			}
			http.Redirect(w, r, loc, http.StatusFound)
		case strings.HasPrefix(r.URL.Path, f231Repo+"/releases/download/"+f.latest+"/"):
			f.mu.Lock()
			f.downloads++
			f.mu.Unlock()
			name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			loc := f.cdn.URL + "/asset/" + name
			if f.assetLocation != nil {
				loc = f.assetLocation(name)
			}
			http.Redirect(w, r, loc, http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.gh.Close)
	return f
}

// f231Exe writes a fake installed binary and returns its path.
func f231Exe(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "rivex")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	if err := os.WriteFile(exe, []byte("old binary"), 0o751); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(exe, 0o751); err != nil {
		t.Fatal(err)
	}
	return exe
}

// runF231 points the update at the fake, sets the running version and runs `rivex <args>`.
func runF231(t *testing.T, f *f231Fake, exe, version string, args ...string) (string, string, error) {
	t.Helper()
	restore := cmd.SetUpdateHooks(f.gh.URL+f231Repo, f.gh.Client(), []string{f.cdn.Listener.Addr().String()}, exe)
	defer restore()
	old := cmd.Version
	cmd.Version = version
	defer func() { cmd.Version = old }()
	root := cmd.NewRootCmd()
	var out, errb strings.Builder
	root.SetOut(&out)
	root.SetErr(&errb)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errb.String(), err
}

func f231ExitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var e *cmd.ExitError
	if !errors.As(err, &e) {
		t.Fatalf("error %v is not an ExitError", err)
	}
	return e.Code
}

// f231Untouched fails unless exe still holds the old binary with its mode and is alone in its dir.
func f231Untouched(t *testing.T, exe string) {
	t.Helper()
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "old binary" {
		t.Errorf("binary was replaced: %q", b)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(exe)
		if st.Mode().Perm() != 0o751 {
			t.Errorf("mode changed to %v", st.Mode().Perm())
		}
	}
	f231OnlyExe(t, exe)
}

// f231OnlyExe fails if the update left a temp file next to the binary.
func f231OnlyExe(t *testing.T, exe string) {
	t.Helper()
	entries, _ := os.ReadDir(filepath.Dir(exe))
	for _, e := range entries {
		if e.Name() != filepath.Base(exe) {
			t.Errorf("left %s next to the binary", e.Name())
		}
	}
}

func TestF231_UpdateReplacesBinaryAndKeepsMode(t *testing.T) {
	newBin := []byte("new binary v1.3.0")
	f := newF231Fake(t, "v1.3.0", newBin)
	exe := f231Exe(t)
	out, stderr, err := runF231(t, f, exe, "v1.2.0", "update")
	if err != nil {
		t.Fatalf("update failed: %v\nstderr: %s", err, stderr)
	}
	b, _ := os.ReadFile(exe)
	if string(b) != string(newBin) {
		t.Fatalf("binary = %q, want the new release", b)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(exe)
		if st.Mode().Perm() != 0o751 {
			t.Errorf("mode = %v, want 0751", st.Mode().Perm())
		}
		f231OnlyExe(t, exe)
	}
	if !strings.Contains(out, "v1.2.0") || !strings.Contains(out, "v1.3.0") {
		t.Errorf("output does not name both versions: %q", out)
	}
	if !strings.Contains(out, "checksums.txt") {
		t.Errorf("output does not say what was checked: %q", out)
	}
}

// v1.10.0 is newer than v1.9.0 (numeric, not string, comparison).
func TestF231_VersionsCompareNumerically(t *testing.T) {
	f := newF231Fake(t, "v1.10.0", []byte("new"))
	exe := f231Exe(t)
	if _, stderr, err := runF231(t, f, exe, "v1.9.0", "update"); err != nil {
		t.Fatalf("v1.9.0 -> v1.10.0 failed: %v\n%s", err, stderr)
	}
	if b, _ := os.ReadFile(exe); string(b) != "new" {
		t.Errorf("v1.9.0 was not updated to v1.10.0")
	}

	f = newF231Fake(t, "v1.9.0", []byte("older"))
	exe = f231Exe(t)
	out, _, err := runF231(t, f, exe, "v1.10.0", "update")
	if err != nil {
		t.Fatalf("v1.10.0 with latest v1.9.0: %v", err)
	}
	if !strings.Contains(out, "up to date") || f.downloads != 0 {
		t.Errorf("v1.10.0 must count as up to date against v1.9.0 (downloads=%d): %q", f.downloads, out)
	}
	f231Untouched(t, exe)
}

func TestF231_UpToDateDownloadsNothing(t *testing.T) {
	f := newF231Fake(t, "v1.3.0", []byte("new"))
	exe := f231Exe(t)
	out, _, err := runF231(t, f, exe, "v1.3.0", "update")
	if err != nil {
		t.Fatalf("up to date must exit 0: %v", err)
	}
	if !strings.Contains(out, "up to date") {
		t.Errorf("output = %q, want 'up to date'", out)
	}
	if f.downloads != 0 {
		t.Errorf("%d downloads, want none", f.downloads)
	}
	f231Untouched(t, exe)
}

func TestF231_CheckReportsVersionsOnly(t *testing.T) {
	for current, want := range map[string]string{
		"v1.2.0": "current: v1.2.0\nlatest: v1.3.0\nRun rivex update to install v1.3.0.\n",
		"v1.3.0": "current: v1.3.0\nlatest: v1.3.0\nrivex is up to date.\n",
		"dev":    "current: dev (development build)\nlatest: v1.3.0\n",
	} {
		f := newF231Fake(t, "v1.3.0", []byte("new"))
		exe := f231Exe(t)
		out, _, err := runF231(t, f, exe, current, "update", "--check")
		if err != nil {
			t.Fatalf("--check (%s) must exit 0: %v", current, err)
		}
		if out != want {
			t.Errorf("--check (%s) output = %q, want %q", current, out, want)
		}
		if f.downloads != 0 {
			t.Errorf("--check downloaded %d files", f.downloads)
		}
		f231Untouched(t, exe)
	}
}

func TestF231_DevBuildRefuses(t *testing.T) {
	f := newF231Fake(t, "v1.3.0", []byte("new"))
	exe := f231Exe(t)
	_, stderr, err := runF231(t, f, exe, "dev", "update")
	if f231ExitCode(t, err) == 0 {
		t.Fatal("a dev build must refuse to update")
	}
	if !strings.Contains(stderr, "development build") {
		t.Errorf("stderr = %q", stderr)
	}
	if len(f.headers) != 0 {
		t.Errorf("a dev build made %d requests", len(f.headers))
	}
	f231Untouched(t, exe)
}

// f231Fails runs an update that must fail with a non-zero exit, leave the binary untouched,
// and print want on stderr.
func f231Fails(t *testing.T, f *f231Fake, want string) {
	t.Helper()
	exe := f231Exe(t)
	_, stderr, err := runF231(t, f, exe, "v1.2.0", "update")
	if f231ExitCode(t, err) == 0 {
		t.Fatalf("update succeeded, want failure; stderr: %s", stderr)
	}
	if !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr, want)
	}
	if !strings.Contains(stderr, "not changed") {
		t.Errorf("stderr does not say the binary was left alone: %q", stderr)
	}
	f231Untouched(t, exe)
}

func TestF231_ChecksumMismatchLeavesBinary(t *testing.T) {
	f := newF231Fake(t, "v1.3.0", []byte("new"))
	f.assets[cmd.UpdateAssetName()] = []byte("tampered")
	f231Fails(t, f, "SHA-256")
}

func TestF231_MissingChecksumLineLeavesBinary(t *testing.T) {
	f := newF231Fake(t, "v1.3.0", []byte("new"))
	f.assets["checksums.txt"] = []byte(f231Sum([]byte("new")) + "  rivex_plan9_mips\n")
	f231Fails(t, f, "checksums.txt")
}

func TestF231_TruncatedDownloadLeavesBinary(t *testing.T) {
	f := newF231Fake(t, "v1.3.0", []byte("new binary, full length"))
	f.serve = func(w http.ResponseWriter, name string) bool {
		if name != cmd.UpdateAssetName() {
			return false
		}
		w.Header().Set("Content-Length", "1000")
		w.Write([]byte("new bin"))
		return true // the server closes the connection short of Content-Length
	}
	f231Fails(t, f, "download of "+cmd.UpdateAssetName()+" failed: unexpected EOF")
}

func TestF231_OversizeDownloadLeavesBinary(t *testing.T) {
	big := []byte(strings.Repeat("A", 4096))
	f := newF231Fake(t, "v1.3.0", big) // checksum matches: only the cap may stop it
	defer cmd.SetUpdateMaxBytes(1024)()
	f231Fails(t, f, "larger than")

	f = newF231Fake(t, "v1.3.0", big)
	f.serve = func(w http.ResponseWriter, name string) bool { // no Content-Length: streamed
		if name != cmd.UpdateAssetName() {
			return false
		}
		for i := 0; i < 4; i++ {
			w.Write(big[:1024])
			w.(http.Flusher).Flush()
		}
		return true
	}
	f231Fails(t, f, "larger than")
}

func TestF231_PlainHTTPRedirectRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("new")) }))
	defer plain.Close()
	f := newF231Fake(t, "v1.3.0", []byte("new"))
	// The plain server's address is on the allowlist, so only the scheme can refuse it.
	f.assetLocation = func(string) string { return plain.URL + "/asset" }
	exe := f231Exe(t)
	restore := cmd.SetUpdateHooks(f.gh.URL+f231Repo, f.gh.Client(), []string{f.cdn.Listener.Addr().String(), plain.Listener.Addr().String()}, exe)
	defer restore()
	old := cmd.Version
	cmd.Version = "v1.2.0"
	defer func() { cmd.Version = old }()
	root := cmd.NewRootCmd()
	var errb strings.Builder
	root.SetOut(&strings.Builder{})
	root.SetErr(&errb)
	root.SetArgs([]string{"update"})
	err := root.Execute()
	if f231ExitCode(t, err) == 0 {
		t.Fatal("an http:// redirect was followed")
	}
	if !strings.Contains(errb.String(), "not https") || !strings.Contains(errb.String(), "not changed") {
		t.Errorf("stderr = %q", errb.String())
	}
	f231Untouched(t, exe)
}

func TestF231_ForeignHostRedirectRefused(t *testing.T) {
	evil := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("evil")) }))
	defer evil.Close()
	f := newF231Fake(t, "v1.3.0", []byte("evil"))
	f.assetLocation = func(string) string { return evil.URL + "/asset" }
	f231Fails(t, f, "refusing redirect to host")

	// The latest-release redirect must stay on the fixed host too.
	f = newF231Fake(t, "v1.3.0", []byte("new"))
	f.latestLocation = evil.URL + f231Repo + "/releases/tag/v9.9.9"
	f231Fails(t, f, "latest")
}

func TestF231_NoCredentialsSentToGitHub(t *testing.T) {
	const secret = "rvx_secret_key_must_not_leave"
	t.Setenv("RIVEX_API_KEY", secret)
	f := newF231Fake(t, "v1.3.0", []byte("new"))
	exe := f231Exe(t)
	if _, stderr, err := runF231(t, f, exe, "v1.2.0", "--api-key", secret, "--token", secret, "update"); err != nil {
		t.Fatalf("update failed: %v\n%s", err, stderr)
	}
	if len(f.headers) == 0 {
		t.Fatal("no requests recorded")
	}
	for _, h := range f.headers {
		for k, vs := range h {
			if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "X-API-Key") {
				t.Errorf("request carried %s", k)
			}
			for _, v := range vs {
				if strings.Contains(v, secret) {
					t.Errorf("header %s carries the key", k)
				}
			}
		}
	}
}

func TestF231_UnwritableTargetGivesManualCommand(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	f := newF231Fake(t, "v1.3.0", []byte("new"))
	exe := f231Exe(t)
	dir := filepath.Dir(exe)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755)
	_, stderr, err := runF231(t, f, exe, "v1.2.0", "update")
	if f231ExitCode(t, err) == 0 {
		t.Fatal("update into a read-only directory succeeded")
	}
	a := cmd.UpdateAssetName()
	real, _ := filepath.EvalSymlinks(exe) // the update replaces the real file (macOS: /var -> /private/var)
	dl := f.gh.URL + f231Repo + "/releases/download/v1.3.0/"
	sum := "sha256sum -c -"
	if runtime.GOOS == "darwin" {
		sum = "shasum -a 256 -c -"
	}
	want := "  curl -fsSLO " + dl + a + "\n" +
		"  curl -fsSLO " + dl + "checksums.txt\n" +
		"  grep ' " + a + "$' checksums.txt | " + sum + "\n" +
		"  chmod +x " + a + " && sudo mv " + a + " '" + real + "'\n"
	if !strings.Contains(stderr, dir) || !strings.HasSuffix(stderr, want) {
		t.Errorf("stderr does not end with the manual install:\n%s\nwant suffix:\n%s", stderr, want)
	}
	if f.downloads != 0 {
		t.Errorf("downloaded %d files before finding the target unwritable", f.downloads)
	}
	f231Untouched(t, exe)
}

// The shipped binary talks to github.com over HTTPS and allows only GitHub's asset CDN.
func TestF231_ShippedSourceIsFixed(t *testing.T) {
	if cmd.UpdateDefaultBaseURL != "https://github.com/Rivex-Security/rivex-cli" {
		t.Errorf("base URL = %q", cmd.UpdateDefaultBaseURL)
	}
	if len(cmd.UpdateDefaultAssetHosts) == 0 {
		t.Error("no asset host allowed: every download through GitHub's CDN would fail")
	}
	for _, h := range cmd.UpdateDefaultAssetHosts {
		if !strings.HasSuffix(h, ".githubusercontent.com") {
			t.Errorf("asset host %q is not GitHub's CDN", h)
		}
	}
}

func TestF231_AssetName(t *testing.T) {
	want := "rivex_" + runtime.GOOS + "_" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		want += ".exe"
	}
	if got := cmd.UpdateAssetName(); got != want {
		t.Errorf("asset name = %q, want %q", got, want)
	}
}

// The Windows replacement: the running exe moves to .rivex.exe.update-old, the new one takes its
// name, and a later run removes that swap file and nothing else (a user's rivex.exe.old stays).
// Exercised on every OS; only Windows selects it.
func TestF231_ReplaceViaOldAndCleanup(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "rivex.exe")
	swap := filepath.Join(dir, ".rivex.exe.update-old")
	tmp := filepath.Join(dir, ".rivex-update-1")
	os.WriteFile(exe, []byte("old"), 0o755)
	os.WriteFile(exe+".old", []byte("user backup"), 0o644)
	os.WriteFile(tmp, []byte("new"), 0o755)
	if err := cmd.ReplaceViaOld(exe, tmp); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "new" {
		t.Errorf("exe = %q", b)
	}
	if b, _ := os.ReadFile(swap); string(b) != "old" {
		t.Errorf("swap file = %q", b)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("temp file still there")
	}
	cmd.RemoveOldExecutable(exe)
	if _, err := os.Stat(swap); !os.IsNotExist(err) {
		t.Errorf("swap file not removed")
	}
	if b, _ := os.ReadFile(exe + ".old"); string(b) != "user backup" {
		t.Errorf("the user's rivex.exe.old was touched: %q", b)
	}
}

// When the new binary can't take its place, the old one is put back under its name.
func TestF231_ReplaceViaOldRollsBack(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "rivex.exe")
	os.WriteFile(exe, []byte("old"), 0o755)
	if err := cmd.ReplaceViaOld(exe, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("replacing with a missing file succeeded")
	}
	if b, _ := os.ReadFile(exe); string(b) != "old" {
		t.Errorf("exe = %q, want the old binary back", b)
	}
	f231OnlyExe(t, exe)
}

// A tag whose numbers overflow, a redirect to /releases (no release yet) and a Location on a
// non-redirect answer all mean the latest release can't be found: exit 2, nothing downloaded.
func TestF231_LatestReleaseNotFound(t *testing.T) {
	cases := map[string]struct {
		set  func(f *f231Fake)
		want string
	}{
		"overflowing tag":   {func(f *f231Fake) { f.latest = "v99999999999999999999.0.0" }, "unexpected tag"},
		"no release yet":    {func(f *f231Fake) { f.latestLocation = f.gh.URL + f231Repo + "/releases" }, "has no release yet"},
		"200 with Location": {func(f *f231Fake) { f.latestStatus = http.StatusOK }, "not a redirect"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newF231Fake(t, "v1.3.0", []byte("new"))
			c.set(f)
			exe := f231Exe(t)
			_, stderr, err := runF231(t, f, exe, "v1.2.0", "update")
			if code := f231ExitCode(t, err); code != 2 {
				t.Fatalf("exit = %d, want 2; stderr: %s", code, stderr)
			}
			if !strings.Contains(stderr, "can't find the latest release") || !strings.Contains(stderr, c.want) {
				t.Errorf("stderr = %q, want %q", stderr, c.want)
			}
			if f.downloads != 0 {
				t.Errorf("%d downloads", f.downloads)
			}
			f231Untouched(t, exe)
		})
	}
}

// --check changes nothing, so its errors don't claim the binary was left alone.
func TestF231_CheckErrorHasNoUntouchedSuffix(t *testing.T) {
	f := newF231Fake(t, "v1.3.0", []byte("new"))
	f.latestLocation = f.gh.URL + f231Repo + "/releases"
	_, stderr, err := runF231(t, f, f231Exe(t), "v1.2.0", "update", "--check")
	if code := f231ExitCode(t, err); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if strings.Contains(stderr, "not changed") {
		t.Errorf("--check error claims a binary change: %q", stderr)
	}
}

func TestF231_NonPositiveTimeoutRefused(t *testing.T) {
	for _, v := range []string{"0s", "-1s"} {
		f := newF231Fake(t, "v1.3.0", []byte("new"))
		exe := f231Exe(t)
		_, stderr, err := runF231(t, f, exe, "v1.2.0", "--timeout", v, "update")
		if code := f231ExitCode(t, err); code != 1 || !strings.Contains(stderr, "--timeout must be greater than zero") {
			t.Errorf("--timeout %s: exit %d, stderr %q", v, code, stderr)
		}
		if len(f.headers) != 0 {
			t.Errorf("--timeout %s: %d requests", v, len(f.headers))
		}
		f231Untouched(t, exe)
	}
}
