// Feature #228 — `rivex harden --build-context DIR` and the needs_build_context text.

package cmd_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Rivex-Security/rivex-cli/cmd"
)

const f228Tail = " that weren't sent. To verify with them, run again with --build-context <project folder>, for example --build-context ."

// f228Server records every request body and answers with the base response plus `over`.
func f228Server(t *testing.T, over map[string]interface{}) (*httptest.Server, *[]map[string]interface{}) {
	t.Helper()
	var bodies []map[string]interface{}
	var base map[string]interface{}
	if err := json.Unmarshal([]byte(mockHardenResponse("FROM alpine\nCOPY backend ./\n")), &base); err != nil {
		t.Fatal(err)
	}
	for k, v := range over {
		base[k] = v
	}
	resp, _ := json.Marshal(base)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		w.Header().Set("Content-Type", "application/json")
		w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	return srv, &bodies
}

// f228Tree writes files (path -> content) under a new temp dir; a content of "->target" makes a symlink.
func f228Tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(c, "->") {
			if err := os.Symlink(c[2:], full); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if strings.HasSuffix(p, "/") {
			continue
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// f228Names decodes the build_context of a request body into its sorted entry names (dirs end in "/").
func f228Names(t *testing.T, body map[string]interface{}) ([]string, map[string]*tar.Header) {
	t.Helper()
	s, ok := body["build_context"].(string)
	if !ok {
		t.Fatalf("request has no build_context string: %v", body["build_context"])
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("build_context is not base64: %v", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("build_context is not gzip: %v", err)
	}
	tr := tar.NewReader(zr)
	var names []string
	hdrs := map[string]*tar.Header{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("build_context is not a tar: %v", err)
		}
		names = append(names, h.Name)
		hdrs[h.Name] = h
	}
	sort.Strings(names)
	return names, hdrs
}

func f228Run(t *testing.T, srvURL string, flags []string, dockerfile string) (string, string, error) {
	t.Helper()
	return runHarden(t, []string{"--api-url", srvURL}, flags, writeTempDockerfile(t, dockerfile))
}

func TestF228_RequestCarriesBuildContext(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	dir := f228Tree(t, map[string]string{
		"backend/server.js": "console.log(1)\n",
		"package.json":      "{}\n",
	})
	_, stderr, err := f228Run(t, srv.URL, []string{"--build-context", dir}, "FROM node:22\nCOPY backend ./\n")
	if exitCode(err) != 0 {
		t.Fatalf("exit %d, stderr:\n%s", exitCode(err), stderr)
	}
	if len(*bodies) != 1 {
		t.Fatalf("want 1 request, got %d", len(*bodies))
	}
	names, hdrs := f228Names(t, (*bodies)[0])
	want := []string{"backend/", "backend/server.js", "package.json"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("entries = %v, want %v", names, want)
	}
	if h := hdrs["backend/server.js"]; h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
		t.Errorf("owner not cleared: %+v", h)
	}
}

func TestF228_NoFlagNoBuildContext(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	_, _, err := f228Run(t, srv.URL, nil, "FROM alpine\n")
	if exitCode(err) != 0 {
		t.Fatal(err)
	}
	if _, ok := (*bodies)[0]["build_context"]; ok {
		t.Error("build_context sent without --build-context")
	}
}

func TestF228_DockerignoreHonored(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	dir := f228Tree(t, map[string]string{
		".dockerignore":           "# comment\n*.log\n!keep.log\nnode_modules\n**/secret.txt\n/build\n",
		"app.js":                  "1",
		"x.log":                   "log",
		"keep.log":                "keep",
		"node_modules/m/index.js": "m",
		"src/deep/secret.txt":     "s",
		"src/deep/ok.txt":         "o",
		"build/out.bin":           "b",
	})
	_, stderr, err := f228Run(t, srv.URL, []string{"--build-context", dir}, "FROM alpine\nCOPY . .\n")
	if exitCode(err) != 0 {
		t.Fatalf("exit %d: %s", exitCode(err), stderr)
	}
	names, _ := f228Names(t, (*bodies)[0])
	got := strings.Join(names, ",")
	for _, n := range []string{".dockerignore", "app.js", "keep.log", "src/deep/ok.txt"} {
		if !strings.Contains(","+got+",", ","+n+",") {
			t.Errorf("%s missing from %v", n, names)
		}
	}
	for _, n := range []string{"x.log", "node_modules", "secret.txt", "build/"} {
		if strings.Contains(got, n) {
			t.Errorf("%s should be excluded: %v", n, names)
		}
	}
}

func TestF228_RootDockerfileAndRivexSkipped(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	dir := f228Tree(t, map[string]string{
		"Dockerfile":       "FROM evil\n",
		".rivex/rivex-pip": "x",
		"sub/Dockerfile":   "FROM ok\n",
		"a.txt":            "a",
	})
	_, stderr, err := f228Run(t, srv.URL, []string{"--build-context", dir}, "FROM alpine\nCOPY . .\n")
	if exitCode(err) != 0 {
		t.Fatalf("exit %d: %s", exitCode(err), stderr)
	}
	names, _ := f228Names(t, (*bodies)[0])
	want := []string{"a.txt", "sub/", "sub/Dockerfile"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("entries = %v, want %v", names, want)
	}
}

func TestF228_SymlinkRules(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	dir := f228Tree(t, map[string]string{
		"real.txt":   "r",
		"sub/":       "",
		"in":         "->real.txt",
		"sub/up":     "->../real.txt",
		"abs":        "->/etc/passwd",
		"sub/escape": "->../../outside",
		"sub/tricky": "->x/../../..",
	})
	_, stderr, err := f228Run(t, srv.URL, []string{"--build-context", dir}, "FROM alpine\nCOPY . .\n")
	if exitCode(err) != 0 {
		t.Fatalf("exit %d: %s", exitCode(err), stderr)
	}
	names, hdrs := f228Names(t, (*bodies)[0])
	want := []string{"in", "real.txt", "sub/", "sub/up"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("entries = %v, want %v", names, want)
	}
	if h := hdrs["sub/up"]; h == nil || h.Typeflag != tar.TypeSymlink || h.Linkname != "../real.txt" {
		t.Errorf("sub/up = %+v", h)
	}
}

func TestF228_StderrSummaryLine(t *testing.T) {
	srv, _ := f228Server(t, nil)
	dir := f228Tree(t, map[string]string{"a": "1", "b/c": "2", "d": "->a", ".dockerignore": "e\n", "e": "x"})
	_, stderr, err := f228Run(t, srv.URL, []string{"--build-context", dir}, "FROM alpine\nCOPY . .\n")
	if exitCode(err) != 0 {
		t.Fatalf("exit %d: %s", exitCode(err), stderr)
	}
	re := regexp.MustCompile(`(?m)^Sending build context: 4 files, \d+\.\d MiB \(after \.dockerignore\)$`)
	if !re.MatchString(stderr) {
		t.Errorf("summary line missing or wrong:\n%s", stderr)
	}
}

func TestF228_OverSizeCapExits2(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "random.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(f, rand.Reader, 21<<20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	_, stderr, err := f228Run(t, srv.URL, []string{"--build-context", dir}, "FROM alpine\nCOPY . .\n")
	if exitCode(err) != 2 {
		t.Fatalf("exit %d, want 2: %s", exitCode(err), stderr)
	}
	want := regexp.MustCompile(`(?m)^error: the build context in .+ is 2[01]\.\d MiB compressed, over the 20 MiB limit; add a \.dockerignore that leaves out files the build doesn't need, such as \.git and node_modules$`)
	if !want.MatchString(stderr) {
		t.Errorf("message should state the size and suggest a .dockerignore:\n%s", stderr)
	}
	if len(*bodies) != 0 {
		t.Error("request sent despite the size cap")
	}
}

func TestF228_MissingDirExits1(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	_, _, err := f228Run(t, srv.URL, []string{"--build-context", filepath.Join(t.TempDir(), "nope")}, "FROM alpine\n")
	if exitCode(err) != 1 {
		t.Fatalf("exit %d, want 1", exitCode(err))
	}
	if len(*bodies) != 0 {
		t.Error("request sent for a missing directory")
	}
}

func f228VerificationLine(stderr string) string {
	for _, l := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(l, "Build verification: ") || strings.HasPrefix(l, "Build verified: ") {
			return l
		}
	}
	return ""
}

func TestF228_NeedsBuildContextText(t *testing.T) {
	long := "COPY " + strings.Repeat("a", 100) + " /app/"
	cases := []struct {
		name     string
		hardened string
		line     interface{}
		want     string
	}{
		{"line and instruction", "FROM alpine\n  COPY backend ./  \n", 2,
			"Build verification: not run — line 2 copies project files (COPY backend ./)" + f228Tail},
		{"continuation joined", "FROM alpine\nCOPY --chown=1:1 \\\n  # comment\n\n   src/   \\\n  /app/\nUSER x\n", 2,
			"Build verification: not run — line 2 copies project files (COPY --chown=1:1 src/ /app/)" + f228Tail},
		{"truncated to 80", "FROM alpine\n" + long + "\n", 2,
			"Build verification: not run — line 2 copies project files (" + string([]rune(long)[:79]) + "…)" + f228Tail},
		{"line past the end", "FROM alpine\n", 9,
			"Build verification: not run — line 9 copies project files" + f228Tail},
		{"no line", "FROM alpine\n", nil,
			"Build verification: not run — the Dockerfile copies project files" + f228Tail},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var base map[string]interface{}
			_ = json.Unmarshal([]byte(mockHardenResponse(c.hardened)), &base)
			base["verification_status"] = "needs_build_context"
			base["verification_context_line"] = c.line
			b, _ := json.Marshal(base)
			srv := hardenServer(t, 200, string(b))
			defer srv.Close()
			_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, nil, writeTempDockerfile(t, "FROM alpine\n"))
			if exitCode(err) != 0 {
				t.Fatalf("exit %d, want 0 (not a failure)", exitCode(err))
			}
			if got := f228VerificationLine(stderr); got != c.want {
				t.Errorf("got  %q\nwant %q", got, c.want)
			}
			if strings.Contains(strings.ToLower(f228VerificationLine(stderr)), "fail") {
				t.Error("needs_build_context must not read as a failure")
			}
		})
	}
}

func TestF228_NeedsBuildContextKeepsFailOnExitCode(t *testing.T) {
	body, _ := json.Marshal(map[string]interface{}{
		"hardened_dockerfile":       "FROM alpine\nCOPY a /a\n",
		"findings":                  []map[string]interface{}{{"rule": "r", "severity": "high", "message": "m"}},
		"verification_status":       "needs_build_context",
		"verification_context_line": 2,
	})
	srv := hardenServer(t, 200, string(body))
	defer srv.Close()
	_, _, err := runHarden(t, []string{"--api-url", srv.URL}, []string{"--fail-on", "high"}, writeTempDockerfile(t, "FROM alpine\n"))
	if exitCode(err) != 4 {
		t.Fatalf("exit %d, want 4", exitCode(err))
	}
}

func TestF228_FlagHelpDistinctFromContextFile(t *testing.T) {
	stdout, _, _ := runHarden(t, nil, []string{"--help"}, "")
	if !strings.Contains(stdout, "--build-context") || !strings.Contains(stdout, "--context-file") {
		t.Errorf("help lacks the flags:\n%s", stdout)
	}
}

func TestF228_DockerignoreExceptionUnderExcludedDir(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	dir := f228Tree(t, map[string]string{
		".dockerignore":   "logs\n!logs/keep.txt\nvendor\n",
		"logs/keep.txt":   "k",
		"logs/other.txt":  "o",
		"vendor/lib/x.go": "v",
		"app.go":          "a",
	})
	_, stderr, err := f228Run(t, srv.URL, []string{"--build-context", dir}, "FROM alpine\nCOPY . .\n")
	if exitCode(err) != 0 {
		t.Fatalf("exit %d: %s", exitCode(err), stderr)
	}
	names, _ := f228Names(t, (*bodies)[0])
	got := "," + strings.Join(names, ",") + ","
	for _, n := range []string{"app.go", "logs/keep.txt"} {
		if !strings.Contains(got, ","+n+",") {
			t.Errorf("%s missing from %v", n, names)
		}
	}
	for _, n := range []string{"logs/other.txt", "vendor"} {
		if strings.Contains(got, n) {
			t.Errorf("%s should be excluded: %v", n, names)
		}
	}
}

func TestF228_DockerfileDockerignoreWins(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	dir := f228Tree(t, map[string]string{
		".dockerignore":                     "a.txt\n",
		"build/app.Dockerfile":              "FROM alpine\nCOPY . .\n",
		"build/app.Dockerfile.dockerignore": "b.txt\n",
		"a.txt":                             "a",
		"b.txt":                             "b",
	})
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL}, []string{"--build-context", dir},
		filepath.Join(dir, "build", "app.Dockerfile"))
	if exitCode(err) != 0 {
		t.Fatalf("exit %d: %s", exitCode(err), stderr)
	}
	names, _ := f228Names(t, (*bodies)[0])
	got := "," + strings.Join(names, ",") + ","
	if !strings.Contains(got, ",a.txt,") || strings.Contains(got, ",b.txt,") {
		t.Errorf("<dockerfile>.dockerignore must win over DIR/.dockerignore: %v", names)
	}
}

func TestF228_RootDockerfileDirAndIgnoreFileSkipped(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	dir := f228Tree(t, map[string]string{
		"Dockerfile/x":            "x",
		"Dockerfile.dockerignore": "nothing\n",
		"ok.txt":                  "o",
	})
	_, stderr, err := f228Run(t, srv.URL, []string{"--build-context", dir}, "FROM alpine\nCOPY . .\n")
	if exitCode(err) != 0 {
		t.Fatalf("exit %d: %s", exitCode(err), stderr)
	}
	names, _ := f228Names(t, (*bodies)[0])
	if strings.Join(names, ",") != "ok.txt" {
		t.Errorf("entries = %v, want [ok.txt]", names)
	}
}

func TestF228_BuildContextIsAFileExits1(t *testing.T) {
	srv, bodies := f228Server(t, nil)
	file := writeTempDockerfile(t, "FROM alpine\n")
	_, stderr, err := f228Run(t, srv.URL, []string{"--build-context", file}, "FROM alpine\n")
	if exitCode(err) != 1 {
		t.Fatalf("exit %d, want 1: %s", exitCode(err), stderr)
	}
	if !strings.Contains(stderr, "not a directory") {
		t.Errorf("stderr should say it is not a directory:\n%s", stderr)
	}
	if len(*bodies) != 0 {
		t.Error("request sent for a file")
	}
}

func TestF228_HardenWaitsTenMinutesUnlessTimeoutIsSet(t *testing.T) {
	root := cmd.NewRootCmd()
	if err := root.PersistentFlags().Parse(nil); err != nil {
		t.Fatal(err)
	}
	if got := cmd.HardenTimeout(root); got != 10*time.Minute {
		t.Errorf("default harden timeout = %s, want 10m (build verification takes minutes)", got)
	}
	root = cmd.NewRootCmd()
	if err := root.PersistentFlags().Parse([]string{"--timeout", "45s"}); err != nil {
		t.Fatal(err)
	}
	if got := cmd.HardenTimeout(root); got != 45*time.Second {
		t.Errorf("explicit --timeout 45s gave %s", got)
	}
}

func TestF228_ExplicitTimeoutStillWins(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		w.Write([]byte(mockHardenResponse("FROM a\n")))
	}))
	defer srv.Close()
	_, stderr, err := runHarden(t, []string{"--api-url", srv.URL, "--timeout", "300ms"}, nil, writeTempDockerfile(t, "FROM a\n"))
	if exitCode(err) != 2 || !strings.Contains(stderr, "timed out after 300ms") {
		t.Fatalf("exit %d, stderr %q", exitCode(err), stderr)
	}
}
