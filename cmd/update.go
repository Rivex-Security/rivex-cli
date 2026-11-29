package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// Feature #231 — `rivex update`. The source is fixed in the binary; tests swap these through
// export_test.go.
var (
	// updateBaseURL is the release repository. Every request starts here, over HTTPS.
	updateBaseURL = "https://github.com/Rivex-Security/rivex-cli"
	// updateAssetHosts are the only hosts besides updateBaseURL's that a download may be
	// redirected to: GitHub's release-asset CDN (release-assets.* since 2025, objects.* before).
	updateAssetHosts = []string{"release-assets.githubusercontent.com", "objects.githubusercontent.com"}
	// updateClient sends no credentials: requests carry only a User-Agent.
	updateClient     = &http.Client{}
	updateExecutable = os.Executable
	// updateMaxBytes caps the binary download; release binaries are about 10 MiB.
	updateMaxBytes int64 = 100 << 20
)

const (
	updateMaxChecksumsBytes int64 = 1 << 20
	updateDefaultTimeout          = 5 * time.Minute
	updateMaxRedirects            = 5
)

// releaseTagRe bounds each number to 9 digits, so a tag always fits parseVersion's int.
var releaseTagRe = regexp.MustCompile(`^v\d{1,9}\.\d{1,9}\.\d{1,9}$`)

// shellQuote single-quotes s for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// updateAssetName is the release asset for this OS and architecture, e.g. rivex_linux_amd64.
func updateAssetName() string {
	name := "rivex_" + runtime.GOOS + "_" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// parseVersion reads vMAJOR.MINOR.PATCH (the v is optional).
func parseVersion(v string) ([3]int, bool) {
	var n [3]int
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 {
		return n, false
	}
	for i, p := range parts {
		x, err := strconv.Atoi(p)
		if err != nil || x < 0 {
			return n, false
		}
		n[i] = x
	}
	return n, true
}

// newerVersion reports whether a is a later release than b.
func newerVersion(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// updateHostAllowed reports whether u is HTTPS on the release host or an asset-CDN host.
func updateHostAllowed(u *url.URL, base *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf("refusing redirect to %s: not https", u.Redacted())
	}
	if u.Host == base.Host {
		return nil
	}
	for _, h := range updateAssetHosts {
		if u.Host == h {
			return nil
		}
	}
	return fmt.Errorf("refusing redirect to host %s: not GitHub's release host or asset CDN", u.Host)
}

func updateGet(ctx context.Context, c *http.Client, rawURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "rivex-cli/"+Version)
	return c.Do(req)
}

// latestRelease reads the tag that <base>/releases/latest redirects to. It does not use the
// GitHub API, so there is no rate limit and no token.
func latestRelease(ctx context.Context, base *url.URL) (string, error) {
	c := *updateClient
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := updateGet(ctx, &c, base.String()+"/releases/latest")
	if err != nil {
		return "", fmt.Errorf("can't find the latest release: %v", err)
	}
	resp.Body.Close()
	var loc *url.URL
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc, err = resp.Location()
	}
	if loc == nil || err != nil {
		return "", fmt.Errorf("can't find the latest release: %s/releases/latest answered %s, not a redirect to a release", base.String(), resp.Status)
	}
	if loc.Scheme != "https" || loc.Host != base.Host {
		return "", fmt.Errorf("can't find the latest release: it redirects to %s, outside %s", loc.Redacted(), base.String())
	}
	if p := strings.TrimSuffix(loc.Path, "/"); p == base.Path+"/releases" {
		return "", fmt.Errorf("can't find the latest release: %s has no release yet", base.String())
	}
	prefix := base.Path + "/releases/tag/"
	if !strings.HasPrefix(loc.Path, prefix) {
		return "", fmt.Errorf("can't find the latest release: it redirects to %s, outside %s", loc.Redacted(), base.String()+"/releases/tag/")
	}
	tag := strings.TrimPrefix(loc.Path, prefix)
	if _, ok := parseVersion(tag); !ok || !releaseTagRe.MatchString(tag) {
		return "", fmt.Errorf("can't find the latest release: unexpected tag %q", tag)
	}
	return tag, nil
}

// download writes the body of rawURL to w, refusing redirects off GitHub, non-200 answers and
// bodies over max bytes.
func download(ctx context.Context, base *url.URL, rawURL string, max int64, w io.Writer) error {
	c := *updateClient
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= updateMaxRedirects {
			return errors.New("too many redirects")
		}
		return updateHostAllowed(req.URL, base)
	}
	resp, err := updateGet(ctx, &c, rawURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", resp.Request.URL.Host, resp.Status)
	}
	if resp.ContentLength > max {
		return fmt.Errorf("the file is larger than %d bytes", max)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err != nil {
		return err
	}
	if n > max {
		return fmt.Errorf("the file is larger than %d bytes", max)
	}
	return nil
}

// checksumFor finds name's SHA-256 in a sha256sum-format checksums.txt.
func checksumFor(sums []byte, name string) (string, bool) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name && len(f[0]) == 64 {
			if _, err := hex.DecodeString(f[0]); err == nil {
				return strings.ToLower(f[0]), true
			}
		}
	}
	return "", false
}

// manualInstall is the by-hand install of tag, for a binary rivex update can't replace.
func manualInstall(base, tag, asset, exe string) string {
	dl := base + "/releases/download/" + tag + "/"
	if runtime.GOOS == "windows" {
		return fmt.Sprintf("Download %s%s and %schecksums.txt, check the file's SHA-256 against its line, and put it in place of %s.\n", dl, asset, dl, exe)
	}
	sum := "sha256sum -c -"
	if runtime.GOOS == "darwin" {
		sum = "shasum -a 256 -c -"
	}
	return fmt.Sprintf("Install %s by hand (the last line uses sudo to write that directory):\n  curl -fsSLO %s%s\n  curl -fsSLO %schecksums.txt\n  grep ' %s$' checksums.txt | %s\n  chmod +x %s && sudo mv %s %s\n",
		tag, dl, asset, dl, asset, sum, asset, asset, shellQuote(exe))
}

func newUpdateCmd() *cobra.Command {
	var check bool
	c := &cobra.Command{
		Use:          "update",
		Short:        "Replace this rivex binary with the latest release, after checking it against checksums.txt",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceErrors = true // every failure below prints its own message
			stdout, stderr := cmd.OutOrStdout(), cmd.ErrOrStderr()
			untouched := "; the installed binary was not changed"
			if check {
				untouched = ""
			}
			fail := func(code int, format string, a ...interface{}) error {
				err := fmt.Errorf(format, a...)
				fmt.Fprintf(stderr, "rivex update: %v%s\n", err, untouched)
				return &ExitError{Code: code, Err: err}
			}

			current := Version
			cur, curOK := parseVersion(current)
			if !curOK && !check {
				fmt.Fprintf(stderr, "rivex update: this is a development build (version %s), not a release, so it can't update itself%s.\n"+
					"Download a release from %s/releases/latest, or with Go run: go install github.com/Rivex-Security/rivex-cli@latest\n",
					current, untouched, updateBaseURL)
				return &ExitError{Code: 1, Err: fmt.Errorf("development build %q", current)}
			}

			base, err := url.Parse(updateBaseURL)
			if err != nil || base.Scheme != "https" {
				return fail(1, "the release URL %q is not https", updateBaseURL)
			}
			timeout := updateDefaultTimeout
			if root := cmd.Root(); root.PersistentFlags().Changed("timeout") {
				timeout, _ = root.PersistentFlags().GetDuration("timeout")
			}
			if timeout <= 0 {
				return fail(1, "--timeout must be greater than zero")
			}
			// Ctrl-C cancels the downloads, so the deferred cleanup removes the temp file.
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			tag, err := latestRelease(ctx, base)
			if err != nil {
				return fail(2, "%v", err)
			}
			latest, _ := parseVersion(tag)
			available := !curOK || newerVersion(latest, cur)

			if check {
				if !curOK {
					current += " (development build)"
				}
				fmt.Fprintf(stdout, "current: %s\nlatest: %s\n", current, tag)
				if available && curOK {
					fmt.Fprintf(stdout, "Run rivex update to install %s.\n", tag)
				} else if curOK {
					fmt.Fprintln(stdout, "rivex is up to date.")
				}
				return nil
			}
			if !available {
				fmt.Fprintf(stdout, "rivex %s is up to date (latest release: %s).\n", current, tag)
				return nil
			}

			exe, err := updateExecutable()
			if err != nil {
				return fail(1, "can't find the running binary: %v", err)
			}
			if real, err := filepath.EvalSymlinks(exe); err == nil {
				exe = real
			}
			st, err := os.Stat(exe)
			if err != nil {
				return fail(1, "can't read %s: %v", exe, err)
			}
			asset := updateAssetName()
			dir := filepath.Dir(exe)

			// The temp file sits next to the binary so the final rename stays on one filesystem.
			// Creating it first also finds an unwritable target before any download.
			tmp, err := os.CreateTemp(dir, ".rivex-update-*")
			if err != nil {
				fmt.Fprintf(stderr, "rivex update: can't write to %s (%v). rivex update never uses sudo%s.\n%s",
					dir, err, untouched, manualInstall(updateBaseURL, tag, asset, exe))
				return &ExitError{Code: 1, Err: err}
			}
			done := false
			defer func() {
				if !done {
					tmp.Close()
					os.Remove(tmp.Name())
				}
			}()

			dl := updateBaseURL + "/releases/download/" + tag + "/"
			var sums bytes.Buffer
			if err := download(ctx, base, dl+"checksums.txt", updateMaxChecksumsBytes, &sums); err != nil {
				return fail(2, "download of checksums.txt failed: %v", err)
			}
			want, ok := checksumFor(sums.Bytes(), asset)
			if !ok {
				return fail(2, "checksums.txt of %s has no line for %s", tag, asset)
			}
			h := sha256.New()
			if err := download(ctx, base, dl+asset, updateMaxBytes, io.MultiWriter(tmp, h)); err != nil {
				return fail(2, "download of %s failed: %v", asset, err)
			}
			if got := hex.EncodeToString(h.Sum(nil)); got != want {
				return fail(2, "SHA-256 of the downloaded %s is %s, but checksums.txt says %s", asset, got, want)
			}
			if err := tmp.Chmod(st.Mode().Perm()); err != nil {
				return fail(1, "can't set the mode of the new binary: %v", err)
			}
			if err := tmp.Sync(); err != nil {
				return fail(1, "can't write the new binary: %v", err)
			}
			if err := tmp.Close(); err != nil {
				return fail(1, "can't write the new binary: %v", err)
			}
			if err := replaceExecutable(exe, tmp.Name()); err != nil {
				var stuck *swapStuckError
				if errors.As(err, &stuck) {
					fmt.Fprintf(stderr, "rivex update: can't replace %s: %v. Putting the old binary back failed too (%v): "+
						"it is now %s; rename it back to %s.\n", exe, stuck.err, stuck.rollback, stuck.swap, exe)
					return &ExitError{Code: 1, Err: err}
				}
				return fail(1, "can't replace %s: %v", exe, err)
			}
			done = true
			fmt.Fprintf(stdout, "Updated rivex %s to %s (%s). Its SHA-256 matches the release's checksums.txt; "+
				"the Sigstore signature of checksums.txt is not checked (see the README to check it with cosign).\n",
				current, tag, exe)
			return nil
		},
	}
	c.Flags().BoolVar(&check, "check", false, "only print the current and the latest version")
	return c
}

// swapPath is where replaceViaOld parks the running binary: .<name>.update-old in its directory,
// a name only rivex update uses, so cleaning it up never deletes a user's file.
func swapPath(exe string) string {
	return filepath.Join(filepath.Dir(exe), "."+filepath.Base(exe)+".update-old")
}

// swapStuckError: the new binary could not take exe's place and the old one could not be put back.
type swapStuckError struct {
	swap          string
	err, rollback error
}

func (e *swapStuckError) Error() string {
	return fmt.Sprintf("%v; the old binary is at %s (%v)", e.err, e.swap, e.rollback)
}

// replaceViaOld swaps in the new binary where the running one can't be overwritten (Windows):
// the running exe moves to swapPath(exe), which a later run removes.
func replaceViaOld(exe, tmp string) error {
	swap := swapPath(exe)
	os.Remove(swap)
	if err := os.Rename(exe, swap); err != nil {
		return err
	}
	if err := os.Rename(tmp, exe); err != nil {
		if rb := os.Rename(swap, exe); rb != nil {
			return &swapStuckError{swap: swap, err: err, rollback: rb}
		}
		return err
	}
	return nil
}

// removeOldExecutable deletes the swap file a previous update left behind, and nothing else.
func removeOldExecutable(exe string) {
	os.Remove(swapPath(exe))
}
