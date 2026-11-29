package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// cliMaxResponseBytes caps HTTP response body reads to prevent unbounded memory use (Feature #62).
const cliMaxResponseBytes int64 = 8 * 1024 * 1024 // 8 MiB

// ExitError is returned by RunE to signal a specific process exit code.
// main.go type-asserts to extract the code; tests check Code directly.
type ExitError struct {
	Code int   // 1, 2, 3, or 4 — corresponds to the four non-zero exit cases
	Err  error // underlying error; its string is printed to stderr before returning
}

func (e *ExitError) Error() string { return e.Err.Error() }
func (e *ExitError) Unwrap() error { return e.Err }

// hardenRequest mirrors api/models/harden.py HardenRequest
type hardenRequest struct {
	Dockerfile string          `json:"dockerfile"`
	PolicyID   *string         `json:"policy_id,omitempty"` // Feature #21 — absent when nil
	Context    json.RawMessage `json:"context,omitempty"`   // Feature #116 — raw bytes from --context-file

	RegistryAuth []registryAuthEntry `json:"registry_auth,omitempty"` // Feature #219 — from RIVEX_REGISTRY_AUTH
	BuildContext string              `json:"build_context,omitempty"` // Feature #228 — base64 gzip tar from --build-context
	VerifyBuild  bool                `json:"verify_build"`            // Feature #230 — always sent
}

// registryAuthEntry mirrors api/models/registry_credential.py RegistryAuthEntry (Feature #219).
type registryAuthEntry struct {
	Host     string `json:"host"`
	Username string `json:"username"`
	Secret   string `json:"secret"`
}

// registryAuthEnv carries per-request registry credentials; deliberately not a flag (argv is
// visible to other processes).
const registryAuthEnv = "RIVEX_REGISTRY_AUTH"

// apiKeyEnv supplies the API key when neither --api-key nor --token is given.
const apiKeyEnv = "RIVEX_API_KEY"

// verifyBuildEnv sets the --verify-build default for a shell or a CI job (Feature #230).
const verifyBuildEnv = "RIVEX_VERIFY_BUILD"

// inCI reports whether harden runs in a CI job: CI set to a true value (GitHub Actions, GitLab,
// CircleCI, Bitbucket, Buildkite, Travis), TF_BUILD (Azure Pipelines) or JENKINS_URL (Jenkins).
func inCI() bool {
	if ci, err := strconv.ParseBool(os.Getenv("CI")); err == nil && ci {
		return true
	}
	return os.Getenv("TF_BUILD") != "" || os.Getenv("JENKINS_URL") != ""
}

// resolveVerifyBuild applies the precedence --verify-build, then RIVEX_VERIFY_BUILD, then CI detection
// (off in CI, on by hand). Detection only saves the customer's allowance; the API enforces it.
func resolveVerifyBuild(cmd *cobra.Command, flag bool) (bool, error) {
	if cmd.Flags().Changed("verify-build") {
		return flag, nil
	}
	if v := os.Getenv(verifyBuildEnv); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, fmt.Errorf("%s must be true or false", verifyBuildEnv)
		}
		return b, nil
	}
	return !inCI(), nil
}

// Skipped-build texts after "Build verification: " (Feature #230). The web app prints the first one.
const (
	skippedText   = "not run — skipped for this run."
	skippedCIText = "not run — skipped in CI. To build it in the sandbox, add --verify-build (uses one of this month's verified builds)."
)

// parseRegistryAuth parses whitespace-separated host=username:secret entries (Feature #219).
// Errors name only the entry number, never any part of the value.
func parseRegistryAuth(s string) ([]registryAuthEntry, error) {
	var out []registryAuthEntry
	for i, f := range strings.Fields(s) {
		host, rest, ok := strings.Cut(f, "=")
		user, secret, ok2 := strings.Cut(rest, ":")
		if !ok || !ok2 || host == "" || user == "" || secret == "" {
			return nil, fmt.Errorf("%s entry %d is malformed; expected host=username:secret", registryAuthEnv, i+1)
		}
		out = append(out, registryAuthEntry{Host: host, Username: user, Secret: secret})
	}
	return out, nil
}

// finding mirrors api/models/harden.py FindingOut
type finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	StageIdx int    `json:"stage_idx"`
	Injected bool   `json:"injected"`
}

// hardenResponse mirrors api/models/harden.py HardenResponse.
// Unknown JSON fields are silently ignored (extra="ignore" semantics).
type hardenResponse struct {
	HardenedDockerfile      string    `json:"hardened_dockerfile"`
	Findings                []finding `json:"findings"`
	SuggestedDockerignore   []string  `json:"suggested_dockerignore"`
	Verified                *bool     `json:"verified"`
	VerificationError       *string   `json:"verification_error"`
	VerificationStatus      *string   `json:"verification_status"`
	VerificationOfflineLine *int      `json:"verification_offline_line"`
	VerificationOfflineHost *string   `json:"verification_offline_host"`
	VerificationContextLine *int      `json:"verification_context_line"` // Feature #228
	// Feature #229: set when this month's verified builds are used up (N of N), with the renewal date.
	VerificationAllowanceLimit    *int     `json:"verification_allowance_limit"`
	VerificationAllowanceRenewsOn *string  `json:"verification_allowance_renews_on"`
	Sbom                          *string  `json:"sbom"`
	SbomError                     *string  `json:"sbom_error"`
	SbomStatus                    *string  `json:"sbom_status"`
	SbomDetail                    *string  `json:"sbom_detail"`
	Attestation                   *string  `json:"attestation"`
	AttestationError              *string  `json:"attestation_error"`
	DisabledRules                 []string `json:"disabled_rules"` // Feature #21
	ContextDigest                 *string  `json:"context_digest"` // Feature #116
}

var sbomSizeRe = regexp.MustCompile(`^\d+ MB compressed$`)

// sbomTooLargeText is the text for sbom_status "too_large" (Feature #223). detail is
// "<ref>[, <N> MB compressed[, <slim ref>]]"; web/app/artifact-status.js parses it the same way.
func sbomTooLargeText(detail *string) string {
	var p []string
	if detail != nil {
		p = strings.Split(*detail, ", ")
	}
	if len(p) == 0 || p[0] == "" {
		return "skipped — the image is over the size limit."
	}
	if (len(p) != 2 && len(p) != 3) || !sbomSizeRe.MatchString(p[1]) {
		return "skipped — " + p[0] + " is over the size limit."
	}
	text := "skipped — " + p[0] + " is " + p[1] + ", over the size limit."
	if len(p) == 3 && p[2] != "" {
		text += " Slim variants such as " + p[2] + " fit."
	}
	return text
}

// hardenDefaultTimeout is how long `rivex harden` waits when --timeout is not set (Feature #228):
// build verification starts a sandbox worker (40–70 s) and builds the image, so 30 s gives up on
// every verifying run. The server's own budget is just under 10 minutes.
const hardenDefaultTimeout = 10 * time.Minute

// hardenTimeout is the explicit --timeout, else hardenDefaultTimeout.
func hardenTimeout(root *cobra.Command) time.Duration {
	if !root.PersistentFlags().Changed("timeout") {
		return hardenDefaultTimeout
	}
	t, _ := root.PersistentFlags().GetDuration("timeout")
	return t
}

// severityRank maps severity names to numeric ranks for threshold comparisons.
// Higher number = higher severity.
var severityRank = map[string]int{
	"none":     0,
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

func newHardenCmd() *cobra.Command {
	var outputFile string
	var failOn string
	var policyID string
	var contextFile string
	var buildContextDir string
	var verifyBuild bool

	cmd := &cobra.Command{
		Use:   "harden [flags] <path | ->",
		Short: "Harden a Dockerfile via the Rivex API",
		Long: "Harden a Dockerfile via the Rivex API.\n\n" +
			"Build verification: on by default, off in CI (CI, TF_BUILD or JENKINS_URL set). RIVEX_VERIFY_BUILD=true|false\n" +
			"sets the default; --verify-build[=true|false] wins over both. Each build uses one of this month's verified builds.\n\n" +
			"Private registries: set RIVEX_REGISTRY_AUTH to whitespace-separated host=username:secret entries\n" +
			"(short-lived tokens preferred). It is read from the environment only; the secret never goes on argv.",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			stderr := cmd.ErrOrStderr()

			// B34/E5: Validate --fail-on BEFORE any I/O or HTTP call.
			if _, ok := severityRank[failOn]; !ok {
				fmt.Fprintf(stderr, "error: invalid --fail-on value %q; valid values: critical, high, medium, low, none\n", failOn)
				return &ExitError{Code: 1, Err: fmt.Errorf("invalid --fail-on value: %q", failOn)}
			}

			// B10: Exactly one positional argument required.
			if len(args) == 0 {
				fmt.Fprintln(stderr, "error: a Dockerfile path argument is required (use '-' to read from stdin)")
				return &ExitError{Code: 1, Err: fmt.Errorf("dockerfile path argument is required")}
			}

			// B65_05: Validate --timeout > 0 before any I/O.
			timeout := hardenTimeout(cmd.Root())
			if timeout <= 0 {
				fmt.Fprintln(stderr, "error: --timeout must be greater than zero")
				return &ExitError{Code: 1, Err: fmt.Errorf("--timeout must be greater than zero")}
			}

			// B65_07/B65_08: Validate --api-url format and scheme before any I/O.
			apiURL, _ := cmd.Root().PersistentFlags().GetString("api-url")
			parsedURL, parseErr := url.ParseRequestURI(apiURL)
			if parseErr != nil {
				fmt.Fprintf(stderr, "error: invalid --api-url: %v\n", parseErr)
				return &ExitError{Code: 1, Err: fmt.Errorf("invalid --api-url: %v", parseErr)}
			}
			if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
				fmt.Fprintln(stderr, "error: invalid --api-url: scheme must be http or https")
				return &ExitError{Code: 1, Err: fmt.Errorf("invalid --api-url: scheme must be http or https")}
			}
			if parsedURL.Host == "" {
				fmt.Fprintln(stderr, "error: invalid --api-url: missing host")
				return &ExitError{Code: 1, Err: fmt.Errorf("invalid --api-url: missing host")}
			}

			// Feature #219 (L4): parse RIVEX_REGISTRY_AUTH after the flag checks, before reading the Dockerfile.
			registryAuth, authErr := parseRegistryAuth(os.Getenv(registryAuthEnv))
			if authErr != nil {
				fmt.Fprintf(stderr, "error: %v\n", authErr)
				cmd.SilenceErrors = true // spec L3: stderr is exactly this one line
				return &ExitError{Code: 1, Err: authErr}
			}

			// Feature #230: flag, then RIVEX_VERIFY_BUILD, then CI detection; before reading any file.
			verify, verifyErr := resolveVerifyBuild(cmd, verifyBuild)
			if verifyErr != nil {
				fmt.Fprintf(stderr, "error: %v\n", verifyErr)
				cmd.SilenceErrors = true
				return &ExitError{Code: 1, Err: verifyErr}
			}

			// B8/B9: Read Dockerfile content from file or stdin.
			var dockerfileContent string
			if args[0] == "-" {
				data, err := io.ReadAll(cmd.InOrStdin())
				if err != nil {
					fmt.Fprintf(stderr, "error reading stdin: %v\n", err)
					return &ExitError{Code: 1, Err: err}
				}
				dockerfileContent = string(data)
			} else {
				// B65_11/B65_12: Stat check before ReadFile.
				stat, statErr := os.Stat(args[0])
				if statErr != nil {
					if os.IsNotExist(statErr) {
						fmt.Fprintf(stderr, "error: dockerfile not found: %s\n", args[0])
						return &ExitError{Code: 1, Err: fmt.Errorf("dockerfile not found: %s", args[0])}
					}
					// Non-IsNotExist stat error: fall through to ReadFile (B65_14).
				} else if stat.IsDir() {
					fmt.Fprintf(stderr, "error: dockerfile path is a directory, not a file: %s\n", args[0])
					return &ExitError{Code: 1, Err: fmt.Errorf("dockerfile path is a directory, not a file: %s", args[0])}
				}
				data, err := os.ReadFile(args[0])
				if err != nil {
					fmt.Fprintf(stderr, "error reading file %q: %v\n", args[0], err)
					return &ExitError{Code: 1, Err: err}
				}
				dockerfileContent = string(data)
			}

			// Feature #116: read --context-file bytes if provided.
			var contextBytes json.RawMessage
			if contextFile != "" {
				st, stErr := os.Stat(contextFile)
				if stErr != nil {
					fmt.Fprintf(stderr, "error: cannot read context file %q: %v\n", contextFile, stErr)
					return &ExitError{Code: 1, Err: stErr}
				}
				if st.IsDir() {
					fmt.Fprintf(stderr, "error: context file path is a directory: %s\n", contextFile)
					return &ExitError{Code: 1, Err: fmt.Errorf("context file path is a directory: %s", contextFile)}
				}
				raw, readErr := os.ReadFile(contextFile)
				if readErr != nil {
					fmt.Fprintf(stderr, "error reading context file %q: %v\n", contextFile, readErr)
					return &ExitError{Code: 1, Err: readErr}
				}
				contextBytes = json.RawMessage(raw)
			}

			// Feature #228: pack --build-context DIR (the project files) for build verification.
			var buildContext string
			if buildContextDir != "" && !verify {
				fmt.Fprintln(stderr, "Build context not sent: build verification is off for this run.")
			}
			if buildContextDir != "" && verify {
				archive, files, packErr := packBuildContext(buildContextDir, args[0])
				var tooLarge *tooLargeError
				if errors.As(packErr, &tooLarge) {
					fmt.Fprintf(stderr, "error: the build context in %s is %.1f MiB compressed, over the %d MiB limit; add a .dockerignore that leaves out files the build doesn't need, such as .git and node_modules\n",
						buildContextDir, float64(tooLarge.size)/mib, buildContextMaxBytes/mib)
					return &ExitError{Code: 2, Err: packErr}
				}
				if packErr != nil {
					fmt.Fprintf(stderr, "error: cannot read build context %q: %v\n", buildContextDir, packErr)
					return &ExitError{Code: 1, Err: packErr}
				}
				fmt.Fprintf(stderr, "Sending build context: %d files, %.1f MiB (after .dockerignore)\n", files, float64(len(archive))/mib)
				buildContext = base64.StdEncoding.EncodeToString(archive)
			}

			// B13: Normalize trailing slash and construct the target URL.
			targetURL := strings.TrimRight(apiURL, "/") + "/v1/harden"

			// B65_17/B65_18: Per-invocation context with timeout.
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()

			// B15/B16/B17/B18: Determine auth headers.
			apiKey, _ := cmd.Root().PersistentFlags().GetString("api-key")
			token, _ := cmd.Root().PersistentFlags().GetString("token")
			if apiKey == "" && token == "" {
				apiKey = os.Getenv(apiKeyEnv) // flags win; the env var keeps the key off the command line
			}

			// B14: Encode the request body.
			req21 := hardenRequest{Dockerfile: dockerfileContent, RegistryAuth: registryAuth, BuildContext: buildContext, VerifyBuild: verify}
			if policyID != "" {
				req21.PolicyID = &policyID
			}
			if contextBytes != nil {
				req21.Context = contextBytes
			}
			reqBody, err := json.Marshal(req21)
			if err != nil {
				fmt.Fprintf(stderr, "error encoding request: %v\n", err)
				return &ExitError{Code: 2, Err: err}
			}

			req, err := http.NewRequestWithContext(ctx, "POST", targetURL, bytes.NewReader(reqBody))
			if err != nil {
				fmt.Fprintf(stderr, "error creating request: %v\n", err)
				return &ExitError{Code: 2, Err: err}
			}
			req.Header.Set("Content-Type", "application/json")

			// Auth dispatch: --api-key takes precedence over --token (B17).
			if apiKey != "" {
				req.Header.Set("X-API-Key", apiKey)
			} else if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}

			// B65_16: Per-invocation HTTP client with timeout.
			client := &http.Client{Timeout: timeout}

			// B27: Execute the HTTP request.
			resp, err := client.Do(req)
			if err != nil {
				// B65_20: Detect deadline exceeded and emit distinct message.
				if errors.Is(err, context.DeadlineExceeded) {
					fmt.Fprintf(stderr, "error: request timed out after %s: %s\n", timeout, targetURL)
					return &ExitError{Code: 2, Err: err}
				}
				fmt.Fprintf(stderr, "error: HTTP transport failure: %v\n", err)
				return &ExitError{Code: 2, Err: err}
			}
			defer resp.Body.Close()

			// B28: Handle non-2xx responses.
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, cliMaxResponseBytes+1))
				var errBody map[string]interface{}
				if json.Unmarshal(bodyBytes, &errBody) == nil {
					if detail, ok := errBody["detail"].(string); ok {
						fmt.Fprintln(stderr, detail)
					} else {
						fmt.Fprintln(stderr, resp.Status)
					}
				} else {
					fmt.Fprintln(stderr, resp.Status)
				}
				return &ExitError{Code: 3, Err: fmt.Errorf("server returned %s", resp.Status)}
			}

			// B19/B29: Decode the 2xx response body.
			var result hardenResponse
			if err := json.NewDecoder(io.LimitReader(resp.Body, cliMaxResponseBytes+1)).Decode(&result); err != nil {
				fmt.Fprintf(stderr, "error decoding response: %v\n", err)
				return &ExitError{Code: 2, Err: err}
			}

			// B20/B21/B22: Write hardened Dockerfile to stdout or --output file.
			if outputFile != "" {
				if err := os.WriteFile(outputFile, []byte(result.HardenedDockerfile), 0o644); err != nil {
					fmt.Fprintf(stderr, "error writing output file: %v\n", err)
					return &ExitError{Code: 1, Err: err}
				}
			} else {
				fmt.Fprint(cmd.OutOrStdout(), result.HardenedDockerfile)
			}

			// B23/B24: Write findings summary to stderr.
			if len(result.Findings) > 0 {
				fmt.Fprintln(stderr, "\n--- Findings ---")
				for _, f := range result.Findings {
					fmt.Fprintf(stderr, "[%s] %s (stage %d): %s\n",
						f.Severity, f.Rule, f.StageIdx, f.Message)
				}
			}

			// Feature #116: print context digest if present.
			if result.ContextDigest != nil {
				fmt.Fprintf(stderr, "\nContext digest: %s\n", *result.ContextDigest)
			}

			// B25: Write supply-chain status to stderr.
			fmt.Fprintln(stderr, "\n--- Supply Chain ---")
			if result.VerificationStatus != nil && *result.VerificationStatus == "skipped" {
				// Feature #230: the run asked for no build. Not a failure; the exit code is unchanged.
				if inCI() {
					fmt.Fprintln(stderr, "Build verification: "+skippedCIText)
				} else {
					fmt.Fprintln(stderr, "Build verification: "+skippedText)
				}
			} else if result.VerificationStatus != nil && *result.VerificationStatus == "allowance_used" {
				// Feature #229: no build left this month. Not a failure; the exit code is unchanged.
				fmt.Fprintln(stderr, "Build verification: "+allowanceUsedText(result.VerificationAllowanceLimit, result.VerificationAllowanceRenewsOn))
			} else if result.VerificationStatus != nil && *result.VerificationStatus == "needs_build_context" {
				// Feature #228: the Dockerfile copies project files the request did not carry. Not a failure.
				fmt.Fprintln(stderr, "Build verification: "+contextLineText(result.VerificationContextLine, result.HardenedDockerfile))
			} else if result.VerificationStatus != nil && *result.VerificationStatus == "not_verifiable_offline" {
				// Feature #202: the sandbox has no internet and a step needs a host with no cache.
				if result.VerificationOfflineLine != nil && result.VerificationOfflineHost != nil && *result.VerificationOfflineHost != "" {
					fmt.Fprintf(stderr, "Build verified: not verifiable offline (line %d: %s has no offline cache)\n",
						*result.VerificationOfflineLine, *result.VerificationOfflineHost)
				} else {
					fmt.Fprintln(stderr, "Build verified: not verifiable offline")
				}
			} else if result.Verified != nil {
				fmt.Fprintf(stderr, "Build verified: %v\n", *result.Verified)
				if result.VerificationError != nil {
					fmt.Fprintf(stderr, "  Verification error: %s\n", *result.VerificationError)
				}
			} else {
				fmt.Fprintln(stderr, "Build verified: (not run)")
			}
			if result.Sbom != nil {
				sbom := *result.Sbom
				if len(sbom) > 80 {
					sbom = sbom[:80] + "..."
				}
				fmt.Fprintf(stderr, "SBOM: %s\n", sbom)
				if result.SbomError != nil {
					fmt.Fprintf(stderr, "  SBOM error: %s\n", *result.SbomError)
				}
			} else if result.SbomStatus != nil && *result.SbomStatus == "too_large" {
				fmt.Fprintf(stderr, "SBOM: %s\n", sbomTooLargeText(result.SbomDetail))
			} else {
				fmt.Fprintln(stderr, "SBOM: (not run)")
			}
			if result.Attestation != nil {
				att := *result.Attestation
				if len(att) > 80 {
					att = att[:80] + "..."
				}
				fmt.Fprintf(stderr, "Attestation: %s\n", att)
				if result.AttestationError != nil {
					fmt.Fprintf(stderr, "  Attestation error: %s\n", *result.AttestationError)
				}
			} else {
				fmt.Fprintln(stderr, "Attestation: (not run)")
			}

			// B30/B32/B33: Check --fail-on threshold after output is written.
			if failOn != "none" {
				threshold := severityRank[failOn]
				for _, f := range result.Findings {
					if rank, ok := severityRank[f.Severity]; ok && rank >= threshold {
						return &ExitError{
							Code: 4,
							Err:  fmt.Errorf("finding %q (%s) meets --fail-on threshold %q", f.Rule, f.Severity, failOn),
						}
					}
				}
			}

			return nil
		},
	}

	cmd.Flags().StringVarP(&outputFile, "output", "o", "", "Write hardened Dockerfile to file instead of stdout")
	cmd.Flags().StringVar(&failOn, "fail-on", "none", "Exit 4 if any finding severity meets or exceeds this threshold (critical|high|medium|low|none)")
	cmd.Flags().StringVar(&policyID, "policy-id", "", "Policy ID (UUID) to apply when hardening")
	cmd.Flags().StringVar(&contextFile, "context-file", "", "Path to a JSON file with the deployment context (see https://rivexsecurity.com/docs/context)")
	cmd.Flags().StringVar(&buildContextDir, "build-context", "", "Project folder to send for build verification, honoring its .dockerignore (not the deployment context: see --context-file)")
	cmd.Flags().BoolVar(&verifyBuild, "verify-build", true, "Build the hardened Dockerfile in the sandbox; off in CI unless set, RIVEX_VERIFY_BUILD sets the default. Each build uses one of this month's verified builds")

	return cmd
}

// allowanceUsedText is the allowance_used text after "Build verification: " (Feature #229).
// The web app (web/app/artifact-status.js) prints the same text.
func allowanceUsedText(limit *int, renewsOn *string) string {
	text := "not run — this month's verified builds are used up"
	if limit != nil && *limit >= 0 {
		text += fmt.Sprintf(" (%d of %d)", *limit, *limit)
	}
	text += "."
	if renewsOn != nil {
		if d, err := time.Parse("2006-01-02", *renewsOn); err == nil {
			text += " They renew on " + d.Format("January 2, 2006") + "."
		}
	}
	return text
}
