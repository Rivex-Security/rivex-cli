package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// Snippet consts — exact strings emitted by `rivex ci init --platform <name>`.
//
// Each snippet downloads the released Linux binary and checksums.txt from the public
// Rivex-Security/rivex-cli repo, checks the binary against the checksum, then hardens.
// No git clone, no `go install` (F64). Release asset names carry no version, so
// releases/latest/download always resolves.
//
// Feature #230: CI detection turns build verification off, so the hardening line is unchanged; a
// comment under it shows how to turn it on.
//
// Coupling note: the snippets reference `rivex harden Dockerfile -o Dockerfile.hardened` and
// rely on harden reading the key from RIVEX_API_KEY. If either changes, these snippet strings
// must be updated in lockstep.
const gitlabSnippet = `rivex-harden:
  image: alpine:3.20
  script:
    - wget -q https://github.com/Rivex-Security/rivex-cli/releases/latest/download/rivex_linux_amd64 https://github.com/Rivex-Security/rivex-cli/releases/latest/download/checksums.txt
    - grep ' rivex_linux_amd64$' checksums.txt | sha256sum -c -
    - chmod +x rivex_linux_amd64 && mv rivex_linux_amd64 rivex
    - ./rivex harden Dockerfile -o Dockerfile.hardened --api-url https://api.rivexsecurity.com
    # In CI the build is not verified. To build it in the sandbox, which uses one of your monthly verified builds, add: --verify-build --build-context .
  # Set RIVEX_API_KEY in Settings > CI/CD > Variables (masked)
`

const jenkinsSnippet = `stage('Rivex Harden') {
    agent {
        docker { image 'alpine:3.20' }
    }
    steps {
        withCredentials([string(credentialsId: 'rivex-api-key', variable: 'RIVEX_API_KEY')]) {
            sh '''
                wget -q https://github.com/Rivex-Security/rivex-cli/releases/latest/download/rivex_linux_amd64 https://github.com/Rivex-Security/rivex-cli/releases/latest/download/checksums.txt
                grep ' rivex_linux_amd64$' checksums.txt | sha256sum -c -
                chmod +x rivex_linux_amd64 && mv rivex_linux_amd64 rivex
                ./rivex harden Dockerfile -o Dockerfile.hardened --api-url https://api.rivexsecurity.com
                # In CI the build is not verified. To build it in the sandbox, which uses one of your monthly verified builds, add: --verify-build --build-context .
            '''
        }
    }
}
`

const azureSnippet = `- script: |
    wget -q https://github.com/Rivex-Security/rivex-cli/releases/latest/download/rivex_linux_amd64 https://github.com/Rivex-Security/rivex-cli/releases/latest/download/checksums.txt
    grep ' rivex_linux_amd64$' checksums.txt | sha256sum -c -
    chmod +x rivex_linux_amd64 && mv rivex_linux_amd64 rivex
    ./rivex harden Dockerfile -o Dockerfile.hardened --api-url https://api.rivexsecurity.com
    # In CI the build is not verified. To build it in the sandbox, which uses one of your monthly verified builds, add: --verify-build --build-context .
  displayName: 'Rivex Harden'
  env:
    RIVEX_API_KEY: $(RIVEX_API_KEY) # secret variables reach a script only through env
  # Set RIVEX_API_KEY as a secret pipeline variable in Azure DevOps
`

const bitbucketSnippet = `pipelines:
  default:
    - step:
        name: Rivex Harden
        image: alpine:3.20
        script:
          - wget -q https://github.com/Rivex-Security/rivex-cli/releases/latest/download/rivex_linux_amd64 https://github.com/Rivex-Security/rivex-cli/releases/latest/download/checksums.txt
          - grep ' rivex_linux_amd64$' checksums.txt | sha256sum -c -
          - chmod +x rivex_linux_amd64 && mv rivex_linux_amd64 rivex
          - ./rivex harden Dockerfile -o Dockerfile.hardened --api-url https://api.rivexsecurity.com
          # In CI the build is not verified. To build it in the sandbox, which uses one of your monthly verified builds, add: --verify-build --build-context .
        # Set RIVEX_API_KEY in Repository Settings > Repository variables
`

var platformSnippets = map[string]string{
	"gitlab":    gitlabSnippet,
	"jenkins":   jenkinsSnippet,
	"azure":     azureSnippet,
	"bitbucket": bitbucketSnippet,
}

func newCICmd() *cobra.Command {
	ci := &cobra.Command{
		Use:          "ci",
		Short:        "CI integration helpers",
		SilenceUsage: true,
	}
	ci.AddCommand(newCIInitCmd())
	return ci
}

func newCIInitCmd() *cobra.Command {
	var platform string
	var output string

	ciInit := &cobra.Command{
		Use:          "init",
		Short:        "Print a CI configuration snippet for the specified platform",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Validate platform before any I/O (validate-before-side-effects).
			snippet, ok := platformSnippets[platform]
			if !ok {
				fmt.Fprintf(cmd.ErrOrStderr(), "invalid platform %q — valid platforms: azure, bitbucket, gitlab, jenkins\n", platform)
				return &ExitError{Code: 1, Err: fmt.Errorf("invalid platform %q", platform)}
			}

			// Write to file or stdout.
			if output != "" {
				if err := os.WriteFile(output, []byte(snippet), 0o644); err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "error writing output file: %v\n", err)
					return &ExitError{Code: 1, Err: err}
				}
				return nil
			}

			fmt.Fprint(cmd.OutOrStdout(), snippet)
			return nil
		},
	}

	ciInit.Flags().StringVar(&platform, "platform", "", "CI platform to target (gitlab|jenkins|azure|bitbucket)")
	ciInit.Flags().StringVarP(&output, "output", "o", "", "Write snippet to file instead of stdout")
	return ciInit
}
