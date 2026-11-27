# Rivex CLI

`rivex` hardens your Dockerfiles from a terminal or a CI job. It is a client of the [Rivex](https://rivexsecurity.com) API: it sends a Dockerfile, and gets back the hardened Dockerfile and the findings. You need a Rivex account and an API key.

The full guide is at [rivexsecurity.com/docs/cli](https://rivexsecurity.com/docs/cli).

## Install

Download the binary for your system from the [latest release](https://github.com/Rivex-Security/rivex-cli/releases/latest), make it executable and put it on your `PATH`.

Every release has a `checksums.txt`. To check a download, run this in the folder that holds it:

```sh
sha256sum --check --ignore-missing checksums.txt      # Linux
shasum -a 256 --check --ignore-missing checksums.txt  # macOS
```

The checksums prove the file arrived intact. To also prove they come from this repository's release workflow, which we recommend in CI, check their [Sigstore](https://www.sigstore.dev) signature with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```sh
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/Rivex-Security/rivex-cli/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

With Go installed, you can also run `go install github.com/Rivex-Security/rivex-cli@latest`.

## Use

Create an API key in the Rivex app (API keys page), then:

```sh
export RIVEX_API_KEY='<your-api-key>'
rivex harden Dockerfile > Dockerfile.hardened
```

The hardened Dockerfile goes to standard output and the findings to standard error. To fail a CI job on findings, add `--fail-on high` (exit code 4). `rivex ci init --platform gitlab` prints a ready-made CI configuration.

## GitHub Action

```yaml
- uses: Rivex-Security/rivex-cli@v1
  with:
    dockerfile: Dockerfile
    api-key: ${{ secrets.RIVEX_API_KEY }}
    fail-on: high
```

The inputs are listed in [`action.yml`](action.yml).

## About this repository

This repository is published from Rivex's main repository; changes are made there and exported here. Issues are welcome, and changes are proposed in an issue: see [CONTRIBUTING.md](CONTRIBUTING.md).

Licensed under the [Apache License 2.0](LICENSE).
