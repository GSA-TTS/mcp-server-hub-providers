---
title: "GSA MCP Gateway Login.gov Provider"
description: "Login.gov-only provider image publishing and verification for the GSA MCP gateway"
status: draft
tier: 2
last_updated: "2026-12-03"
---

# Providers
The home of official Obot providers

`make build` produces static Go binaries with source paths, debug symbols, and
linker build IDs removed. Set `CGO_ENABLED=1` if a local build requires cgo.

The `providers` and `encryption-bins` Docker targets package UPX-compressed
binaries in `scratch` images. Obot consumes the existing `/obot-providers` and
`/bin/*-encryption-provider` paths with `COPY --from`; the images have no shell or
default command. A CA certificate bundle and writable `/tmp` are included for
running a binary directly with an explicit `--entrypoint`.

Compression minimizes executable size at the cost of build time and startup
decompression. To retain ordinary ELF binaries for debugging, binary inspection,
or environments that restrict executable unpacking, disable compression:

```sh
docker build --target providers --build-arg COMPRESS_BINARIES=false -t providers:uncompressed .
docker build --target encryption-bins --build-arg COMPRESS_BINARIES=false -t encryption-bins:uncompressed .
```

Docker builds cross-compile for the target platform, including `linux/amd64` and
`linux/arm64`, without running target binaries during the build. Local builds
remain uncompressed.

## Provider display text

### GSA Login.gov migration (not yet production-ready)

The Login.gov manifest uses `/obot-providers/providers` and command
`login.gov-auth-provider/bin/obot-provider`, replacing the legacy `gsa-tools`
registry layout. Existing stored provider configuration and legacy sessions must
be verified before adopting this image in Obot. Keep the `logingov_` table prefix.

Preserve `OBOT_LOGINGOV_AUTH_PROVIDER_*` settings. `PUBJWK_URL` is now optional;
when supplied it must match the selected environment's Login.gov signing certs
endpoint. Application assertion certificates are registered separately in the
Login.gov Partner Portal. ACR configuration requests assurance; it does not
establish IAL2 or AAL2 by itself. Login.gov does not support refresh-token attempts
here: expired sessions require a fresh authorization flow. The ignored refresh
duration setting is intentionally absent from this manifest.

Login.gov now pins the GSA OAuth extension immutably and references common from
the same repository; other providers retain their existing dependencies. Use
`make verify-logingov` with an explicitly approved disposable `POSTGRES_DSN` and
`LOGINGOV_DISPOSABLE_POSTGRES_TEST=approved`. This target uses no development
workspace overrides.

The isolated `logingov-provider` Docker target uses a digest-pinned Go 1.27.4
builder, does not install packages, and keeps the Login.gov ELF uncompressed.
It rebuilds and packages no other provider. Its environment file is
`.envrc.providers.logingov`. The intended deployment uses only the MCP gateway
components and Login.gov authentication, with no model providers. Startup,
gateway/admin flows without model providers, stored registry/configuration
compatibility, and exclusive Login.gov authentication must still be verified in
the final Obot application. Image build/layout/scans,
CI, human review, and live sandbox gates remain separate acceptance requirements.
Standalone tidy/vet/race tests and the isolated Linux/amd64 image build/layout
checks passed against the merged OAuth revision. The current local image scan
retains one UNKNOWN OpenPGP module finding, with no affected OpenPGP imports in
the standalone dependency graph; this is not a zero-finding security clearance.

### GSA Login.gov-only image publication

The GSA workflow builds only the `logingov-provider` target. It has no stock
providers image dependency and includes neither GitHub/Google authentication
nor model providers. The inherited `providers` and `encryption-bins` targets
remain available in the source tree but are not part of this publishing path.
The layout check requires exactly the Login.gov binary, manifest, shared error
template, and registry environment file, rejecting extra files, directories,
and symlinks. The workflow also checks that the CA bundle is nonempty.

The GSA build workflow verifies Linux/amd64 on PRs without publishing. Relevant
`main` pushes and `v*` tags verify, publish, and sign images at
`ghcr.io/gsa-tts/mcp-server-hub-providers/providers`, tagged with the full commit
SHA (`sha-<full-commit-SHA>`, plus the release tag for tag pushes). The same loaded
image is verified, scanned, and then published without rebuilding. Publication
requires Login.gov Go binary scan coverage and is blocked on HIGH/CRITICAL
scan findings; the complete all-severity report is retained without ignores.
Passing that severity gate is not a zero-finding scan or acceptance of UNKNOWN
findings; the remaining OpenPGP finding stays visible for human review.
The inherited encryption publisher does not run in this fork. There are no
GSA workflow writes to the upstream Obot registry.

Use the published digest as the final Obot build's `PROVIDERS_IMAGE` argument;
this workflow does not build or deploy the application. Final build wiring must
ensure no other stock provider layer is reintroduced. The stock image evaluated
during the earlier composition approach is excluded from this publishing path;
its packed-binary findings do not clear or invalidate the Login.gov-only image.
The final application still requires its own security scan and live Login.gov
and MCP gateway acceptance. Publication does not establish production acceptance.

For a separately authorized, already-extracted image filesystem, verify layout:

```sh
bash scripts/verify-logingov-provider-image.sh /path/to/extracted/obot-providers
```

The check requires the shared error template as well as the manifest/executable
and registry environment file. It neither runs the binary nor scans vulnerabilities.

Provider YAML references backend catalog messages in `name`, `description`, and
configuration parameters' `friendlyName` and `description`:

```yaml
name: "${google_auth_provider_name}"
description: "${google_auth_provider_description}"
```

Messages live in Obot's `pkg/i18n/messages/auth-providers/{locale}.json` or
`pkg/i18n/messages/model-providers/{locale}.json`. Use the YAML filename with
hyphens replaced by underscores as the key prefix. Parameter keys append the
lowercase configuration suffix and `friendly_name` or `description`.

Obot resolves references using `Accept-Language`, falling back to English for
missing or empty translations. Unknown keys retain their `${key}` reference.
Literal text remains valid; inline YAML `locales` maps are no longer supported.
Ship catalog additions in Obot together with updated provider registry images;
catalog changes require rebuilding Obot.

## Issues
Want to open an issue? Head over to the [Obot repo](https://github.com/obot-platform/obot/issues). Provider related issues will have the `providers` label.
