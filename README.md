<img width="1200" height="628" alt="Titus - high-performance secrets scanner for source code, git history, and binary files" src="https://github.com/user-attachments/assets/c42a712a-58bb-48bf-a947-abba8a851e68" />

# Titus: High-Performance Secrets Scanner

[![Go](https://img.shields.io/badge/Go-1.27.0+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/praetorian-inc/titus/ci.yml?branch=main&label=CI)](https://github.com/praetorian-inc/titus/actions)

**Titus** is a high-performance secrets scanner that detects credentials, API keys, and tokens in source code, files, and git history. It ships with 487 detection rules covering hundreds of services and credential types, drawn from [NoseyParker](https://github.com/praetorian-inc/noseyparker) and [Kingfisher](https://github.com/mongodb/kingfisher). Titus runs as a CLI, a Go library, a Burp Suite extension, and a Chrome browser extension — all sharing the same detection engine and rule set.

Built for security engineers, penetration testers, and DevSecOps teams, Titus combines [Hyperscan](https://github.com/intel/hyperscan)/[Vectorscan](https://github.com/VectorCamp/vectorscan)-accelerated regex matching with live credential validation to find and verify leaked secrets across your entire codebase.

## Table of Contents

- [Why Titus?](#why-titus)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Scanning Options](#scanning-options)
- [Finding Scoring](#finding-scoring)
- [Go Library](#go-library-for-secrets-detection)
- [Burp Suite Extension](#burp-suite-extension-for-secret-scanning)
- [Browser Extension](#chrome-browser-extension-for-secret-scanning)
- [Building from Source](#building-from-source)
- [Contributing](#contributing)
- [License](#license)

## Why Titus?

- **Fast secrets scanning**: Regex matching accelerated by [Hyperscan](https://github.com/intel/hyperscan)/[Vectorscan](https://github.com/VectorCamp/vectorscan) when available, with a pure-Go fallback for portability on any platform.
- **Broad credential detection coverage**: 487 rules detect API keys, tokens, and credentials for AWS, GCP, Azure, GitHub, Slack, databases, CI/CD systems, and hundreds more services.
- **Live secret validation**: Detected secrets are checked against their source APIs to confirm whether they are active, reducing false positives and prioritizing remediation.
- **Risk-based severity scoring**: Every finding receives a numeric score (0–100) and severity tier (info → critical). Scores are tuned by static rule metadata, code-accessibility context, and live API calls that measure the real blast radius of a credential — so the most dangerous findings always surface first.
- **Container image scanning**: Scan Docker and OCI images directly from any registry, tarball, or OCI layout directory — no Docker daemon or binary required.
- **Multiple interfaces for every workflow**: Scan from the CLI, embed as a Go library, passively scan HTTP traffic in Burp Suite, or scan web pages in Chrome during application security testing.
- **Binary file extraction**: Extract and scan secrets from Office documents, PDFs, archives (zip, tar, 7z), mobile apps (APK, IPA), browser extensions, and more.

## Installation

Download a prebuilt binary from the [Releases](../../releases) page, or build from source:

```bash
make build
```

The binary will be at `dist/titus`.

## Quick Start

```bash
# Scan a file for secrets
titus scan path/to/file.txt

# Scan a directory for leaked credentials
titus scan path/to/directory

# Scan a public GitHub repository (no token needed; network access must be enabled)
titus scan --online github.com/org/repo

# Scan a public GitLab project (no token needed)
titus scan --online gitlab.com/namespace/project

# Scan remote files one at a time, deleting each temporary download after scanning
titus scan --online --url https://example.com/config.txt --url https://example.com/archive.zip --extract all

# Read additional URLs from a file (one URL per line)
titus scan --online --url-file urls.txt --extract all

# Scan git history for secrets in past commits
titus scan --git path/to/repo

# Scan all local repositories beneath a parent directory, including their history
titus scan --git path/to/parent

# Scan a Docker / OCI image (pulled from a registry — no docker daemon required)
titus scan --online --docker alpine:latest

# Validate detected secrets against source APIs
titus scan path/to/code --validate --online
```

Results are written to a datastore (`titus.ds` by default) and printed to the console.

### Network Access (offline by default)

Titus makes no network connections unless you opt in with the global `--online` flag or the environment variable `TITUS_ONLINE=1` (`true`, `yes` and `on` also work). Without it, every feature that needs the network fails fast with an error such as:

```
network access is disabled: pass --online or set TITUS_ONLINE=1 to use --validate
```

Features that need network access:

- `scan --validate` and `scan --score-scope` (live validation and dynamic scoring)
- remote scan targets: GitHub/GitLab repositories, `s3://` buckets, Asana and Google Drive URLs, `--url`/`--url-file`, Docker images pulled from a registry, and the Docker registry listing and bulk scan flags
- every `enum` subcommand (and the hidden pre-`enum` aliases such as `titus github`), and `analyze`
- `validate` requests sent to `titus serve` (scan requests work offline)

Everything else works offline: scanning files, directories and local git repositories (`scan --git` never fetches from a repository's remotes), Docker tarballs, OCI layouts and registry ZIPs, `report`, `explore`, `rules` and `serve` scan requests. As a safety net, the shared HTTP transport refuses to dial anything but loopback while offline, so a missed check still cannot connect, and git runs with every transport protocol disabled.

```bash
titus scan path/to/code --validate --online
TITUS_ONLINE=1 titus enum github --org my-org
```

### Subcommands

<!-- BEGIN generated: cli-subcommands -->
Titus organizes its functionality into these focused subcommands:

```bash
titus analyze # Analyze a credential on demand — detect type, validate, score, and enumerate resources
titus compact # Shrink a datastore written by an older version
titus enum    # Enumerate remote services for secrets
titus explore # Interactively explore scan results
titus report  # Generate a report from scan results
titus rules   # Manage detection rules
titus scan    # Scan a target for secrets
titus serve   # Run as streaming server for Burp extension integration
titus version # Show version information
```
<!-- END generated: cli-subcommands -->

Every subcommand accepts `--help` for its own flags. The top-level `titus <provider>` forms that predate `titus enum <provider>` still work, but they are hidden and deprecated rather than aliases, so they are listed in the generated reference instead of here.

<!-- BEGIN generated: cli-aliases -->
The full reference — every subcommand, alias and flag, including the ones hidden from `--help` — is generated into [docs/CLI.md](docs/CLI.md).
<!-- END generated: cli-aliases -->

## Scanning Options

### GitHub & GitLab Scanning

Scan public repositories directly by URL — no API token required:

```bash
# Scan a GitHub repository
titus scan github.com/kubernetes/kubernetes

# Scan a GitLab project
titus scan gitlab.com/gitlab-org/cli

# Full URLs work too
titus scan https://github.com/org/repo
titus scan https://gitlab.com/namespace/project.git
```

For organization-wide or user-wide scanning, use the dedicated subcommands:

```bash
# Scan all public repos in a GitHub org
titus github --org kubernetes

# Scan all repos in a GitHub org with a token (private repos + higher rate limits)
titus github --org kubernetes --token $GITHUB_TOKEN

# Scan all repos for a GitHub user
titus github --user octocat

# Scan all projects in a GitLab group
titus gitlab scan --group mygroup --token $GITLAB_TOKEN

# Scan a single repo with git history (finds deleted secrets)
titus github scan owner/repo --git
```

Tokens are optional for public repositories. Set `GITHUB_TOKEN` or `GITLAB_TOKEN` (or use `--token`) for private repository access and higher API rate limits.

### Docker / OCI Image Scanning

Titus scans container images directly from an OCI registry, a local `docker save` tarball, an OCI image layout directory, or a Docker Distribution registry ZIP. It scans image manifest and config metadata and every regular file in every layer, including lower-layer files deleted by later layers. Registry pulls work without a Docker daemon or `docker` binary.

```bash
# Pull from a registry and scan
titus scan --docker alpine:latest
titus scan docker://ghcr.io/owner/repo:tag

# Pull from registries on custom ports
titus scan --docker --docker-ssl=true registry.example.com:5443/team/app:latest
titus scan docker://registry.example.com:5000/team/app:latest --docker-ssl=false

# Scan an image saved to a tarball:
#   docker save my-app:latest -o my-app.tar
#   podman save my-app:latest -o my-app.tar
titus scan --docker ./my-app.tar

# Scan an OCI image layout directory:
#   docker buildx build --output type=oci,dest=./img/ .
#   skopeo copy docker://my-app:latest oci:./img:latest
titus scan --docker ./img/

# Scan every tag in a Docker Distribution registry backup offline
titus scan --docker ./DockerRegistry.zip

# Scan multiple registry backups together
titus scan --docker ./RegistryA.zip ./RegistryB.zip
```

Put the port in the image reference as `host:port/repository:tag`. Use `--docker-ssl=true` to require HTTPS with normal certificate verification or `--docker-ssl=false` for plain HTTP. Omit the flag for automatic protocol selection.

For a registry ZIP, use `--docker` or `--docker-scan-all`. Titus reads the tag links and blobs under `docker/registry/v2/`, including exports nested under `Layers/` and ZIP entries written with Windows backslashes. It scans every tagged image and each platform in its manifest index directly from the ZIP. Missing foreign layers are reported and skipped.

Registry ZIP scans print repository and tag counts to stderr, followed by a progress line after each image is read. Use `--quiet` to hide these progress lines.

Multiple ZIP paths passed to `--docker` or `--docker-scan-all` share one scan and datastore. Titus reuses identical registry layers and metadata across the archives, matches each distinct content blob once, and records each archive and tag location. With `--output :auto:`, the combined datastore is `docker-registry-zips.ds`.

```bash
# Scan every tag in one repository
titus scan --docker-all-tags --docker-ssl=false registry.example.com:5000/team/app

# List fully qualified repository names, one per line
titus scan --docker-list-images --docker-ssl=false registry.example.com:5000

# List tags and timestamps for one repository
titus scan --docker-list-tags --docker-ssl=false registry.example.com:5000/team/app

# List every repository with its tags and timestamps
titus scan --docker-list-all --docker-ssl=false registry.example.com:5000

# Scan the newest tag in each repository
titus scan --docker-all-images --docker-ssl=false registry.example.com:5000

# Scan every tag in every repository
titus scan --docker-scan-all --docker-ssl=false registry.example.com:5000

# List repositories in a public Docker Hub namespace
titus scan --docker-list-images docker.io/library
```

Registry-wide operations use the registry catalog or a public Docker Hub namespace. For the newest tag, Titus reads `history[0].v1Compatibility.created` from Docker schema 1 manifests, the image creation date from Docker schema 2 or OCI images, or `last_updated` for Docker Hub tags. When dates are equal or all missing, Titus prefers `latest` if present and otherwise uses alphabetical order. The newest-tag scan skips repositories without tags.

The tag listings use the same timestamps and show tags newest first under each repository. Timestamps use UTC. Tags with no date appear as `(unknown)`.

Bulk scans (`--docker-scan-all`, `--docker-all-images`, and `--docker-all-tags`) print compact progress counters to stderr, throttled to at most one update per two seconds per phase while work advances. Initial and final totals always print. Per-image/tag/repository “finished reading” messages are omitted. Retries and warnings remain visible; `--verbose` adds current repository/tag details and `--quiet` suppresses progress.

For live registries, `--docker-scan-all` first inventories tags across all repositories, then reports an overall `N/M images processed` count as each tagged image finishes being read. Tags count separately even when they reference the same image. `--docker-image-workers` controls concurrent images, `--readers` limits active layer readers across those images, and `--workers` controls content matching workers. All three default to the CPU count; no concurrency flags are needed. Layers download over HTTP/1.1, one connection per reader, because parallel downloads over a single HTTP/2 connection are slower. If the CPU is not fully used, try a higher `--readers` value.

Tag inventory lists up to 32 repositories concurrently and reports `Listed tags for N/M repositories`. Registry catalog pagination and pagination within each repository remain sequential.

Use `--docker-image-limit N` with `--docker-scan-all` to scan at most N tagged images (default `0`: unlimited). Live registries select tags in repository/tag name order after inventory, and progress uses the limited total. With registry ZIPs, the limit is shared across all ZIPs in argument order; each tag counts as one image, including tags whose manifest contains multiple platforms.

```bash
titus scan --docker-scan-all --docker-image-limit 100 registry.example.com
```

Live bulk scans reuse layers by compressed digest across tags and repositories within the same run, including concurrent requests for a layer. Shared layers are downloaded and read once, and the scan ends by reporting how many new layers it read and how many layer references it reused. By default, for `--docker-scan-all`, only files with matches (or pending matching retries) retain paths for replay to subsequent images. Clean content retains a compact blob record for `--incremental`, without per-image provenance. This reduces database writes and cached file paths while preserving all finding locations. Use `--docker-store-clean-provenance` to keep every clean location as well. Locations of files in images are stored compactly: each image, layer, and file path once, and which files each layer holds and which layers each image has. When `--incremental` skips a layer of a new image, the image is still added to the locations of the layer's findings. Datastores from older versions keep working; run `titus compact titus.ds` to convert one and shrink it. Each image's manifest and config are still scanned. Layer reuse is scoped to the current run.

OCI artifacts are scanned by default in single-reference, bulk registry, and registry ZIP scans. Titus advertises the OCI artifact manifest media type and supports artifact manifests with `blobs`, OCI image manifests carrying artifact payloads, and indexes containing artifacts. It scans manifest/config metadata and payload blobs, automatically extracting supported artifact archives within the configured file-size and extraction limits. Live bulk scans reuse shared artifact payloads while preserving each tag's finding locations. Each tagged artifact counts once toward progress and `--docker-image-limit`; index children do not consume additional slots. Subject descriptors are scanned as manifest metadata; their referenced images are not downloaded implicitly. Plain files pushed with an image config, such as VM disk images, are scanned as files too when the config lists no diff IDs and every layer has a file name.

If a live bulk scan cannot read an image, for example because a blob is missing, access is denied, or a layer is malformed, it warns, skips that image, and continues. The images skipped this way, including those skipped because of rate limits, are listed again at the end, and rerunning with `--incremental` tries them again. A scan still stops when the datastore cannot be written, when tags cannot be listed, or when 100 images in a row fail with network errors. Single-image and registry ZIP scans report these errors as failures.

Every scan ends by reporting how many files it skipped for being larger than `--max-file-size`. Layers skipped by `--incremental` are not read, so their files are not counted.

Legacy signatures and SBOMs without `artifactType` are recognized from non-filesystem layer media types, including children selected from image indexes. A complete JSON payload mislabeled as a tar layer is scanned as JSON when its first tar header is invalid. Genuine malformed archives and invalid headers after a file has already been read remain errors.

Registry tag listings can contain deleted or unavailable tags. Bulk scans warn and skip a tag when its initial manifest request returns HTTP 404 with the registry's `MANIFEST_UNKNOWN` error. `--docker-scan-all` reports the skipped count; progress and `--docker-image-limit` count attempted tags, including unavailable ones. Newest-image scans try the next available tag. An explicit single-image request still fails if its tag is missing.

For a multi-platform image in a live registry, Titus scans the layers of one platform (`linux/amd64` when available), plus the index and the manifest and config of every other platform. Add `--docker-all-platforms` to scan the layers of every platform too, which downloads more; `--docker-limit-size` then counts all platforms. Indexes that contain attestations or other artifacts are always scanned in full, as are registry ZIPs. Findings from other platforms and from the index are located under `/manifests/sha256:…`. A platform missing from the registry is reported as a warning and skipped.

```bash
titus scan --docker --docker-all-platforms registry.example.com/team/app:latest
```

When a registry answers HTTP 429, Titus pauses its requests and retries after 10, 20, 40, and 60 seconds. If a request is still rate-limited, bulk scans skip that image with a warning and continue; a single-image scan fails. A run stops with an error only if it is rate-limited 10 times in less than a minute, counting concurrent requests rejected together as one, or if a bulk scan skips 5 images or repositories in a row because of rate limits, counting those skipped at about the same time as one. Findings stored so far are kept, and rerunning with `--incremental` skips layers that were already completed.

With `--incremental`, `--docker-scan-all` and `--docker-all-tags` skip tags whose manifest an earlier scan already covered in full. Titus sends one `HEAD` request per tag to compare its current digest, and fetches the manifest and config only when the digest is new. The first incremental run after upgrading records the digests. Registries that do not report digests this way are scanned as before. A new tag for an already scanned manifest is not added to the locations of its findings. Changing `--docker-all-platforms` checks every image again.

Interrupted live layer and artifact blob streams retry up to three total attempts with exponential backoff. A retry reopens the immutable blob and discards its already-read prefix before continuing, so earlier file callbacks are not replayed. Retrying can transfer the prefix again; it does not require buffering entire layers in memory or on disk. Permanent errors and exhausted retries fail the image.

For example, this uses eight image workers, layer readers, and matching workers on an eight-core host:

```bash
titus scan --docker-scan-all --incremental registry.example.com
```

Authentication uses your existing Docker / Podman config (`~/.docker/config.json`, `${XDG_RUNTIME_DIR}/containers/auth.json`). Private registries that need a fresh login should first be authenticated with `docker login` (or `podman login`, or `crane auth login`) — titus does not prompt for credentials.

### Viewing Scan Results

Use `report` to re-read findings from a previous scan:

```bash
# Human-readable summary of detected secrets
titus report

# JSON output for programmatic processing
titus report --format json

# SARIF output for CI/CD integration with GitHub Advanced Security
titus report --format sarif

# Report from a specific datastore
titus report --datastore path/to/titus.ds

# Only findings from one repository (host-qualified as recorded, or without the host)
titus report --repo github.com/acme/api

# Repeat a selector, or combine selectors; a location matching any value is kept
titus report --namespace github.com/acme --namespace gitlab.example.com/acme --path src/config.yaml

# List the repository, namespace and path values that select current findings
titus report sources

# List every recorded source, including sources with no findings
titus report sources all
```

You can also control the output format at scan time with `--format`:

```bash
titus scan path/to/code --format json
```

### Validating Detected Secrets

Pass `--validate` during a scan to check detected secrets against their source APIs:

```bash
titus scan path/to/code --validate --online
```

Validation needs network access ([`--online` or `TITUS_ONLINE=1`](#network-access-offline-by-default)). It runs concurrently (4 workers by default, configurable with `--validate-workers`) and marks each finding as confirmed, denied, or unknown.

AppSync and Azure Search keys are checked only when the surrounding snippet identifies one distinct service endpoint (including the index for Azure Search). Missing or ambiguous endpoints and HTTP redirects leave the result unknown; Titus does not follow redirects with these keys.

### Filtering Detection Rules

```bash
# List all available detection rules
titus rules list

# Scan with only specific rules (e.g., AWS and GCP credentials)
titus scan path/to/code --rules-include "aws,gcp"

# Add rules that are off by default, such as Azure container registry addresses
titus scan path/to/code --rules-add titus.acr.1

# Exclude rules by pattern
titus scan path/to/code --rules-exclude "kingfisher.generic"

# Use a custom rules file for organization-specific secrets
titus scan path/to/code --rules path/to/custom-rules.yaml

# Opt in to rules marked noisy: true (high false-positive rate, off by default)
titus scan path/to/code --include-noisy
```

Rules marked `visible: false` are helpers that capture context for other rules, such as a client ID, account name or host, rather than a secret. Their patterns still run, but their matches are never reported, by the CLI or the Go library, even when the rule is selected explicitly.

### Extracting Secrets from Binary Files

Titus can extract text from binary file formats and scan the contents for secrets:

```bash
# Extract and scan all supported binary formats
titus scan path/to/files --extract=all

# Target specific formats
titus scan path/to/files --extract=xlsx,docx,pdf,zip
```

Supported formats include Office documents (xlsx, docx, pptx, odp, ods, odt), PDFs, Jupyter notebooks, SQLite databases, email (eml, rtf), and archives (zip, tar, tar.gz, jar, war, ear, apk, ipa, crx, xpi, 7z, nupkg, snupkg). Archives are recursively extracted up to configurable depth and size limits.

```bash
# Include compiled binaries and UTF-16 text inside supported nested archives
titus scan --docker --extract=all --experimental-binary-scan ./DockerRegistry.zip
```

`--experimental-binary-scan` extracts printable ASCII strings, including ASCII-range UTF-16LE and UTF-16BE strings, from compiled binaries such as DLLs, EXEs and ELF files. Findings use line positions in the extracted text. With archive extraction enabled, it also decodes UTF-16 text inside ZIP, TAR, GZ and 7z files. The existing file and extraction size limits apply.

```bash
# Tune extraction limits for large codebases
titus scan path/to/files --extract=all \
  --extract-max-size 10MB \
  --extract-max-total 100MB \
  --extract-max-depth 5
```

For SQLite databases, Titus extracts text from all tables (1000 rows per table by default). Use `--sqlite-row-limit` to adjust:

```bash
# Full dump of all SQLite tables (no row limit)
titus scan path/to/files --extract=all --sqlite-row-limit 0

# Custom row limit per table
titus scan path/to/files --extract=all --sqlite-row-limit 5000
```

## Finding Scoring

Every finding Titus produces carries a numeric score from 0–100 and a severity tier:

| Score | Severity |
|-------|----------|
| 0–20 | info |
| 21–40 | low |
| 41–60 | medium |
| 61–80 | high |
| 81–100 | critical |

Scores start from the rule's `base_score` and are adjusted by **modifiers** — conditions that raise or lower the score based on what is known about the credential:

```bash
# Score findings using static rule metadata only (no network calls)
titus scan path/to/code

# Score findings AND make live API calls to verify credential blast radius
# (calls AWS STS/IAM and GitHub API for supported credential types; needs --online)
titus scan path/to/code --score-scope --online

# Override the accessibility context (default: private, no network requests)
titus scan path/to/code --accessibility public   # no penalty for public repos
titus scan path/to/code --accessibility private  # -25 penalty (default for local scans)
```

Titus ships with YAML scorers for AWS credentials, GitHub PATs, and Slack tokens, plus Go-based SDK scorers that perform live IAM policy enumeration (AWS) and repository permission checks (GitHub fine-grained PATs) when `--score-scope` is enabled.

See [docs/scoring.md](docs/scoring.md) for the complete reference: severity tiers, modifier kinds, built-in scorer details, and how to write your own YAML or Go scorers.

## Go Library for Secrets Detection

Titus can be imported as a Go library to add secrets detection to your own tools and pipelines.

```bash
go get github.com/praetorian-inc/titus
```

```go
package main

import (
    "fmt"
    "log"

    "github.com/praetorian-inc/titus"
)

func main() {
    // Initialize the secrets scanner with default rules
    scanner, err := titus.NewScanner()
    if err != nil {
        log.Fatal(err)
    }
    defer scanner.Close()

    // Scan a string for API keys, tokens, and credentials
    matches, err := scanner.ScanString(`aws_access_key_id = AKIADEADBEEFDEADBEEF`)
    if err != nil {
        log.Fatal(err)
    }

    for _, match := range matches {
        fmt.Printf("%s (rule: %s) at line %d\n",
            match.RuleName, match.RuleID,
            match.Location.SourceSpan.Start.Line,
        )
    }
}
```

The library also supports scanning bytes and files, validating detected secrets, and loading custom rules:

```go
// Scan a file for leaked credentials
matches, err := scanner.ScanFile("/path/to/config.json")

// Enable validation to check if detected secrets are live
scanner, err := titus.NewScanner(titus.WithValidation())

// Load custom detection rules for organization-specific secrets
rules, err := titus.LoadRulesFromFile("/path/to/rules.yaml")
scanner, err := titus.NewScanner(titus.WithRules(rules))
```

See [docs/library-usage.md](docs/library-usage.md) for the full API reference, concurrency patterns, and more examples.

## Burp Suite Extension for Secret Scanning

The Burp extension scans HTTP responses for secrets during proxy traffic and active penetration testing.

### Setup

#### Linux / macOS (Build from Source)

```bash
# Build the CLI and Burp extension JAR, install CLI to ~/.titus/
make install-burp
```

Then load `dist/titus-burp-1.0.0-all.jar` in Burp Suite under Extensions > Add.

#### Windows (Download from Releases)

1. Download `titus-windows-amd64.exe` and `titus-burp-<version>.jar` from [Releases](../../releases)
2. Create the Titus directory and install the binary:
   ```powershell
   mkdir %USERPROFILE%\.titus
   copy titus-windows-amd64.exe %USERPROFILE%\.titus\titus.exe
   ```
3. Load the JAR in Burp Suite under Extensions > Add

#### Linux / macOS (Download from Releases)

1. Download the appropriate binary for your platform and `titus-burp-<version>.jar` from [Releases](../../releases):
   - `titus-linux-amd64` or `titus-linux-arm64` for Linux
   - `titus-darwin-amd64` or `titus-darwin-arm64` for macOS
2. Install the binary:
   ```bash
   mkdir -p ~/.titus
   cp titus-<platform> ~/.titus/titus
   chmod +x ~/.titus/titus
   ```
3. Load the JAR in Burp Suite under Extensions > Add

The extension launches a `titus serve` process in the background and communicates over stdin/stdout using NDJSON. Detection rules are loaded once at startup. Validation from the extension needs network access: start Burp with `TITUS_ONLINE=1` in its environment, otherwise `titus serve` answers validate requests with a "network access is disabled" error.

### Serve protocol

`titus serve` reads NDJSON requests on stdin and writes NDJSON responses on stdout (diagnostics go to stderr). Rules are loaded once per process. It first sends `{"success":true,"type":"ready","data":{"version":"2.0.0"}}`.

A request **without** an `id` (protocol v1, used by the Burp extension) is handled before the next request is read, and its response has no `id`. A request **with** a caller-chosen string `id` (v2) runs concurrently with other such requests, up to `--workers` at a time; responses may arrive out of order and always echo the `id`. All blob matching, from every request, runs on one shared pool of `--workers` goroutines with at most 2 x `--workers` blobs queued, so enumeration (and stdin reading, once `--workers` requests are in flight) is held back while the pool is busy. Read responses while you write requests.

| Request | Response |
|---|---|
| `{"type":"scan","id":"c1","payload":{"content":"<text>","source":"<label>"}}` | `{"success":true,"type":"scan","id":"c1","data":{"source":"<label>","matches":[<match>...]}}` |
| `{"type":"scan_batch","id":"b1","payload":{"items":[{"content":"..","source":".."}]}}` | `{"success":true,"type":"scan_batch","id":"b1","data":{"results":[..],"total":N}}` |
| `{"type":"validate","id":"v1","payload":{"rule_id":"..","secret":"..","named_groups":{}}}` | `{"success":true,"type":"validate","id":"v1","data":{"status":"..","confidence":0.9,"message":".."}}` (needs `--online` / `TITUS_ONLINE=1`) |
| `{"type":"scan_path","id":"p1","payload":{"path":"/abs/file-or-dir","source":"<label>","git":false}}` | one aggregated response, below |
| `{"type":"scan_git","id":"g1","payload":{"path":"/abs/repo","walk_all":true}}` | streamed `scan_git_result` messages, then `scan_git_done`, each with the `id` |
| `{"type":"close"}` | none: waits for the requests in flight, then exits 0 (as does the end of stdin) |

Errors are `{"success":false,"type":"<request type>","id":"<id>","error":"<message>"}`.

**scan_path (v2)** scans a local file or directory like `titus scan <path>`, using the server's `--extract` (default `all`), `--experimental-binary-scan`, `--extract-max-size`/`-total`/`-depth`, `--max-file-size` and `--ignore` (the payload's `max_file_size`, `extract_archives` and `ignore_file` override them). Archives are recognised by extension and by magic bytes (zip, gzip, tar, tar.gz, 7z, bzip2, xz), nested up to `--extract-max-depth`. With `"git":true` the path is a local git repository (bare or not) whose full history is scanned like `titus scan --git`, with local git operations only (never a fetch). The path must be absolute and exist; URLs are refused.

```json
{"success":true,"type":"scan_path","id":"p1","data":{
  "source":"<label>","files_scanned":3,"bytes_scanned":156,"blobs_deduped":1,
  "matches":[{ <match>,
    "locations":[{"path":"pkg.zip!inner/a.tar.gz!etc/app.env","commit":null,"commit_date":null}]}]}}
```

`<match>` is the v1 match object (`RuleID`, `RuleName`, `Location`, `Groups`, `NamedGroups`, `Snippet`, ...). `locations` lists every place the matching content was found: `path` is relative to the scanned directory (the file name when a file was scanned) with `!` between archive levels; `commit` and `commit_date` (RFC 3339) are set for blobs from git history. `files_scanned` and `bytes_scanned` count every blob enumerated (files, archive members, git blobs). The server caches the matches of every blob it has matched, keyed by blob ID: content seen again, in the same request or a later one, is not matched again (`blobs_deduped` counts these) and its cached matches are reported with the new location. A v1 `scan_path` (no `id`) keeps the streamed `scan_path_result` / `scan_path_done` messages.

**Datastore and provenance.** With `titus serve --datastore DIR` (and optionally `--store-blobs`) every blob with matches that any request scans (`scan`, `scan_batch`, `scan_path` including archive members, `scan_path` with `"git":true`, `scan_git`) is recorded, with its matches, findings and provenance, in a datastore like the one `titus scan --output DIR` writes, so `titus explore DIR` and `titus report DIR` work on the result. Blobs without matches are skipped, so the datastore stays small however much is scanned; `--datastore-all-blobs` records them too, with their provenance, as `titus scan` does (needed only to use the datastore with `titus scan --incremental`). A blob whose content was matched earlier still gets the new request's provenance. An existing datastore is appended to. Writes are batched and flushed before each response, at `close` and at the end of stdin; nothing leaves the machine.

Any request may carry a `provenance` JSON object, either in its payload or next to it (the payload's wins), for example `{"type":"scan_path","id":"p1","payload":{"path":"/abs/dir","provenance":{"source":"upload","path":"batch 12 / bundle.tar.gz","url":"https://files.example/batch/12"}}}`. It is stored as extended provenance on every blob that request scanned (for `scan_path` and `scan_git`, next to the file, archive-member or git provenance the blob already has). `explore` shows its `source` as the source facet and its `path` as the location, and its `title`, `name`, `owner`, `url`, `project` fields in the details. A `scan` or `scan_batch` item without a `path` in the provenance uses the item's `source` as the path. Without `--datastore` the field is accepted and ignored.

### Burp Extension Features

- **Passive secret scanning**: automatically scans proxy traffic as it flows through Burp
- **Active secret scanning**: right-click context menu to scan selected requests
- **Deduplication**: same secret is reported only once per engagement
- **Fast-path filtering**: binary content, images, and non-text responses are skipped
- **Live credential validation**: check detected secrets against source APIs to confirm if they're active
- **False positive management**: mark findings as false positives to filter noise
- **Severity classification**: findings color-coded by risk (High/Medium/Low)
- **Export**: save findings to JSON for reporting

### Burp Extension Interface

The extension adds a **Titus** tab to Burp with three sub-tabs:

**Secrets**: All detected secrets with filtering by type, host, and validation status.

<img width="1423" height="718" alt="Titus Burp Suite extension secrets tab showing detected API keys and credentials with validation status" src="https://github.com/user-attachments/assets/0c0a17b1-2ae0-4305-a8c0-386ec08d366f" />

- **Validation status**: Shows whether secrets have been checked (Active/Inactive/Unknown)
- **Filtering**: Click Type, Host, or Status buttons to filter by specific values; use the search box for text and regex matching
- **Bulk actions**: Select multiple rows to validate or mark as false positive in batch
- **Secret Details panel**: Select a finding to view:
    - **Details**: Rule info, category, full secret value, first seen timestamp
    - **URLs**: All locations where this secret was found
    - **Validation**: Validation result with details (e.g., AWS account ID, ARN)
    - **Request/Response**: Full HTTP traffic with the secret highlighted


**Statistics**: Aggregate view of secrets grouped by type and host.

<img width="1964" height="848" alt="Titus Burp Suite extension statistics tab showing secrets by type and host" src="https://github.com/user-attachments/assets/bace159d-c74a-45e0-8162-035078dd8c2c" />

- **Summary**: Total unique secrets, hosts scanned, validation breakdown (active vs inactive), and false positive count
- **Secrets by Type**: Count of each secret type with category classification
- **Secrets by Host**: Number of secrets found per host

**Settings**: Configure scanning options, validation, and severity mappings.

<img width="2164" height="1192" alt="Titus Burp Suite extension settings tab with scan configuration options" src="https://github.com/user-attachments/assets/396b3844-561c-4f3b-94b8-f9a9e3f5e5a1" />

- **Scan Settings**:
    - *Passive scanning*: Automatically scan all proxy traffic (enabled by default)
    - *Request body scanning*: Also scan request bodies for secrets sent by the application
    - *Validation*: Enable to check secrets against source APIs (makes outbound requests and may trigger alerts)
- **Scan Parameters**: Worker threads, max file size, context snippet length
- **Severity Configuration**: Customize severity levels per secret category
- **Actions**: Clear cache, reset settings, save/export findings to JSON


When viewing any request in Burp, a **Titus** tab appears in the response inspector if secrets are detected, providing quick access to findings without switching to the main Titus tab.

<img width="2658" height="946" alt="Titus tab in Burp Suite response inspector highlighting detected secrets in HTTP responses" src="https://github.com/user-attachments/assets/c93faf24-bead-49d4-83ee-46980ace3cc7" />

## Chrome Browser Extension for Secret Scanning

The Chrome extension scans web pages for secrets during web application security assessments.

### Setup

```bash
make build-extension
```

1. Navigate to `chrome://extensions/`
2. Enable **Developer mode**
3. Click **Load unpacked** and select the `extension/` directory

### Browser Extension Features

- Scans inline and external JavaScript and stylesheets for API keys and tokens
- Scans localStorage and sessionStorage for leaked credentials
- Optional network response capture for comprehensive secret detection
- Results displayed in popup and dashboard

<img width="1719" height="958" alt="Titus Chrome extension popup showing detected secrets on a web page" src="https://github.com/user-attachments/assets/789f6e18-9305-421c-93e2-40e72b71e246" />

<img width="1744" height="827" alt="Titus Chrome extension dashboard with aggregated secret detection results" src="https://github.com/user-attachments/assets/696d9b4d-3581-4da2-b081-86d21bb4b41f" />

### Security Notice

The browser extension removes Content Security Policy and CORS headers from visited pages to scan external resources. This weakens the security posture of sites you visit while the extension is active. **Only enable during active security testing.**

## Building from Source

### Standard Build (Vectorscan-accelerated)

By default Titus compiles with [Vectorscan](https://github.com/VectorCamp/vectorscan) (ARM) / [Hyperscan](https://github.com/intel/hyperscan) (x86) for SIMD-accelerated regex matching. This needs CGO, the C library, and `pkg-config` (which cgo uses to locate the library). `make build` checks for these and attempts to install anything missing via Homebrew / apt / dnf:

```bash
# Build the CLI binary with vectorscan acceleration (outputs to dist/titus)
make build

# Build the Burp Suite extension JAR
make build-burp

# Build the Chrome browser extension
make build-extension

# Run unit tests
make test

# Run integration tests
make integration-test
```

You'll see `[vectorscan] N/N rules compiled for Hyperscan` on startup when the accelerated engine is active.

To install the C library yourself instead of relying on auto-install:

```bash
# macOS (Homebrew)
brew install pkg-config vectorscan

# Ubuntu/Debian
sudo apt-get install pkg-config libhyperscan-dev

# Fedora/RHEL
sudo dnf install pkgconf-pkg-config vectorscan-devel

# Or build vectorscan from source:
git clone --depth 1 --branch vectorscan/5.4.11 https://github.com/VectorCamp/vectorscan.git
cd vectorscan && cmake -B build -DCMAKE_INSTALL_PREFIX=/usr/local && cmake --build build && sudo cmake --install build
```

If you invoke `go build` directly (for example, when embedding Titus), pass the tag and enable CGO:

```bash
# macOS (Homebrew) — adjust PKG_CONFIG_PATH to your installed version
CGO_ENABLED=1 PKG_CONFIG_PATH="$(brew --prefix vectorscan)/lib/pkgconfig" \
  go build -tags vectorscan -o dist/titus ./cmd/titus

# Linux (system-installed)
CGO_ENABLED=1 go build -tags vectorscan -o dist/titus ./cmd/titus
```

### Pure-Go Build (no C dependencies)

If you can't install the C library — or want a fully portable, static binary — build the pure-Go engine instead. Titus automatically falls back to it at runtime whenever vectorscan isn't compiled in:

```bash
# Portable pure-Go binary (no CGO, no vectorscan)
make build-pure

# Cross-compile the Windows x64 CLI to dist/titus-windows-amd64.exe
make build-windows

# Cross-compile with MinGW and Windows static libhs configured through pkg-config
make build-windows-vectorscan

# Fully static binary
make build-static
```

#### Automatic Hyperscan database cache

Titus automatically serializes each successfully compiled Hyperscan database
to the standard user cache. Later scanner instances with the exact same ordered
rules and flags load that database instead of compiling it again. The cache file
is the unmodified byte stream produced by Hyperscan's `hs_serialize_database`,
and Titus loads it with `hs_deserialize_database`.

`TITUS_CACHE_DIR` can override the cache location. Cache writes are atomic and
best-effort: an unavailable or read-only cache does not prevent scanning. A
missing, corrupt, incompatible, or differently fingerprinted database triggers
normal compilation and refreshes the cache when possible.

Serialized databases are architecture-, CPU-feature-, and Hyperscan-version-
specific. Titus detects incompatible entries while deserializing and replaces
them with a database compiled for the current runtime.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to contribute to Titus.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

Detection rules are derived from [NoseyParker](https://github.com/praetorian-inc/noseyparker) (Praetorian Security, Inc.) and [Kingfisher](https://github.com/mongodb/kingfisher) (MongoDB, Inc.), both licensed under Apache 2.0. See [NOTICE](NOTICE) for full attribution.
