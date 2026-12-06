# Contributing to Proxelar

Thanks for your interest in contributing! Whether it's a bug fix, new feature, or documentation improvement — all contributions are welcome.

## Getting Started

```bash
# Clone and build
git clone https://github.com/emanuele-em/proxelar.git
cd proxelar
cargo build --workspace

# Run tests
cargo test --workspace

# Check feature gates
cargo build --workspace --no-default-features
cargo test --workspace --no-default-features

# Lint, format, and package
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features
cargo package --workspace --list
```

If you have [`just`](https://github.com/casey/just) installed (`brew install just` or `cargo install just`), `justfile` wraps the commands above as recipes (`just test`, `just lint`, `just check` for the full local gate, etc.) — run `just --list` to see all of them. It's optional; every recipe is a thin wrapper around the plain `cargo` commands documented here and below.

## Making Changes

1. Fork the repo and create a branch from `main`
2. Make your changes
3. Add or update tests for behavior changes
4. Run the relevant checks from the testing section below
5. Submit a pull request

Add user-visible changes to `CHANGELOG.md` under `[Unreleased]`, without a PR
reference or your name. After each merge that changes `CHANGELOG.md`, CI credits
every `[Unreleased]` entry that has no reference yet with its PR and author. It
keeps these credits in a single pull request, "docs: attribute changelog
entries", which later merges update instead of opening another; it does not
push directly to protected `main`. An entry is credited to the PR that last
changed its line. The automation explicitly dispatches CI for its branch; GitHub
may also show an approval prompt for the ordinary PR-triggered workflows. If the
run cannot trace an entry to a merged PR, it fails and lists that entry, and
running the "Changelog Attribution" workflow by hand retries every entry.

## Testing

Every patch should have a test story. For bug fixes, add a regression test that fails before the fix. For new proxy behavior, prefer an integration test that starts local client/server sockets and asserts what the client receives and what `ProxyEvent`s are emitted.

Run the full local gate before large changes:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features
cargo build --workspace
cargo build --workspace --no-default-features
cargo test --workspace
cargo test --workspace --no-default-features
cargo package --workspace --list
```

For narrower iterations:

```bash
cargo test -p proxyapi
cargo test -p proxyapi --features scripting -- scripting
cargo test -p proxyapi_models
cargo test -p proxelar
```

To check test coverage locally, install `cargo-llvm-cov` and run the same workspace report CI uses:

```bash
cargo install cargo-llvm-cov --locked
cargo llvm-cov clean --workspace
rm -rf target/llvm-cov-target/debug/build/proxelar \
  target/llvm-cov-target/debug/build/proxelar-proto \
  target/llvm-cov-target/debug/build/proxyapi \
  target/llvm-cov-target/debug/build/proxyapi_models
cargo llvm-cov --workspace --all-features --locked \
  --ignore-filename-regex '(^|/)(tests|target)/' \
  --fail-under-lines 80
```

Clean before every measurement, as above (`just coverage-clean` does the same). Cargo keeps test binaries under `target/llvm-cov-target/debug/build/<package>/`, which `cargo llvm-cov clean` does not remove. A binary left by an earlier run with other features or another toolchain has no profile data, so the report counts its lines as uncovered and the percentages drop well below what CI measures.

For a browsable report (after cleaning):

```bash
cargo llvm-cov --workspace --all-features --locked --html \
  --ignore-filename-regex '(^|/)(tests|target)/'
```

CI currently enforces the production coverage gates: `80%+` workspace line coverage and `90%+` `proxyapi` core crate line coverage. Treat coverage as a regression guard and trend metric; behavior-focused tests are still required for proxy changes even when the percentage is unchanged.

The production coverage target is:

| Scope | Target |
|-------|--------|
| Workspace | `80%+` line coverage |
| `proxyapi` core crate | `90%+` line coverage |
| `proxyapi_models` data crate | `95-100%` line coverage |

The workspace and `proxyapi` targets are hard CI gates in `.github/workflows/autofix.yml`. Raise these thresholds only after adding durable tests that keep the new gate stable across platforms and feature combinations.

To check the target gates locally (after cleaning as above, or with `just coverage-check`):

```bash
cargo llvm-cov --workspace --all-features --locked \
  --ignore-filename-regex '(^|/)(tests|target)/' \
  --fail-under-lines 80

cargo llvm-cov report -p proxyapi \
  --ignore-filename-regex '(^|/)(tests|target)/' \
  --fail-under-lines 90
```

CI additionally inspects every crate archive with `cargo package --workspace --list`, verifies Rust documentation with warnings denied, audits dependencies, measures coverage, and runs the matrix on Linux, macOS, and Windows. Release publishing follows dependency order so each packaged path dependency is available from the crates.io index before its consumer.

## Project Structure

The [architecture guide](docs/src/contributing/architecture.md) traces the listener, handler, event, session, and interface boundaries in more detail.

The workspace has four crates with a strict dependency direction: `proxelar-cli` → `proxyapi` → `proxelar-proto` → `proxyapi_models`.

| Crate | Purpose |
|-------|---------|
| `proxyapi_models` | Pure data types — no async, no network |
| `proxelar-proto` | Internal transport-neutral HTTP core and H1/H2 protocol engines |
| `proxyapi` | Core proxy engine — forward/reverse proxy, TLS MITM, CA management |
| `proxelar-cli` | Binary — CLI, terminal, TUI, and web GUI interfaces |

## Testing with a Local Server

```bash
# Install an echo server and HTTP client
cargo install echo-server xh

# In one terminal, start the echo server
echo-server

# In another, start proxelar
cargo run

# Send requests through the proxy
xh --proxy http:http://127.0.0.1:8080 GET http://127.0.0.1:8080
```

## Reporting Issues

If you're unsure about a change, feel free to [open an issue](https://github.com/emanuele-em/proxelar/issues) first to discuss it.

## Cutting a release

1. Merge the open "docs: attribute changelog entries" pull request, if any, so
   every entry carries its credit.
2. In a pull request, set `version` to `X.Y.Z` in the four crate manifests and
   in the internal dependency requirements between them, and run `cargo build`
   to update `Cargo.lock`. In `CHANGELOG.md`, rename `## [Unreleased]` to
   `## [X.Y.Z] - YYYY-MM-DD` and add an empty `## [Unreleased]` above it.
3. After it merges, tag that commit on `main` and push the tag:
   `git tag vX.Y.Z <commit> && git push origin vX.Y.Z`.

The tag triggers `.github/workflows/release.yml`. Before building anything, it
checks that every crate is at the tag's version, that `CHANGELOG.md` has a
section for it, and that the tagged commit is on `main` with a passing
"Required checks" CI job; it waits up to an hour for CI that is still running.
It then builds the binaries, publishes the crates to crates.io, creates the
GitHub Release with the changelog section as its notes, and finally publishes
the container image. A tag with a `-`, such as `v0.8.0-rc.1`, is a prerelease:
it skips the `latest` image tag. Homebrew's autobump opens the formula pull
request in homebrew-core by itself after each stable release.

While the repository has a `CARGO_REGISTRY_TOKEN` secret, the workflow
publishes with it. Without that secret it uses crates.io
[trusted publishing](https://crates.io/docs/trusted-publishing), which needs no
stored token: each of the four crates must list this repository and the
`release.yml` workflow as a trusted publisher in its crates.io settings. Once
they all do, delete the secret.

## Release recovery

Release tags trigger `.github/workflows/release.yml`. If a build fails before
publication and the workflow needs a fix, merge and validate that fix, then run
`gh workflow run release.yml --ref main -f tag=vX.Y.Z` with the existing release
tag. The workflow checks out that tag for builds, release notes, crates, and the
container; the tag does not need to move. Pull requests changing the release
workflow build the platform artifacts without publishing them.

If publication has already started, the same command is safe to run again: the
publish job skips crates whose version is already on crates.io and publishes only
the rest. A published crates.io version can never be replaced, so a crate
released with a problem needs a new version.

To retry only a container release after a Dockerfile or build-tool fix, run
`gh workflow run container.yml --ref main -f tag=vX.Y.Z`. This uses the workflow's
Dockerfile with the existing tag's source and does not republish crates or
GitHub release assets. Dockerfile pull requests build and smoke-test the image
without publishing it.
