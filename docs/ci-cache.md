# CI cache policy

CI uses GitHub's first-party cache action with explicit paths and keys.
Workflows use only `actions/*`. Toolchains come from the runner's `rustup`, and
`cargo-deny` is built from crates.io with `cargo install --locked` at the exact
version in `CARGO_DENY_VERSION`, the version `cargo-deny-action` v2.1.5 shipped.

| Action | Where | SHA | Release | Published |
| --- | --- | --- | --- | --- |
| `actions/cache/restore`, `actions/cache/save` | `.github/workflows/ci.yaml` | `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` | v6.1.0 | 2026-06-26 |

The tag-ref and commits/tag lookups agree on this SHA. The release is older
than 14 days and is already pinned in libtea-rs. No new cache action supplier
is introduced. Release: https://github.com/actions/cache/releases/tag/v6.1.0

Each compiling job caches only `~/.cargo/registry/index`,
`~/.cargo/registry/cache`, `~/.cargo/git/db` and `target`. No Cargo credentials
or advisory databases are cached. The one installed tool that is cached is the
`deny` job's `cargo-deny` binary, keyed on runner OS, architecture and its exact
version. Keys include runner OS, job,
architecture, requested toolchain, resolved rustc commit and the hash of
`**/Cargo.lock`. Restore prefixes omit only the lock hash. This keeps compiler
and platform artifacts separate while allowing compatible dependencies to be
restored after a lockfile change.

All runs use the restore-only entry point. The save step runs only after
successful pushes to `refs/heads/master` and on an exact miss. PRs never run
a save step. The save key comes from the restore step, so generated lockfiles
cannot change it midway through the job. The first master run must populate
the new caches; the previous action's cache keys are not reused.

Every lint, test, documentation and dependency gate still runs. Cargo checks
artifact freshness; an available cache does not skip a check. Full target
directories may require more storage and transfer time than dependency-only
caches. PR concurrency cancellation and all triggers/matrix entries remain
unchanged.
