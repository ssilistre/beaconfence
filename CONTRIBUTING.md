# Contributing to BeaconFence

A useful contribution can be a small reproducible bug, clearer recovery steps, a tested cache format or a narrower policy. Start with the [technical notes](docs/research.md). For security and privacy failures, [report privately](SECURITY.md).

**Only fabricated data belongs in this repository.** Use `.invalid` addresses and invented values. Never upload traffic, logs, real profile paths, hosts files, titles, cookies, screenshots of personal data or raw cache entries.

## Make a change

1. Fork from `main`, then create a short-lived branch such as `fix/handle-empty-header`.
2. Add the smallest failing behavior test in its own commit. Keep the failure synthetic and reproducible.
3. Make a focused change. The CLI has no third-party runtime dependencies. The extension uses declarative rules only.
4. Run the relevant test, the full gate and any affected mutation checks. Confirm the output and installed behavior.
5. Open a pull request. Explain the user impact, evidence, test names and rollback. Update the changelog if behavior changed. Keep personal data out of commit history as well as the final diff.

New destinations need public evidence of what is sent and why, an exact scope, blocked and allowed fixtures, and a compatibility analysis. A DNS alias alone is insufficient. Broad provider-wide blocks, executable updates, traffic decryption and user identifiers in telemetry are out of scope.

## Development setup

The portable distribution needs no installation. For development use Docker with Git metadata available in the checkout. Build the tools image once. Subsequent tests use no external network.

```sh
docker build -t beaconfence-qa .
docker run --rm --network none -v "$PWD:/work" beaconfence-qa make olc
docker run --rm --network none -v "$PWD:/work" beaconfence-qa make qa
```

If Git reports a dubious owner on a bind mount, run with your host UID and GID. Only use a trusted checkout. A linked worktree needs its Git metadata mounted as well. Use a normal clone for the simplest setup.

The equivalent commands on a prepared Linux CI runner with Git, Bash, Make and Python 3.13 are:

```sh
python3 -m pip install --require-hashes --no-deps -r requirements-dev.txt
python3 -B -m unittest tests.test_acceptance
make qa
```

| Command | Scope |
| --- | --- |
| `make olc` | Fast syntax, changed-file lint, repository rules and test quality |
| `make test` | All synthetic tests with counts. Skips, empty suites and expected failures fail the run. |
| `make build` | A portable Python archive, unpacked-extension ZIP, two rule snippets and SHA-256 checksums in `dist/` |
| `make qa` | Fast gate, suite, full lint, build smoke test and mutation evidence |
| `python3 .claude/test-kalitesi.py --self-test` | Regression tests for the assertion-quality checker |

The quality tools report `GEÇTİ` for pass, `KALDI` for failure, and `TUTUYOR` for matching mutation evidence. No external agent service is required.

### Protected behavior

Protected files are listed in [the target manifest](.claude/kanit/hedefler). [The mutation runner](tools/prove.py) introduces one valid logic error at a time and verifies that a focused test catches it. It temporarily edits source files and writes test evidence under `.claude/kanit`. Run this only in a disposable, reviewed clone with no concurrent editors. Never run a command taken from untrusted evidence.

```sh
# Replace the path with the protected file affected by your change.
docker run --rm --network none -v "$PWD:/work" beaconfence-qa \
  python3 -B -m tools.prove beaconfence/hosts.py
```

If a related test changed too, refresh each affected group. Run with no paths to reproduce all groups. Review the recorded failures, remove any private paths by rerunning in a clean container and include the evidence with the change. Avoid syntax-breaking mutants. A surviving fault needs a stronger test.

Each protected file needs at least three semantic mutations. The gate checks for complete coverage and assertion failures in the specified tests. Timeouts and test errors fail the gate. CI independently repeats the mutations in a disposable, networkless container using the source committed to the PR.

### Browser checks

The CI [browser job](.github/workflows/ci.yml) loads the unpacked extension in a new Chromium profile inside a networkless Linux container. It tests the browser's rule evaluator and a loopback server. Run that exact Docker command to reproduce the check. Never run it with real browsing data. The optional icon generator uses Node 24+ and no npm packages.

## Merge policy

All changes to `main` go through a PR with a current base, resolved review threads and a successful **Quality Gate** from GitHub Actions. No force pushes or branch deletion. Use squash merge with a descriptive title. The project has a single maintainer, so no mandatory second reviewer is configured. Changes to permissions, external access and privileged writes need explicit attention during review.

Contributions are accepted under the [MIT license](LICENSE). Please follow the [code of conduct](CODE_OF_CONDUCT.md).
