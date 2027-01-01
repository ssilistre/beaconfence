# BeaconFence contributors and agents

## Project

BeaconFence helps a device owner block a documented Claude endpoint and examine local traces without disclosing personal data.
The portable CLI uses Python 3.9+ and its standard library. Browser packages use Manifest V3. There is no service, account, database or model.
The shipping surface is a tagged GitHub release. A dry run and explicit rollback are part of every system change.

## Privacy boundary

- Treat cache entries, their names, local paths, response headers and the hosts file as sensitive and untrusted.
- Use fabricated inputs. Never upload a real profile, URL, identifier, title, host mapping or log. Keep demonstration data out of live services.
- Block only destinations supported by public evidence. Document possible loss of functionality.
- A stored key, a response, an observed network request and server retention support different claims.
- Keep code and tests free of telemetry. Do not install a root certificate, change security controls or modify Claude binaries.
- No external dependencies at runtime. Keep admin access out of the audit path. Never request a real system file to be changed in CI.

## Checks

Build the isolated tools image with `docker build -t beaconfence-qa .`.
Use `docker run --rm --network none -v "$PWD:/work" beaconfence-qa make olc` or substitute the command below.
On a native runner see CONTRIBUTING.md. The fast gate must complete within 30 seconds.

- `make olc` checks syntax, changed-file static analysis, repository rules, conflict markers and test quality.
- `make qa` runs the fast gate, the entire suite, full static analysis, a reproducible build and evidence verification.
- `python3 -m unittest tests.test_acceptance` exercises the product contract. For logic changes, first add a failing behavior test in a separate commit.
- Use literal expected values from the request or a documented format. Do not change the contract to make an implementation pass.
- Test failed writes and rollback, repeated changes, permissions, symlinks, Windows encodings and malformed inputs where relevant.
- Mutasyon hedefleri are tracked in `.claude/kanit/hedefler`. Changes touching a protected file need passing mutation evidence under `.claude/kanit/`.
- Evidence must show a passing baseline and rejection of a valid semantic change. Do not run untrusted commands from fork evidence.
- Never upload evidence that includes real local paths or private input. Run mutations in a disposable copy at /work.
- Inspect the built archive allowlist, install the unpacked extension in an isolated profile and use a synthetic network fixture.
- Verify the version, checksums and a read-only command from the published release.

## Ana oturum

- Work in a dedicated branch and worktree. Confirm the base branch and ownership before edits.
- Delegate substantial independent parts using a self-contained brief. For paired work in a single worktree, keep file ownership disjoint.
- Check delegated tests and diffs yourself. Use a fresh read-only review for sensitive changes. Run mutation verification without concurrent writers.
- Own commits, pushes, PRs and releases. Use a commit message file and explicit remote ref. Check the remote SHA.
- Run the complete gate, submit a PR, verify required checks and resolve review findings before merging. Never force push or discard existing work.
- Only publish a release after approval of its distribution scope. If the repository is private, keep verification artifacts private as well.

## Alt ajan

Work only on assigned files and isolated resources. Do not perform Git writes or start additional agents.
Report changed files, commands, red and green results, missing checks and remaining risks. A read-only reviewer never edits the implementation.
