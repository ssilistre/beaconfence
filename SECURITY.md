# Security policy

Please use [GitHub private vulnerability reporting](https://github.com/ssilistre/beaconfence/security/advisories/new) for possible data disclosure, unsafe privileged writes, extension permission changes, tampered packages or a flaw in a protection claim. **Keep the report private until a fix or mitigation is available.**

Useful details include the affected version, OS and Python or browser version, a synthetic reproduction, the expected result and possible impact. Remove all personal data. The maintainer never needs an actual Claude profile, cache, account identifier, hosts file, browser log or password.

For a potential issue in Claude or another service, contact that vendor directly. Avoid sending personal evidence to this project or its maintainers.

## Supported versions

The latest published release receives fixes. The initial 0.x series is under active development. No older release branch receives separate maintenance. The maintainer will assess scope, discuss a mitigation privately and publish a release note or advisory when appropriate.

## Trust boundaries

- **Read-only audit** runs with the user's privileges on a local, inactive profile. Treat results as approximate. Never run it as administrator, against arbitrary untrusted artifacts or against network mounts.
- **System writes** require explicit `--apply` and OS permission. Review the preview first. Use a trusted interpreter, a verified archive and an administrator-controlled directory. Close independent hosts editors.
- **Browser extension** uses static rules. It cannot modify another app or guarantee network isolation. The package contains no executable scripts.
- **Source integrity** depends on the repository, release infrastructure and the device. Checksums detect mismatched files. Hashes hosted beside a download do not independently authenticate the publisher. Builds are reproducible from the release tag.
- **Availability** can change if the provider changes its endpoints. A policy blocking one name cannot prevent local fingerprinting or traffic sent through another route. There is no remote kill switch.

See [the technical scope](docs/research.md) and [privacy policy](PRIVACY.md).
