<p align="center">
  <img src="docs/hero.svg" alt="BeaconFence — local privacy controls for Claude" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ssilistre/beaconfence/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ssilistre/beaconfence/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/ssilistre/beaconfence/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/ssilistre/beaconfence?color=00776c&label=release"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-112b32"></a>
  <a href="README.tr.md"><strong>Türkçe</strong></a>
</p>

**Block requests to `s-cdn.anthropic.com` and check Claude Desktop’s cache for prior activity.** BeaconFence runs locally. No account, background daemon, TLS interception or tracking. The CLI uses the Python standard library. The browser extension has one permission and no JavaScript.

[Download](https://github.com/ssilistre/beaconfence/releases/latest) · [Evidence & limits](docs/research.md) · [Troubleshooting](docs/troubleshooting.md) · [Contribute](CONTRIBUTING.md)

| I want to… | Use | Scope |
| --- | --- | --- |
| Check this computer | [Read-only audit](#inspect-local-evidence) | Supported Claude Desktop caches |
| Protect Claude Desktop | [System rule](#block-on-the-device) | Every application using the OS hosts resolver |
| Protect the web app | [Browser extension](#block-in-a-browser) | One Chromium browser profile |
| Manage a resolver myself | [Static rules](#manual-rules) | A hosts file or dnsmasq |

> [!IMPORTANT]
> The target is **one exact hostname**. Blocking it can stop new script loads and outgoing beacons on that route. Cached code may still run. Different endpoints, remote DNS, existing connections and server-side sharing remain outside this protection. Sign-in or other features may break. [How to undo](#undo).

## Inspect local evidence

Download [beaconfence.pyz](https://github.com/ssilistre/beaconfence/releases/latest/download/beaconfence.pyz) and [SHA256SUMS](https://github.com/ssilistre/beaconfence/releases/latest/download/SHA256SUMS) into one folder. Compare the hash before running. Use a maintained Python 3 release, preferably 3.13 or later. Python 3.9+ handles Simple v5. SQLite cache support requires Python 3.11+ with SQLite limits available.

**macOS, Linux and Unix**

```sh
shasum -a 256 beaconfence.pyz    # or sha256sum beaconfence.pyz
python3 -I -S beaconfence.pyz audit
```

**Windows PowerShell**

```powershell
Get-FileHash .\beaconfence.pyz -Algorithm SHA256
py -3 -I -S .\beaconfence.pyz audit
```

Run the audit as the desktop user. For a consistent snapshot, fully quit Claude first. No administrator privileges are needed.

```text
BeaconFence  /  Local cache audit
  Readable entries        5
  Matching entries        3
  Unique beacon URLs      2
  With a 2xx response     1
  Cached script entries   1
```

This excerpt uses [synthetic test data](tests/test_audit.py). Two entries may have the same URL. A cached HTTP success is stronger evidence than a string found in a file. Neither proves what a vendor kept.

| Option | Result |
| --- | --- |
| `audit --count` | One number on stdout, the count of distinct matching URLs |
| `audit --json` | Aggregate fields and UTC response dates without raw values |
| `audit --cache "/path/to/Cache_Data"` | Scan a specific local folder. Repeat for additional profiles. |
| `audit --fail-on-findings` | Exit 1 for evidence, 2 for an inconclusive negative, 0 for a complete negative within supported entries |

An unavailable or unsupported cache produces an error. A zero result cannot rule out past activity. [How the counters work](docs/research.md#reading-the-results).

## Block on the device

The CLI previews edits unless you pass `--apply`. It manages only a marked pair of IPv4 and IPv6 mappings. No service remains running.

**macOS and Linux**

```sh
python3 -I -S beaconfence.pyz block
sudo python3 -I -S beaconfence.pyz block --apply
python3 -I -S beaconfence.pyz status
python3 -I -S beaconfence.pyz verify
```

**Windows PowerShell**

```powershell
py -3 -I -S .\beaconfence.pyz block
# Only the --apply command needs an Administrator window.
py -3 -I -S .\beaconfence.pyz block --apply
py -3 -I -S .\beaconfence.pyz status
py -3 -I -S .\beaconfence.pyz verify
```

Use a trusted interpreter and a verified archive from a trusted folder for elevated commands. Fully quit and reopen affected apps. `status` inspects the local configuration. **Only `verify` may issue a DNS query** for the target. It opens no HTTP connection. A pass means all addresses returned by the system resolver were null addresses. A private proxy or an application-specific resolver may behave differently.

### Undo

```sh
sudo python3 -I -S beaconfence.pyz unblock --apply
```

In an Administrator PowerShell window use `py -3 -I -S .\beaconfence.pyz unblock --apply`. The command preserves other mappings. An existing manual rule or an edited block needs [manual review](docs/troubleshooting.md).

## Block in a browser

<img src="docs/popup.png" width="278" align="right" alt="BeaconFence popup showing its single rule and how to turn it off">

1. Download [beaconfence-browser.zip](https://github.com/ssilistre/beaconfence/releases/latest/download/beaconfence-browser.zip), verify it against the release checksums and extract it.
2. Open `chrome://extensions`, `edge://extensions` or `brave://extensions` in your chosen profile.
3. Enable **Developer mode**, choose **Load unpacked**, and select the folder containing `manifest.json`.
4. Reload existing tabs. Disable or remove BeaconFence from the same extensions page to undo.

The extension uses two [static network rules](extension/rules.json), including a rule for direct navigation. It requests no access to page contents, history or tabs. It cannot protect a separate Electron app such as Claude Desktop.

<br clear="right">

## Manual rules

For other Unix variants, managed networks or users who prefer their existing tools, the release includes a [hosts snippet](https://github.com/ssilistre/beaconfence/releases/latest/download/beaconfence-hosts.txt) and a [dnsmasq directive](https://github.com/ssilistre/beaconfence/releases/latest/download/beaconfence-dnsmasq.conf). These are snippets, never replacements for your full configuration. To review the same text offline, run `rules hosts` or `rules dnsmasq`.

## Why this exists

Anthropic [disclosed](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider) that certain titles, page addresses and limited mobile location data reached its fraud vendor Sift. [Sift’s privacy notice](https://sift.com/legal-and-compliance/service-privacy-notice/) also describes browser and device signals. [Our technical notes](docs/research.md) separate these disclosures from what a local cache can show.

## Development

```sh
docker build -t beaconfence-qa .
docker run --rm --network none -v "$PWD:/work" beaconfence-qa make qa
```

[Contribution guide](CONTRIBUTING.md) · [Privacy](PRIVACY.md) · [Report a vulnerability](SECURITY.md) · [Changelog](CHANGELOG.md) · [MIT](LICENSE)

BeaconFence is an independent community project. It is not affiliated with Anthropic or Sift.
