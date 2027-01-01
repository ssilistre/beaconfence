# What the evidence supports

**Research snapshot · 1 January 2027 UTC** · [Back to BeaconFence](../README.md)

The narrow question is whether a client recorded requests to a known telemetry destination and whether a device owner can block that route. A local audit cannot determine consent, legal basis, downstream use or deletion.

## What was disclosed

[Anthropic’s incident notice](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider) describes unintentional sharing with Sift. It covers chat, project and artifact titles, page addresses and a limited mobile location case. A title can quote part of a prompt. An address can include a prefilled prompt, search text or filters. Anthropic says full conversations and API requests or responses were outside this incident.

| Surface | Scope reported by Anthropic |
| --- | --- |
| Claude web and Desktop | All plans, June 2024 through December 2026 |
| Claude Code on the web | January through May 2026 |
| Claude Code inside Desktop | January through December 2026 |
| Claude Duet on the web and in Desktop | September through December 2026 |
| Mobile location | Potentially affected versions released September 2025 through July 2026, where the user allowed location access |
| Terminal CLI, API, Bedrock, Vertex AI, Foundry, Desktop third-party mode and Government | Excluded from the title-sharing report |

The notice describes remediation and planned deletion. It does not establish a cutover instant for every client, and it is not a full list of device attributes. A later image request alone cannot show that a private title still traveled. A mobile permission statement cannot establish collection of GPS coordinates on a computer.

Anthropic [identifies Sift as a fraud and abuse subprocessor](https://trust.anthropic.com/subprocessors). [Sift’s service privacy notice](https://sift.com/legal-and-compliance/service-privacy-notice/) lists page metadata, identifiers, hardware and browser properties and fingerprinting signals. That vendor-wide description does not establish which signals a particular Claude client sent, whether each field was needed or what happened to it.

A [separate December Desktop experiment](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) involved a subset of personal accounts. Its dates and exclusions do not describe the Sift incident. BeaconFence makes no detection or protection claim for that experiment.

## Why this hostname

[Anthropic’s Desktop network requirements](https://code.claude.com/docs/en/desktop#network-access-requirements) include `s-cdn.anthropic.com`. The hostname was observed as a DNS alias for `b-0.hexagon-cdn.com` during this investigation. [Published evidence](https://github.com/DavidBellamy/claude-sift-beacon-evidence#readme) and [independent reporting](https://www.tomshardware.com/tech-industry/cyber-security/claude-desktop-sent-plaintext-chat-titles-to-third-party-tracker-sift-through-a-cloaked-subdomain-telemetry-included-hardware-details-timestamps-and-chat-urls-with-zero-exemptions-for-enterprise-customers) associate the route with Sift on Desktop. The linked evidence repository includes sensitive material. BeaconFence does not download it or redistribute it.

An alias can change. DNS identifies routing at lookup time and cannot establish a data recipient, field semantics or retained records on its own. Blocking the hostname the client uses covers different script paths without blocking a shared CDN, the Claude API, the parent domain, or unrelated Sift customers.

HTTPS encrypts the request in transit. The endpoint terminating TLS can read the URL query, and a local cache may contain a readable copy. “Readable in a cache” and “unencrypted on the wire” are different claims.

## Reading the results

The common shell search counts **files containing a string**. A script body can mention a URL. One database can contain many entries. An entry can be evicted, duplicated or served again from cache.

BeaconFence accepts an HTTPS resource at the exact target with a literal `/images/` path prefix and a nonempty query. It checks the request key separately from the response. Explicit port 443 is accepted. Other ports, fragments, lookalikes, nested URLs and response body matches are excluded. The browser and hosts protections deliberately cover the entire hostname.

| Field | Interpretation |
| --- | --- |
| `scanned_entries`, `skipped_entries` | Parsed entries and skipped items. A skipped item can be an entry, a whole shard or a directory. |
| `matched_entries`, `unique_beacons` | Matching cache records and distinct serialized beacon URLs. Reordered queries can count separately. |
| `with_http_2xx` | Distinct URLs with at least one parseable success response. This says nothing about onward sharing or retention. |
| `script_entries` | Cached JavaScript paths on the host. Their presence cannot establish execution. |
| `field_counts` | Histogram of distinct query parameter names per unique URL. Blank values count toward field width. |
| `with_title`, `with_page_url`, `with_user_id` | URLs with nonempty `t`, `u` or `ui` fields. A title may be a generic page name. A field label alone cannot verify identity. |
| `chat_routes`, `scheduled_routes` | Page paths beginning with a complete `/chat` or `/scheduled` segment on `https://claude.ai` or a root-relative path. No task or chat ID is extracted. |
| `stable_hex_fields` | Across at least two unique URLs, fields with one invariant hexadecimal value of at least 16 characters or a UUID-shaped value. Shared constants and public integration keys can qualify. |
| `response_days_utc` | Distinct URL/day pairs from valid HTTP Date headers. One URL can contribute on multiple days. No filesystem timestamps or guessed request times. |

The CLI outputs counts and dates. It never classifies a title as private, reconstructs prompts, prints identifiers or checks response bodies for document contents. An aggregate can still reveal when someone used the product. Treat it as personal information.

## Supported formats

- **Chromium Simple v5**. Read a bounded key and stream 0 from direct `*_0` entries. Validate the file structure and optional key and metadata checksums. Seek past the body. See the [Simple entry format](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/disk_cache/simple/simple_entry_format.h) and [HTTP response serialization](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/http/http_response_info.cc).
- **Chromium SQL**. Compatible inactive `sqldbN` shards on Python 3.11+ with SQLite limits support. Read only live key and header metadata from a recognized [resources schema](https://github.com/chromium/chromium/blob/main/net/disk_cache/sql/sql_persistent_store_queries.h). The audit skips unsupported schemas and sidecars. Quit the app first. [SQLite immutable mode](https://www.sqlite.org/uri.html#uriimmutable) assumes stable input. A changing database is unsuitable for this check.
- **Limitations**. Cache formats, profile names, routes and SDK field names can change. Legacy Chromium blockfiles and unsupported versions can be missed. The tool is designed for an owner’s local, quiescent profile. Do not point it at a remote mount or an untrusted archive. All repository fixtures are synthetic.

## Protection boundaries

| Layer | Stops | Cannot guarantee |
| --- | --- | --- |
| Static Manifest V3 rules | Matching requests through the enabled browser profile’s network layer, including first loads of scripts and image requests | Control of a different profile, [Electron Desktop](https://www.electronjs.org/docs/latest/api/extensions), privileged browser operations or content handled entirely in service worker storage |
| Hosts policy | Normal resolution of the exact name through system hosts mappings | A process that resolves elsewhere, uses an existing connection or switches to another name. Null addresses can reach local listeners on some systems. |
| Read-only audit | No traffic. It measures local evidence after the fact. | A complete network history, deletion at a vendor or proof of no exposure |

The [browser API](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest) lets the browser enforce block rules without a page-reading script. The [dnsmasq reference](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html) describes exact host records and the behavior of null addresses.

### Other Claude surfaces

For the terminal CLI, Anthropic documents [separate metrics and error-reporting options](https://code.claude.com/docs/en/data-usage#telemetry-services). For example, `DISABLE_TELEMETRY=1` and `DISABLE_ERROR_REPORTING=1` address those categories. Disabling telemetry can affect Remote Control. BeaconFence leaves those preferences unchanged.

### Questions for a data access request

A local audit leaves important questions unresolved. A request to the provider can ask which fields, values, product surfaces, recipients and transmission times apply to the account, which legal basis and retention period apply to each category, and whether derived identifiers and downstream copies have been deleted. Ask for dates and confirmation rather than forwarding raw local evidence through a public channel.

For account access see [Anthropic’s Privacy Center](https://privacy.claude.com/en/articles/9267387-how-can-i-access-the-personal-information-that-anthropic-has-on-my-account). Where the GDPR applies, the [European Data Protection Board’s overview of access rights](https://www.edpb.europa.eu/system/files/documents/2025-09/right-of-access-guidelines-summary_en.pdf) explains the distinction between a copy of personal data and information about how it was processed.
