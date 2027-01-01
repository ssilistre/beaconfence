# Privacy

BeaconFence has no account system, analytics, remote configuration, crash reporting or update checker. The runtime does not call Anthropic, Sift or a BeaconFence service.

| Action | Reads | Writes / network |
| --- | --- | --- |
| `audit` | Known local cache candidates or explicit directories, request keys and response metadata | Aggregate results on stdout and generic warnings on stderr. No report file, DNS or HTTP. |
| `status`, `block`, `unblock` | Local system hosts configuration | Read-only by default. No DNS. |
| `block --apply`, `unblock --apply` | System hosts file and filesystem metadata | A temporary file and lock next to the original, a transient Windows recovery file when needed and a managed change to the hosts file. |
| `verify` | OS resolver answers for `s-cdn.anthropic.com` | The OS may send a DNS query to the configured resolver. No HTTP request or connection to the service. |
| `rules` | Built-in policy | Static text on stdout. |
| Extension | Packaged rules and popup assets | The browser enforces the rules. No content scripts, background process, request log, storage or remote resources. |

Cache parsing temporarily processes sensitive values in memory. Deduplication uses in-memory digests that never appear in reports. Python and the operating system do not guarantee immediate memory erasure. Terminal scrollback, shell history, redirected output, remote filesystems and device backups are controlled by the user’s environment.

Running the downloaded archive with `-I -S` avoids Python user configuration and site customizations. Use a trusted local path. The CLI does not need elevation to inspect a cache.

Downloads, issue reports and repository visits use GitHub’s services. Please keep raw traffic, credentials, cache files, screen captures and private URLs out of public issues. [Private reporting instructions](SECURITY.md).
