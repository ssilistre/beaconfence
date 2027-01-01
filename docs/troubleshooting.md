# Troubleshooting

[Back to BeaconFence](../README.md) · [Evidence and scope](research.md)

## No supported entries were readable

Run the audit as the user who runs Claude. Quit the application fully, including any tray or menu-bar process you normally control. Avoid running the audit with administrator privileges. A fresh or cleared profile may have no evidence.

The following are candidate locations. Profile names and layouts can change. Use `audit --cache <local-directory>` for an unlisted location. Supply the directory that contains the actual files.

| Platform | Example candidate |
| --- | --- |
| macOS | `~/Library/Application Support/Claude/{Cache,Cache.noindex}/Cache_Data` |
| Windows classic | `%APPDATA%\Claude\Cache\Cache_Data` |
| Windows packaged | `%LOCALAPPDATA%\Claude-Data\<package>\Cache\Cache_Data` |
| Windows legacy | `%LOCALAPPDATA%\Packages\<package>\LocalCache\Roaming\Claude\Cache\Cache_Data` |
| Linux and other Unix | `$XDG_CONFIG_HOME/Claude/Cache/Cache_Data` or `~/.config/Claude/Cache/Cache_Data`. The XDG cache directory is also checked. |

The Windows package candidates are `claude_pzs8sxrjxfjjc` and `anthropicpbc.claude_fnn82j28hfe8t`. The [Windows packaging report](https://github.com/anthropics/claude-code/issues/121379) illustrates one version of this layout. Support for a platform’s hosts format is independent of Claude Desktop availability.

The scanner rejects remote Windows drive types, UNC paths, links, certain non-regular files and unsupported layouts. On Unix, a mounted network filesystem can look local. Select an actual local profile. For SQLite, use a current Python with the standard `sqlite3` module and `Connection.setlimit`. A journal, WAL or shared-memory file can indicate active or uncheckpointed data. Do not delete sidecars to force a result.

## A count is lower than a shell search

A file search also finds examples in response bodies and strings inside scripts. The audit recognizes request keys and counts identical URLs once. It does not search arbitrary browser profiles, logs, deleted files or backups. Partial results include a warning on stderr. Dates are from HTTP metadata in UTC. [See the counter definitions](research.md#reading-the-results).

## Understanding status and verify

| `status` | Meaning |
| --- | --- |
| `absent` | No managed block or other mapping was found in this hosts file. |
| `managed` | One intact BeaconFence block exists. |
| `external` | There is an existing non-BeaconFence mapping, which may or may not block the target. |
| `conflict` | A managed block and a separate mapping both exist. Review the other mapping independently. |

`verify` returns **0** only if all returned OS resolver answers are either `0.0.0.0` or `::`. It returns **1** when another address appears and **2** when there is no usable answer. DNS-level NXDOMAIN policies can produce 2. A resolver may return only one address family. A pass says nothing about applications using independent proxies, cached connections, encrypted DNS or different destinations.

`dig` and `nslookup` may consult DNS directly and still show the public address. Reopen the client after any edit. A preexisting beacon URL will remain in the cache. BeaconFence never clears it.

## Sign-in breaks or a site stops loading

1. Disable the extension in the browser profile, if enabled.
2. Preview `unblock`, then use [the rollback command](../README.md#undo) with administrator privileges.
3. Restart the affected app. Remove any separate manual rule from the tool where you added it.

If the managed block is damaged or duplicated, the CLI refuses to edit it. Review the file using your usual administrative procedure. Remove only the section you can identify as belonging to BeaconFence. The start and end markers are `# BEGIN BeaconFence v1` and `# END BeaconFence v1`. The first line can carry a note about a previously missing final newline. Never replace the entire hosts file with the download.

For a stale `.beaconfence.lock` left after an interrupted write, first confirm no other edit is active. Review the hosts file and any recovery files with an administrator before removing a stale lock. Avoid editing the file concurrently. The tool checks for changes immediately before replacement, but independent editors do not share a transaction.

An **applied** warning means the hosts file changed but cleanup needs attention. Check `status` before retrying. On Windows a `.beaconfence-*.bak` file may contain the previous hosts file. Keep it private. After checking that the current file is correct and no edit is running, an administrator can remove the leftover backup or lock.

## Permission or metadata errors

Read-only system volumes, managed endpoints, antivirus rules, unexpected file attributes and container bind mounts can prevent replacement. Keep those protections in place. Consider a managed DNS policy or the browser extension for web use. Other Unix variants can use the static rules. Automatic file editing is intended for Linux, macOS and Windows.

## Reporting issues

Please use [a synthetic reproduction](../CONTRIBUTING.md). Never attach a cache entry, real URL, cookie, username, title, screenshot of personal data or a hosts file. Report potential privacy failures [privately](../SECURITY.md).
