<p align="center">
  <img src="https://raw.githubusercontent.com/F6-Security/xdr-mcp/HEAD/docs/logo.png" alt="F6" width="220">
</p>

# F6 XDR MCP Server

<p align="right"><a href="https://github.com/F6-Security/xdr-mcp/blob/HEAD/README.md">Русский</a></p>

[![PyPI](https://img.shields.io/pypi/v/xdr-mcp)](https://pypi.org/project/xdr-mcp/)
[![Python](https://img.shields.io/pypi/pyversions/xdr-mcp)](https://pypi.org/project/xdr-mcp/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/F6-Security/xdr-mcp/blob/HEAD/LICENSE)
[![CI](https://github.com/F6-Security/xdr-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/F6-Security/xdr-mcp/actions/workflows/ci.yml)

An MCP server for the [F6 XDR](https://f6.security) platform. It gives an AI
assistant access to alerts, incidents, mail, files, hosts and the audit journal,
searchable in the platform's own query language.

## Tools

| Tool | Purpose |
| --- | --- |
| `xdr_search` | Search a section; an empty query returns the whole section |
| `xdr_count` | Number of records |
| `xdr_get_mapping` | Fields available for search |
| `xdr_get_filters` | Values available for filters |
| `xdr_get_suggestions` | Real values of a field, by prefix |
| `xdr_list_artifacts` | Artifacts collected from hosts: bug reports, logs, configs, dumps |
| `xdr_get_artifact_structure` | Files and folders inside a collected artifact |
| `xdr_download_artifact` | Download an artifact, or part of it, into a local folder |
| `xdr_list_artifact_presets` | Custom artifacts: lists of paths and commands saved in the console |
| `xdr_collect_artifacts` | Start collecting artifacts from a host |
| `xdr_abort_artifact_collection` | Stop a collection that is still under way |
| `xdr_mark_event` | Mark an object: resolve an alert, flag a false positive |

Sections: `alerts`, `incidents`, `emails`, `files`, `events`, `connections`,
`assets`, `modules`, `audit`, `applications`, `application_versions`.

The first seven tools only read. `xdr_download_artifact` writes files to disk,
`xdr_mark_event` changes data, and the three collection tools act on hosts; all of
them are off by default — see Security below.

## Quick start

You need Python 3.10+ and a personal XDR API token.

```json
{
  "mcpServers": {
    "xdr": {
      "command": "uvx",
      "args": ["xdr-mcp"],
      "env": {
        "XDR_BASE_URL": "https://<your-xdr-host>",
        "XDR_API_KEY": "<token>"
      }
    }
  }
}
```

This block works for Claude Desktop, Cursor and VS Code. For Claude Code:

```sh
claude mcp add xdr \
  -e XDR_BASE_URL=https://<your-xdr-host> -e XDR_API_KEY=<token> \
  -- uvx xdr-mcp
```

Instead of `uvx` you can `pip install xdr-mcp` and run `xdr-mcp`, or use the
container — `docker run -i --rm -e XDR_BASE_URL -e XDR_API_KEY ghcr.io/f6-security/xdr-mcp`
(built for `linux/amd64` and `linux/arm64`).

## Environment variables

| Variable | Purpose |
| --- | --- |
| `XDR_BASE_URL` | Address of your XDR installation |
| `XDR_API_KEY` | Personal API token |
| `XDR_ALLOW_WRITE` | `1` enables `xdr_mark_event`. Off by default |
| `XDR_ALLOW_COLLECT` | `1` enables collecting artifacts from hosts: `xdr_collect_artifacts`, `xdr_abort_artifact_collection` and `xdr_list_artifact_presets`. Off by default |
| `XDR_PASSWORD_PROMPT` | `1`: when the console asks for the second factor for protected parts of a collection, the server asks you for it in a window of its own (macOS or zenity) and sends it straight to the console, past the model. Off by default |
| `XDR_DOWNLOAD_DIR` | Folder `xdr_download_artifact` saves artifacts into; setting it enables the tool. In a container, a path inside a mounted volume |
| `XDR_CA_BUNDLE` | PEM bundle for an installation behind an internal CA |

## Example queries

```
alerts        severity : "critical" AND resolved : "false"
alerts        timestamp >= now-1d AND NOT false_positive : "true"
incidents     actual : "true" AND timestamp >= now-30d
emails        is_blocked : "true" AND timestamp >= now-1d
assets        edr_active : "true"
applications  vendor : "Microsoft Corporation"
audit         success : "false" AND timestamp >= now-7d
```

Conditions combine with `AND`, `OR`, `NOT` and group with parentheses. Time
filtering usually uses the `timestamp` field, with relative (`now-1d`, `now-6h`)
or absolute values. Rounding to the day, week or month needs double quotes:
`timestamp >= "now/d"` works, unquoted `now/d` finds nothing. A date after `:`
must match exactly, so use `>=` and `<` for ranges.
`xdr_get_mapping` lists the fields a section accepts;
`application_versions` uses `first_seen` and `last_seen` for dates.

A string value may contain `*` in any position: `name : "VDI-5*"`,
`file_name : "*.exe"`. Without one it has to match exactly. When a query returns nothing
and the value may be spelled differently, `xdr_get_suggestions` gives the real spelling:
the platform answers an unmatched value with zero records rather than an error.

### Software versions

`applications` returns software, while `application_versions` returns records
of its versions on assets. Find the software in `applications` first, then use
its `uuid` as `software_id`:

```
application_versions  software_id : "<software_uuid>"
application_versions  software_id : "<software_uuid>" AND version : "1.2.3"
application_versions  asset : "<machine_id>" AND last_seen >= now-7d
```

Search supports `software_id` even though `xdr_get_mapping` does not expose it.
The `asset` field accepts a `machine_id` or exact `current_name` identifying
a single asset. Results include `version`, `uuid`, `ts_created`, `ts_updated`
and asset details such as `machine_id` and `computer_name`.

All five tools that take a section support it. Pagination uses `page_size` and
`offset`; ordering accepts `version`, `ts_created`, `ts_updated` with an optional
`-` prefix. `xdr_count` counts version records on assets: the same version may
occur on multiple assets. The `version` field has `show_suggestions=false`,
so an empty suggestions list is valid.

## Security

Everything the read tools return enters the language model's context: mail
addresses and subjects, file names, hosts, the audit journal. Give the server a
token with the narrowest rights that make the task possible.

`xdr_mark_event` creates a matcher — a rule applied to every object matching the
expression, which this tool cannot undo. That is why it is off by default; enable
`XDR_ALLOW_WRITE` deliberately and keep it out of your MCP client's auto-approve
list.

Collected artifacts are among the most sensitive data on the platform: memory
dumps, credentials, command history. `xdr_download_artifact` puts them on disk and
returns only the path and size to the model — the content never enters the
context. The tool is enabled only when `XDR_DOWNLOAD_DIR` is set; choose a folder
with restricted access. Listing and downloading need a token with rights to
artifacts.

`xdr_collect_artifacts` starts a collection on a host with SYSTEM or root rights.
It loads the host, and custom artifacts can carry commands that run there. That is
why the collection tools have a switch of their own, `XDR_ALLOW_COLLECT`, rather
than `XDR_ALLOW_WRITE`. The tool takes no arbitrary commands, only custom artifacts
a person saved in the console. One host per call; there is no bulk start. Paths are
checked before the request, since a path outside the rules fails the whole
collection. For paths, custom artifacts, the bug report, memory dumps, command
history and a few other parts the platform asks for a one-time code unless the
token's user has an IP allowlist. With `XDR_PASSWORD_PROMPT=1` the server asks you
for it in a window of its own and sends it straight to the console: the model never
sees it, and the window shows what is being collected from which host. Without it
the model asks you for the code in the chat. Only a
collection still under way can be stopped: the platform takes an abort for a
finished one too, and its archive can no longer be read afterwards. Keep the
collection tools out of your MCP client's auto-approve list.

The threat model and how to report a vulnerability are in
[SECURITY.md](https://github.com/F6-Security/xdr-mcp/blob/HEAD/SECURITY.md).

## Contributing

See [CONTRIBUTING.md](https://github.com/F6-Security/xdr-mcp/blob/HEAD/CONTRIBUTING.md).

## License

[Apache License 2.0](https://github.com/F6-Security/xdr-mcp/blob/HEAD/LICENSE)
