# palisade-osquery-ext

Optional, read-only Palisade tables for osquery, from the agent's local admin IPC.

The `palisade-osquery-ext` binary is for fleets that already run osquery with their own manager
([#371](https://github.com/jusso-dev/palisade/issues/371)). It runs as its own process, never
inside `palisade-agent`, and is not installed by default. It reads the agent's local admin IPC
(`\\.\pipe\palisade.agent.v1`, [#67](https://github.com/jusso-dev/palisade/issues/67)) and asks
only read-only questions: it has no way to change policy, mode, exclusions or anything else.

| Table | Rows |
|---|---|
| `palisade_status` | One row: agent state, health, mode, policy version and bundle hash. |
| `palisade_decisions` | Recent allow, block and audit decisions, newest first (up to 1000). |
| `palisade_inventory` | File identity for each `path = '...'` constraint (required, up to 64). |
| `palisade_rules` | The effective policy summary, with one row per rule that has hits. |

## Usage

```text
palisade-osquery-ext tables                         # table schemas, as JSON
palisade-osquery-ext generate palisade_status       # rows, as JSON
palisade-osquery-ext generate palisade_inventory --where 'path=C:\Windows\notepad.exe'
```

## Safety

- Only read-only verbs exist in its request type, and any request the protocol marks as mutating
  is refused before it is sent.
- Before each exchange it checks that the pipe's server is the running `PalisadeAgent` service,
  that its image is `palisade-agent.exe`, and that it is signed with the same key as the extension.
- Every reply is bounded to the protocol's 64 KiB frame, must be the canonical reply shape for the
  request, and every cell has its control characters removed and is cut to 4 KiB.
- The reply parser has a fuzz target, `osquery_reply_parse`, in `fuzz/`.

## Not done yet

- Registering with `osqueryd` over its extension socket (the Thrift extension protocol). Today the
  binary prints the table schemas and rows as JSON.
- The agent grants the privileged read-only verbs only to the installed `pal.exe`, so until it
  also trusts the signed extension for read-only verbs, only `palisade_status.state` is filled in.
- A separate signed package.

## Allowed dependencies

`palisade-core`, `palisade-fileid`, `palisade-policy`, `palisade-proto`. The rules are enforced by
`cargo xtask check-deps`.

## Platform support

Windows only for live reads. On other platforms it builds, `tables` works, and `generate` exits
with an error.

## Feature flags

None.

## Stability

Unstable and not published. The table columns may change.
