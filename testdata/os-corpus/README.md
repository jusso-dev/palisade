# OS-file identity corpus summaries (#331)

`windows-x64.json` and `windows-arm64.json` are the summaries of `cargo xtask
gen-fileid-fixtures` runs on CI's hosted Windows runners: counts per compared
field and outcome, not the file list, for regression tracking. Each run prints
how its counts moved against these, and `cargo xtask gen-fileid-fixtures
--update` rewrites the one for its architecture. The runner image changes, so a
moved count is a prompt to look, not a failure; the run fails only on the rules
in [docs/testing.md](../../docs/testing.md#os-file-identity-corpus-331).

Both initial summaries come from the successful package jobs in [CI run
46274599760](https://github.com/jusso-dev/palisade/actions/runs/46274599760).
Each compared 550 files with zero gated failures. Subsequent runs also require
the installed CLI to match both OS Authenticode hashes for `System32/notepad.exe`
and the thumbprint of the signer selected by the OS.
