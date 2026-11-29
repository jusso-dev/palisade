# OS-file identity corpus summaries (#331)

`windows-x64.json` and `windows-arm64.json` are the summaries of `cargo xtask
gen-fileid-fixtures` runs on CI's hosted Windows runners: counts per compared
field and outcome, not the file list, for regression tracking. Each run prints
how its counts moved against these, and `cargo xtask gen-fileid-fixtures
--update` rewrites the one for its architecture. The runner image changes, so a
moved count is a prompt to look, not a failure; the run fails only on the rules
in [docs/testing.md](../../docs/testing.md#os-file-identity-corpus-331).
