# OS-file identity corpus (#331)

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

The `windows-<arch>.jsonl` files contain the OS observations for each distinct
flat SHA-256, sorted by digest. Each row contains the file name, flat hashes,
the Authenticode and page hashes the OS emitted, version facts, selected
signer thumbprint and TBS hash, and the applicable installer or package
properties. The package ID and resource strings preserve the exact native
values so comparisons can use them directly. A null means the source did
not provide that value.

The initial per-file fixtures come from [CI run 46600593261](https://github.com/jusso-dev/palisade/actions/runs/46600593261).
Each architecture scanned 552 paths. Deduplication by flat SHA-256 gives 547
x64 and 549 ARM64 contents. That run exposed the duplicate-path handling of
the native policy hash rules for the editor. Both byte-identical copies were
reported by the OS. One supplied the hashes.

The generator compares byte-derived values for digests that recur across
images. Signing trust and the selected catalog are evaluated against the
current machine. `--update` replaces the two fixtures for this architecture
after a passing run.
