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

## Signed package and installer observations

The [x64](https://github.com/jusso-dev/palisade/actions/runs/46645682585/job/142698483912)
and [ARM64](https://github.com/jusso-dev/palisade/actions/runs/46645682585/job/142698483634)
jobs each compared 552 paths. Both verified the pinned framework's package signature
and matched its family name. Both per-file fixtures record the exact family name,
signer thumbprint and TBS hash. All six installer properties agreed on all 20 MSIs
per architecture.

The jobs also checked overall file trust. Both reported the framework as Windows
`Valid` and fileid `untrusted`. Its signing certificates repeat their EKUs in a
critical certificate application policies extension (MS-WCCE 2.2.2.7.7.3).
With that encoding handled, a local replay of both APPX files verifies the signer
chain to the OS vendor's 2011 root and the RFC 3161 timestamp to its 2010 root.
Providing only the signer root leaves the signing time untrusted.

Three cached MSI files also had Windows `Valid` and fileid `untrusted`. The
x64 files were `123a6.msi` and `201093.msi`, and the ARM64 file was `1400a.msi`.
Each publisher download matched its fixture SHA-256 and had a valid embedded
signature with SHA-1 content and signer digests. Fileid records those signatures
and requires SHA-2 for a trusted signer used in policy decisions.

## Current frozen observations

The [x64 package job](https://github.com/jusso-dev/palisade/actions/runs/46688356153/job/142976711264)
and [ARM64 package job](https://github.com/jusso-dev/palisade/actions/runs/46688356153/job/142976711710)
are the source of both current summaries and all per-file rows. Each job inspected
552 paths, with 552 osquery rows and zero gated failures. Each compared all four
PE hashes on 491 paths, six properties on 20 MSIs, and the editor's catalog signer.
Crypt32 supplied the selected signer's TBS hash on 545 x64 and 535 ARM64 paths.
Both signed framework packages matched the native PFN and embedded signature.
The jobs predate the Store chain fix. Replaying the same two package digests with
the public 2011 signer root and 2010 timestamp root produces `trusted` on both.

These logs include flat SHA-1 and SHA-256 per file, plus the agreement count
for MD5 from osquery. The additional flat digests, fixed-version presence bit
and isolated version strings are recorded by subsequent native collections.

## Installed Windows parity for #331

On 3 December 2026, the installed `pal.exe` passed `corpus-check` on both
architectures at commit `7174777d`. Counts below come from the package job
logs. The `Record per-file OS reference fixtures` step contains the native
values for each path. [x64 job](https://github.com/jusso-dev/palisade/actions/runs/47196517997/job/144577369968)
and [ARM64 job](https://github.com/jusso-dev/palisade/actions/runs/47196517997/job/144577369776).

| Comparison | x64 | ARM64 |
| --- | ---: | ---: |
| Paths compared / distinct SHA-256 digests | 552 / 547 | 552 / 548 |
| Flat MD5, SHA-1, SHA-256, SHA-384 and SHA-512 matched | 552 | 552 |
| Authenticode and page hashes matched for both SHA-1 and SHA-256 | 491 | 491 |
| Signer TBS hash matched the OS-selected certificate | 545 | 541 |
| File and product version quads matched / absent on both sides | 478 / 74 | 478 / 74 |
| MSIs with all six installer properties matched | 20 | 20 |
| Signed Store framework packages with matching family and verified signature | 1 | 1 |

On each runner, `pal fileid inspect "$env:WINDIR\System32\notepad.exe" --json` matched both
native Authenticode hashes and the Windows-selected catalog signer thumbprint.
The Store framework also reached the trusted state with the exported machine
roots. The comparisons recorded zero gated failures. Informational results
included two signature-kind differences on x64 and stricter trust decisions on
two x64 MSIs and one ARM64 MSI.

## TrustSource replay

The server regression selects every distinct EXE, DLL and SYS row whose native PE product
name equals the Windows operating-system product string. The fixtures contain 547 x64 and
549 ARM64 digests, including development tools and installers. The selected 331 and 340 rows
are stock-OS components observed on hosted images. This leaves 216 x64 and 209 ARM64
rows outside the selection. Full-machine inventories, device
execution traces and clone-fleet coverage remain unmeasured.
[Frozen rows](https://github.com/jusso-dev/palisade/tree/609ee7f75b4ddeb506f07f6417b05fcb6172e8f9/testdata/os-corpus)

The native rows record signature status, certificate thumbprint and TBS digest. They omit
the subject common name. For six leaves, the test joins a Windows `Valid` row to the
subject by both thumbprint and TBS digest. Each leaf record names a public kernel binary
on the OS vendor’s symbol server and pins its flat SHA-256. To reproduce the mapping,
verify the binary digest, extract the leaf from the PE
certificate table's PKCS#7, read the subject CN, and compare SHA-1 of the certificate DER
and SHA-256 of its DER TBSCertificate with the row. Other leaf subjects stay unknown.
The mapping supplies test observations only. Production imports still require review.
[Leaf identities and binary sources](trust-source-signers.json)

| Recorded architecture | Selected files | Allowed by publisher + product | Driver hashes | Other hashes (unknown publisher) | Would block |
| --- | ---: | ---: | ---: | ---: | ---: |
| x64 | 331 | 245 | 59 | 27 | 0 |
| ARM64 | 340 | 265 | 72 | 3 | 0 |

Each draft contains one publisher-and-product rule and five hash rules, chunked by file
class at 25 hashes per rule. Drivers always use hashes. The x64 remainder includes 17
DLLs and 10 EXEs, the ARM64 remainder one DLL and two EXEs. The read-only preview replays
the native SHA-256, product and recovered leaf identity at the recorded signature source.
The fixture supplies Windows signature observations and simulates the enrolled inventory
boundary in the test. It does not establish live agent trust on another device.
The service test replays the same samples from signed, decoded bundles. A separate synthetic
control keeps a covered publisher and product and changes the hash to match a mandatory
deny. That control is outside both sample counts. Run the PostgreSQL integration test
`trust_source::windows_corpus_assigned_draft_and_signed_publication` with the database fixture
described in the server test guide.

## Ten-device drift replay (#77)

The PostgreSQL integration tests in `clone_drift` reuse the stock-OS samples
above. Each run enrols one simulated template and ten simulated group members
with distinct device certificates. The test submits complete snapshots through
the inventory HTTP handler, captures the template, and assigns that capture
to the clone group as `ReferenceOnly`. The template belongs to another group.

The package fixture writes three PowerShell files to temporary directories for
devices 3 and 8. The inventory deltas come from enumerating and hashing those
files. A separately pinned manifest checks every reported path and SHA-256,
including two launcher paths with identical contents. Both the group report
and the ten assigned-device drift responses must match. Each modified device
must exceed the per-device threshold of two and appear once in the report's
alerts.

| Template sample | Files | Devices with drift before install | Devices with drift after install | Added paths across group | Clean devices | Alerts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| x64 | 331 | 0 | 2 | 6 | 8 | 2 |
| ARM64 | 340 | 0 | 2 | 6 | 8 | 2 |

Both runs recorded zero changed, missing, moved, or execution-mismatch
findings. One local serial run on PostgreSQL 17.12 took 36.859 ms before
install and 38.768 ms after install for the x64 group report. The ARM64
report took 39.766 ms and 43.495 ms respectively. These measurements cover
one HTTP report run including persistence.

The native observations supply file names and content hashes. The test
assigns synthetic directories because the corpus omits full paths. Inventory
clients run in process and supply the certificate at the HTTP listener
boundary. Guest VMs booted and guest installations observed both total zero.
The template-VM and ten-guest acceptance run remains open.

With the disposable PostgreSQL fixture configured as described in the
[server integration tests](../../crates/palisade-server/tests/postgres.rs), run
`cargo test --locked -p palisade-server --test postgres clone_drift:: -- --nocapture --test-threads=1`.
