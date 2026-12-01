# Example known-application catalogue

[`catalogue.json`](catalogue.json) is a small `palisade.catalogue.v1` catalogue (#78) with
invented applications. A test in `palisade-server` loads it, so it stays valid.

Each entry identifies its files by a signer **with** a product name, a package with its
publisher, or an installer upgrade code with its signer. A file name alone never matches.

The risk score (1 to 10) comes from the documented factors (see the server README,
"Known-application catalogue"). Entries in priority-review categories, such as remote access,
hold their recommendations for a second approver. The catalogue only suggests: matching an
entry never allows anything.

## Building and validating an offline release

Run `cargo xtask catalogue validate <source>` in CI for the data repository. Use
`cargo xtask catalogue build <source>` to emit the release JSON. Both accept a complete
catalogue file or a source directory. In a source directory, `catalogue.yaml` contains
`format`, `version` and `date`. Put one entry in `entries/<category>/<id>.yaml`. The
[release schema](../../../schemas/catalogue/v1.json) describes the compiled JSON. The
compiler verifies the path against the entry, rejects unknown fields and duplicate keys,
checks references across categories, and emits entries in ID order.

Use `cargo xtask catalogue sign SOURCE PRIVATE_KEY.der` to produce the signed release
asset `catalogue.signed.json`. Supply a dedicated P-384 key in PKCS#8 DER format from
the signing account. Use `-` for the key path to read the DER from standard input.
Publish the release and distribute its public key through the
organisation's trusted configuration. Both offline import and scheduled refresh verify
the signature and stage the release. An administrator reviews the diff and accepts
the staged revision before it affects matching, ratings or recommendation holds.

## Contributing a data entry

The [public data repository](https://github.com/jusso-dev/palisade-catalogue) contains
named products, per-entry evidence, and licence and attribution files.
Start from an entry in the example JSON. Record the official release URL,
version, platform, installer digest, maintainer and review date. Inspect official signed
files with `pal fileid inspect`. Copy the verified signer and exact product name, signed
package family or signed installer upgrade code. Record the expected members, dependencies,
category, risk factors and business-value rationale. For a vulnerability mapping, cite the
advisory and verify the affected product-version bounds against the named CPE.

For identity-only entries, set `unassessed: true` and omit both `risk` and
`business_value`. These entries can match inventory. The inbox prioritises them and
guardrail G017 holds recommendations for review. A reviewed release must supply both
ratings before a tenant can override their values.

A second maintainer should reproduce the identity from the release, check for overlap
with other entries and verify the proposed rule scope. Exercise an unsigned or differently
signed file with the same product name as a negative control. Stage the release on the
admin listener to validate all entries and inspect the diff before accepting it.

Measure pilot coverage over distinct application–device observations, including misses
and ambiguities in the denominator. Check a sample of 200 matched observations against
labels fixed independently of the matcher. Keep source releases, sampling method and
ambiguous ownership with the report so another maintainer can reproduce the result.

Run `cargo xtask catalogue pilot RELEASE INVENTORY.json LABELS.json` to score a pilot.
Inventory rows have `device`, `application` (a stable installation identifier) and
`files` (the observed `pal fileid inspect` JSON records). Include installed applications
with no identifiable files as rows with an empty file list. Label rows have the same
device and application identifiers, the independently established entry ID or null in
`entry`, and the evidence reference in `source`. Each input is a JSON array.

The report counts each installation once and lists the selected matches with their labels.
It exits successfully when coverage reaches 70% and all 200 selected matches have a correct,
sourced label. The sample order hashes the device and installation IDs with a fixed seed,
so reordering input or adding labels does not change which matches are checked.

For a fresh hosted Windows inventory, apply the `catalogue-pilot` PR label before
starting CI. Both package jobs record one JSON object per `catalogue-observation: ` log
line after the harness. The metadata row identifies the image and collection counts.
Registration rows retain unresolved installers, updates and components. File rows carry
native evidence and the CLI's observed identity for later independent labelling.
