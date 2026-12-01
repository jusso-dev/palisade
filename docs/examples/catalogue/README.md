# Example known-application catalogue

[`catalogue.json`](catalogue.json) is a small `palisade.catalogue.v1` catalogue (#78) with
invented applications. A test in `palisade-server` loads it, so it stays valid.

Each entry identifies its files by a signer **with** a product name, a package with its
publisher, or an installer upgrade code with its signer. A file name alone never matches.

The risk score (1 to 10) comes from the documented factors (see the server README,
"Known-application catalogue"). Entries in priority-review categories, such as remote access,
hold their recommendations for a second approver. The catalogue only suggests: matching an
entry never allows anything.

## Contributing a data entry

Keep named products, evidence and their attribution in the separately licensed data
repository. Start from an entry in the example JSON. Record the official release URL,
version, platform, installer digest, maintainer and review date. Inspect official signed
files with `pal fileid inspect`. Copy the verified signer and exact product name, signed
package family or signed installer upgrade code. Record the expected members, dependencies,
category, risk factors and business-value rationale. For a vulnerability mapping, cite the
advisory and verify the affected product-version bounds against the named CPE.

A second maintainer should reproduce the identity from the release, check for overlap
with other entries and verify the proposed rule scope. Exercise an unsigned or differently
signed file with the same product name as a negative control. Stage the release on the
admin listener to validate all entries and inspect the diff before accepting it.

Measure pilot coverage over distinct application–device observations, including misses
and ambiguities in the denominator. Check a sample of 200 matched observations against
labels fixed independently of the matcher. Keep source releases, sampling method and
ambiguous ownership with the report so another maintainer can reproduce the result.
