# Example known-application catalogue

[`catalogue.json`](catalogue.json) is a small `palisade.catalogue.v1` catalogue (#78) with
invented applications. A test in `palisade-server` loads it, so it stays valid.

Each entry identifies its files by a signer **with** a product name, a package with its
publisher, or an installer upgrade code with its signer. A file name alone never matches.

The risk score (1 to 10) comes from the documented factors (see the server README,
"Known-application catalogue"). Entries in priority-review categories, such as remote access,
hold their recommendations for a second approver. The catalogue only suggests: matching an
entry never allows anything.
