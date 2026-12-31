# Progress log

## 31 December 2026 (UTC)

[PR #721](https://github.com/jusso-dev/palisade/pull/721) returns a mandatory deny
without copying the decision for mode and session checks. The regression test
checks that overlapping denies, audit annotations and the instruction to stop
a running process survive across 24 combinations of mode, session and connectivity.

Next, check the [regex and publisher benchmark results](https://github.com/jusso-dev/palisade/issues/719)
and [import and lint timings under load](https://github.com/jusso-dev/palisade/issues/720).
