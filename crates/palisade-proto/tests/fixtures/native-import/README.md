# Captured Windows discovery inputs

These are unmodified event-log files collected on Windows evaluation clients by the
[evtx-baseline project](https://github.com/NextronSystems/evtx-baseline/tree/394bd48339f84b16053ad4804b894ab00c8a6c74).
Both files come from its [v0.8.5 release](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5).
The project distributes the data under the [Apache License, version 2.0](../../../../../LICENSE-APACHE).

| Local file | Source archive | Original channel | SHA-256 of extracted file |
| --- | --- | --- | --- |
| `ci-client.evtx` | [win10-client.tgz](https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/win10-client.tgz) | Code integrity, Operational | `2fe19ef99c06d985758d54065945b4163320b17303c392abaa296d38f7379c66` |
| `installer-client.evtx` | [win11-client-2023.tgz](https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/win11-client-2023.tgz) | Legacy rule collection, MSI and Script | `b660241c91a31fc60ba22a8f8431c9f420c02eaf584a4025632166ebe0463fe6` |

The code integrity log contains 16 signature records (3089), 16 signing-level failures
(3033) without a file SHA-256 and seven 3085 records. It contains no 3076 or 3077
decision. Record 8 reports 20-byte publisher and issuer TBS hashes.

The installer log contains 234 allowed decisions (8037), four audit decisions (8028)
and four signature companions (8038). Records 233 and 242 have no count or index.
Records 236 and 238 name one signature with empty signer fields. Independent verification
used `python-evtx` 0.8.1, iterating each file header's `chunks(include_inactive=True)`
and reading records in chunks with valid signatures and checksums. The installer log is
a copy of an active log. Its last populated chunk holds records 232–242 beyond the last
chunk listed in its file header. Hash values in the tests are the decoded binary fields.
