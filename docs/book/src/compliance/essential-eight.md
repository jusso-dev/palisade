# Essential Eight: application control and administrative privileges

> **Evidence, not certification.** See [Compliance](README.md). "Status" says what exists in the
> repository today; it is not an assessment of any deployment.

Status values: **in place** (implemented and tested), **partial** (some of it is implemented),
**planned** (designed in the issue named, not built).

## Maturity Level One

| ISM | Requirement | Palisade | Status |
|---|---|---|---|
| ISM-0843 | Application control is implemented on workstations. | The endpoint agent ([#4](https://github.com/jusso-dev/palisade/issues/4)) and OS-native policy compilation ([#6](https://github.com/jusso-dev/palisade/issues/6)). | planned |
| ISM-1870 | Applied to user profiles and temporary folders used by operating systems, web browsers and email clients. | Path facts with ACL safety; allow rules only trust paths users cannot write. Default-deny covers these folders; [unknown-application](../concepts/unknown-applications.md) variants for user-writable locations in [#39](https://github.com/jusso-dev/palisade/issues/39). | partial |
| ISM-1657 | Restricts executables, libraries, scripts, installers, compiled HTML, HTML applications and control panel applets to an organisation-approved set. | Every one is an object type in the policy model (`ObjectType`), with its own mode (`mode_by_type`) and protection status. Enforcement needs the agent. | partial |

## Maturity Level Two

All of ML1, and:

| ISM | Requirement | Palisade | Status |
|---|---|---|---|
| ISM-1490 | Application control is implemented on internet-facing servers. | Server editions are a platform target ([#68](https://github.com/jusso-dev/palisade/issues/68)); `device.is_server` is a context criterion today. | planned |
| ISM-1871 | Applied to all locations other than user profiles and temporary folders. | The same engine and default-deny apply everywhere; nothing is excluded by location unless an `ignore` rule says so, which needs a permission. | partial |
| ISM-1544 | The OS vendor's recommended application blocklist is implemented. | A `mandatory` blocklist tier that nothing overrides ([ADR 0004](../../../adr/0004-default-rule-precedence-model.md)); ingesting the published list is [#87](https://github.com/jusso-dev/palisade/issues/87). | partial |
| ISM-1582 | Application control rulesets are validated at least annually. | Governance metadata and review-by dates, static analysis of rules ([#40](https://github.com/jusso-dev/palisade/issues/40)). | planned |
| ISM-1660 | Allowed and blocked application control events are centrally logged. | Deny, audit, elevation and trust-source rules must log every decision; the canonical event schema checks the ISM-0585 fields. Central storage is [#202](https://github.com/jusso-dev/palisade/issues/202). | partial |

## Maturity Level Three

All of ML2, and:

| ISM | Requirement | Palisade | Status |
|---|---|---|---|
| ISM-1656 | Application control is implemented on non-internet-facing servers. | As ISM-1490. | planned |
| ISM-1658 | Restricts the execution of drivers to an organisation-approved set. | `driver` is an object type with its own mode; driver load control is [#105](https://github.com/jusso-dev/palisade/issues/105). | partial |
| ISM-1659 | The OS vendor's vulnerable driver blocklist is implemented. | The mandatory blocklist tier; ingestion is [#87](https://github.com/jusso-dev/palisade/issues/87). | partial |

## How rules are written

These ISM controls are not tagged Essential Eight, but assessors use them to judge whether
application control is effective. The [ISM page](ism.md) lists them all.

| ISM | Requirement | Palisade |
|---|---|---|
| ISM-0955 | Implemented using cryptographic hash rules, publisher certificate rules or path rules. | All three are identity criteria; [Identities](../concepts/identities.md). |
| ISM-1471 | Publisher rules use publisher names and product names. | `palisade-fileid` records the publisher and product pair; validation warns on weak identities. |
| ISM-1392 | Path rules: only approved users can modify approved files and write to approved folders. | Allow rules on paths only match where users cannot change the file or its folder, or replace a folder above it. |
| ISM-1746 | Path rules: only approved users can change permissions on approved files and folders. | The same ACL check covers permission changes. |
| ISM-0846 | Users cannot disable or bypass application control. | Agent self-protection in [#18](https://github.com/jusso-dev/palisade/issues/18) and the [threat model](../../../security/threat-model.md); overrides are time-boxed and logged. |

## Restrict administrative privileges

The evaluators in `palisade-server::compliance::evaluators::rap`
([#218](https://github.com/jusso-dev/palisade/issues/218)) read elevation events, approvals, local
group changes, host probe results and the directory feed. They produce a sealed evidence report:
deterministic JSON plus a text summary, with a SHA-256 digest of the body and an HMAC-SHA256 seal.
Collecting the inputs depends on [#204](https://github.com/jusso-dev/palisade/issues/204) (directory),
[#210](https://github.com/jusso-dev/palisade/issues/210) (host probes) and
[#208](https://github.com/jusso-dev/palisade/issues/208) (control catalogue). Until those land,
the status below is **partial**.

| ISM | ML | Requirement | Evidence | Status |
|---|---|---|---|---|
| ISM-1507 | 1 | Privileged access requests are validated when first requested. | The elevation log links every elevation to its approval and ticket. Elevations with no approval evidence, or with a denied, undecided or self-approved request, are flagged. | partial |
| ISM-1175 | 1 | Privileged accounts cannot reach email or the internet. | A privileged account (`adminCount=1` or in a configured privileged group) with a mailbox or `mail` attribute is flagged. Internet access needs a manual attestation. | partial |
| ISM-1647 | 2 | Privileged access is revalidated at least every 12 months. | The last `privileged_accounts` review campaign ([#211](https://github.com/jusso-dev/palisade/issues/211)) for each account. | partial |
| ISM-1648 | 2 | Privileged access is disabled after 45 days of inactivity. | The later of the replicated `lastLogonTimestamp` and any ingested domain controller 4624 logon. The replicated value can lag by up to 14 days, and flags inside that band say so. | partial |
| ISM-1685 | 2 | Local administrator credentials are unique, unpredictable and managed. | The host probe's local admin password management state. | partial |
| ISM-1509, ISM-1650 | 2 | Privileged access events, and privileged account and group changes, are logged. | Audit policy readiness: Sensitive Privilege Use, Logon, Other Logon/Logoff, Special Logon, User and Computer Account Management, and Security Group Management, each for Success and Failure. | partial |
| ISM-1508 | 3 | Privileged access is limited to what duties need. | Standard users in local Administrators, an enabled built-in Administrator, and privileged service accounts with interactive logon. Optional privilege monitoring lists the operations elevated applications performed that would fail as a standard user. | partial |
| ISM-1649 | 3 | Just-in-time administration is used. | Counts of time-boxed, approved and auto-expiring elevations, median and maximum duration, and the per-process share. Session-wide elevation, including an add to an administrative group reverted within a configurable window, is labelled **does not meet E8 intent**. A guided demo (request, approve, run, expire) records itself as evidence. | partial |
| ISM-1896, ISM-1861, ISM-1686, ISM-1897 | 3 | Memory integrity, LSA protection, credential isolation and remote credential protection. | Host probe state, one result per control. | partial |

Environment indicators are informational. ISM-1688 and ISM-1689 flag privileged accounts that log on
to workstations, using ingested Security events 4624 and 4672; without that ingestion they show
**No visibility**. ISM-1387 (jump servers) cannot be observed from the endpoint, so it is always
**No visibility**. Every **No visibility** control gets a manual attestation slot in the report.
Credential-lure accounts ([#181](https://github.com/jusso-dev/palisade/issues/181)) are excluded
from findings and listed separately.
