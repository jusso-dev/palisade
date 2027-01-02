# The console and enrolled devices

How the console and the enrolment service work on the same computers, for
[ADR 0023](../adr/0023-management-state-storage.md) and
[management state storage](management-state-storage.md). The code is in
`crates/palisade-server/src/mgmt/fleet/` and `crates/palisade-server/src/enrol/tracks.rs`.

It needs a `[database]` and an `[enrol]` section in the server's configuration, and
`enrol.policy_key_file` to send policy.

## What is shared

| The console shows | It comes from | Copied into management state |
|---|---|---|
| Groups | Management state, mirrored into `computer_group` in the same transaction | It is the original |
| Computers | `device`, `device_health` | No. Each server reads them again every 2 seconds while the console is in use |
| Events | `agent_event` | No |
| Files | `file_identity`, `device_inventory_file` | No |
| Policy on a computer | `console_publication`, looked up by the bundle hash that the agent reports | No |

A group that is deleted in the console keeps its row, marked `retired_at`, because history refers to it.
Its enrolment codes are revoked, and its computers go to Default. Groups that were inserted by hand
before the console managed them are taken over when the server starts.

## From a change to a computer

Every console or API change runs in one transaction
([how](management-state-storage.md#making-a-change)). Before it commits:

1. **Settle.** Work out which policy revisions each group has been given
   (`DeployStore::settle`). A group in audit mode with automatic deployment takes a new revision when it
   is published. Any other group waits for a deployment, ring by ring. A rollback puts back what each
   group had before.
2. **Compile.** For every group whose content differs from what was last published, merge its own and
   its inherited policies into one document, in the strictest mode of the group and its ancestors.
3. **Sign and store** the bundle, with the next version, in `published_policy`.

After the commit, the server tells the agents connected to it to fetch the bundle, including a computer that
was moved or quarantined. The rest get it at their next check-in, about once a minute. With several server
processes, that includes every agent connected to another process, so a quarantine can take over a minute.

If a policy cannot be compiled, or may not be enforced yet, the whole change is refused with the reason,
and nothing is saved. When the server itself retries, for example at startup, it logs the problem and the
group keeps its last bundle.

A group with no policy never enforces: removing the last policy must not stop every program.

### Enforcing needs evidence

A group starts to enforce only if one of these holds:

- it has a readiness report from the last 7 days that shows its rules cover what its computers run,
- somebody gives a reason to go without one, which is stored and audited,
- the requirement is turned off for the group, or
- an emergency lockdown is active.

## A computer that differs from its group

An agent accepts only bundles for the group it enrolled into, each with a higher version than the last.
So these computers get a bundle of their own, in `device_policy`: signed for the group they enrolled
into, with a version above both their last one and the group's.

- **Moved** to another group: that group's policy.
- **Canary** of a percentage rollout: the new revisions. The computers are chosen by a hash of their ID,
  so the same ones go first every time.
- **Quarantined**: a policy that enforces with no rules.

When the next bundle of the group they enrolled into has a higher version, they return to it.

## Stopping or removing an agent

An enrolled agent refuses to stop, upgrade or uninstall without a token. The computer's page makes one
(`POST /api/v1/computers/{id}/unlock-token`, permission `computer.uninstall_token`, with a reason that is
audited). The server signs it with the unlock-token key (`enrol.unlock_key_file`). It names one computer and what it allows, works once,
and expires after 4 hours. The agent checks it without the server.

Windows itself also has to accept the new installer, and a computer that enforces refuses files that no rule
allows. The native policy always allows the agent's `data\update` folder, which only administrators can
write, so the installer is copied there and run from there. No policy has to change for an upgrade.

## Deployments

`run_fleet_controller` looks at every deployment in progress every 10 seconds. It evaluates the active
ring once all of the ring's reachable computers report the bundle they should run, or after 4 check-in
intervals. The figures come from the computers: how many run it, how many are unhealthy, and how many
programs were blocked. Figures sent to the API are ignored, except a manual approval.

A ring with no reachable computers waits, unless its gate allows an empty ring.

A deployment of a newer revision replaces one of the same policy that is still running. Aborting stops
it: groups that a ring finished keep the revision, and the computers of a percentage go back to the one
before. Automatic deployment gives a group each published revision once, so it does not undo a rollback.

The same task applies assignment rules. "All others" takes only computers that a rule placed and that no
longer match: a computer stays in the group it enrolled into, or was moved to by hand.

## Events

Agents name a rule by the ID it was compiled to, which depends on its place in the revision. The console
finds the rule's name in the last 20 revisions of each policy (`known_rules` in `console/reports.rs`).

A search is compiled to SQL with bound parameters and runs over `agent_event`. It returns at most 10,000
events and says when there are more.

Dashboards and reports use a window of recent events in memory: 30 days, and at most 40,000 events
across all tenants. On a busy fleet the window is shorter, so their figures cover less than 30 days.

`retention` deletes events that are older than the tenant keeps them, once an hour, in batches of 1,000
for one device at a time. Each batch is a change of its own, so a legal hold applies from the next batch
on. It takes the lock that the device's uploads take, and leaves a device that is uploading for the next
run. `retired_event_sequence` remembers the deleted sequence numbers, so an event that is sent again does
not come back. The daily counts per file stay
([how to set it](../../crates/palisade-server/README.md#how-long-events-are-kept)).

Alerting, SIEM streams and OTLP export get each event once, from the server that received it
([what a restart loses](management-state-storage.md#what-is-not-stored)).

## Limits

- **Scale is not measured.** Every change reads all groups, and every refresh reads all devices.
- **Events are not erased for privacy requests.** They are hash-chained evidence, so `privacy/delete`
  refuses when an enrolled computer's events match.
- **Policy published through the operator API** (`/api/v1/groups/{group}/policy/enforce`) stays until the
  console next changes that group's policy, mode or name.
- **Policies of a tenant above** reach a group as soon as they are published. They have no staged rollout.

## Tests

`crates/palisade-server/tests/tls_compliance/console_fleet.rs`, through the real TLS listeners and
PostgreSQL. A simulated agent verifies each bundle from the pinned root.
