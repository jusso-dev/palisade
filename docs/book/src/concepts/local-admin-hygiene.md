# Local administrator removal and privileged-account hygiene

Three optional blocks in `policy.settings` remove standing local administrator
rights, stop them from creeping back, and report evidence for the Essential
Eight "Restrict administrative privileges" strategy (ISM-1647, ISM-1648,
ISM-1650, ISM-1685). The reference pages list every field:
[`AdminRemovalSettings`](../reference/generated/policy/admin-removal-settings.md),
[`PrivilegedGroupProtection`](../reference/generated/policy/privileged-group-protection.md)
and [`AdminHygieneSettings`](../reference/generated/policy/admin-hygiene-settings.md).

```yaml
settings:
  admin_removal:
    mode: report_only            # off | report_only | remove_once | enforce
    break_glass_account: breakglass
    preserve:
      - principal: 'CORP\it-helpdesk'
        hosts: ['ws-*']
        preserve_justification: Tier 1 desktop support
        preserve_owner: it-ops
        preserve_review_by: 2027-06-30
  privileged_groups:
    mode: elevated_apps          # off | elevated_apps | everyone_except_preserved
  admin_hygiene: {}
```

## Removal

`report_only` changes nothing. It emits one audited `privilege.admin_removed`
event per member that would be removed: the exact change list for each device,
which is the backup report to review before enforcing. `remove_once` applies the
list once per policy revision. `enforce` applies it when the agent starts, when a
policy is applied, and every `sweep_minutes` (default 60).

By default (`action_on_member: move_to_users`) a removed user is added to
`Users` first, so it can still sign in. Directory and cloud-directory principals
in the group (`S-1-5-21-…`, `S-1-12-1-…`) are handled like any other member.
Only the local group's membership changes. Directory group nesting is never
changed.

Some members are never removed, whatever the policy says:

- the built-in Administrator account (RID 500)
- the `break_glass_account`
- the Palisade ephemeral elevation accounts
- `SYSTEM` and other well-known OS principals
- the domain's `Domain Admins` group (unless `preserve_domain_admins: false`)

If a sweep would leave `Administrators` with no principal that can recover the
device, it removes nothing from that group and reports the hold.

`builtin_admin: disable` disables RID 500 only once a recovery path is verified.
That path is either an OS-native local administrator password solution or a
preserved directory principal that stays in `Administrators`.

### Sign-in tokens

Removing a signed-in user from `Administrators` does **not** change the token
that user already has. Their running processes keep administrative rights until
they sign out. The agent asks them to sign out (`notify_logoff`). It can also
sign them out after `force_logoff_after_minutes`, or end their elevated
processes at once (`kill_elevated_processes_of_removed_users`).

### Snapshot and restore

Before the first removal on a device, the agent snapshots each swept group in
its admin journal. The journal is an append-only, MAC-chained file in the
agent's SYSTEM-only state folder, and its key is sealed by machine-scope DPAPI.
Every change is journalled before it is made and after it finishes. If the agent
is killed mid-sweep, the next start reads the OS state and records what took
effect.

When the policy turns removal off, the snapshot is restored exactly
(`restore_on_disable`, on by default). Members are added back, and members added
since are removed. Uninstalling the agent does **not** restore the snapshot
unless `restore_on_uninstall` is set. Uninstalling the agent is often an
attacker's goal, and giving standing admin rights back on the way out would
reward it.

## Privileged-group protection

The agent detects and reverts additions to the protected groups. Detection
comes from Security events 4732, 4728 and 4756, and from a poll every 30
seconds. A reverted addition emits `privilege.group_change_reverted`, which
names the user and, when known, the process that made it.

- `elevated_apps`: reverts additions made by processes that Palisade elevated,
  or that run in a session-admin grant.
- `everyone_except_preserved`: also reverts additions made by real
  administrators, unless the actor is preserved or a support token is in use.

Detect and revert leaves a short window, up to the next event or poll, in which
the new member is in the group. Preventing the change outright would mean
intercepting the OS account database's RPC calls inside the OS security process.
LSA protection forbids that, so Palisade does not do it. For processes that
Palisade itself elevates, command-line rules can also block
`net localgroup … /add` and `Add-LocalGroupMember`. That blocking is
best-effort only.

`protect_local_account_creation` also disables local accounts created by actors
the mode does not allow (`privilege.account_creation_reverted`).

## Hygiene evidence

Hygiene evidence is verification only. Palisade never rotates or vaults
passwords. Once a day, the agent emits `compliance.probe.result` events:

| Probe | Control | Fails when |
|---|---|---|
| `admin_password_solution` | ISM-1685 | no OS-native local administrator password solution is configured |
| `builtin_admin_password_age` | ISM-1685 | the built-in administrator's password is older than `builtin_admin_password_max_age_days` (30) |
| `admin_account_activity` | ISM-1648 | a local administrator has not signed in for more than `inactive_days` (45) |
| `admin_review_expired` | ISM-1647 | a preserved principal's `preserve_review_by` date has passed |

Each preserved principal should carry a `preserve_justification`, a
`preserve_owner` and a `preserve_review_by` date at most 12 months ahead.
Validation warns when one is missing (`preserved_principal_unreviewed`).
`auto_remove_on_expiry` stops preserving the principal once its review date has
passed.

A list of preserved principals can be imported from CSV with the columns
`principal,hosts,justification,owner,review_by`. `hosts` is a `;`-separated list
of wildcards.
