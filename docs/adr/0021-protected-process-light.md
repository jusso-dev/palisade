# 0021. Protected process light and early-launch antimalware

- Status: proposed
- Date: 2026-12-11
- Deciders: Palisade maintainer

## Context

[ADR 0013](0013-protected-process-light-feasibility.md) set a provisional direction for running
the agent service as a **protected process light (PPL)** at the antimalware signer level, pending
the #221 investigation. This ADR records the outcome of the desk research and the shape of the
spike, and replaces 0013. The full research, with sources, is in the
[PPL and ELAM spike notes](../spikes/ppl/README.md); the facts the decision rests on are:

1. **Three things are needed.** An early-launch antimalware (ELAM) driver whose documented
   certificate-info resource lists one or more entries, each a hex certificate hash, an algorithm
   ID (`0x8004`, `0x800C`, `0x800D` or `0x800E` for SHA-1, SHA-256, SHA-384 or SHA-512) and up
   to three EKU OIDs that the signer must all carry;
   that ELAM driver signed through **the OS vendor's antimalware partner program**; and service
   binaries signed with a declared certificate, with SHA-256 file **and page** hashes.
2. **Registration.** At boot the OS reads the resource from the ELAM driver; an installer can
   register without a reboot by calling `InstallELAMCertificateInfo` on a handle to the driver
   file. The service is then marked with `ChangeServiceConfig2(SERVICE_CONFIG_LAUNCH_PROTECTED,
   SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT)` (values 12 and 3), and the service control
   manager asks code integrity to check the signer at every start.
3. **What may load.** Only DLLs signed as part of Windows, signed with the declared certificate,
   or listed in a catalog signed with it and installed with the service. The OS refuses the
   scripting engines (`scrobj.dll`, `scrrun.dll`, `jscript.dll`, `jscript9.dll`, `vbscript.dll`),
   including when signature verification would pull them in for script files. Layered Winsock
   providers, shell extensions and other plug-ins that do not meet the signing level do not load.
   A protected process cannot own a user interface.
4. **What it buys.** Unprotected callers, administrators and SYSTEM included, cannot open the
   process for terminate, memory write, thread creation or user-mode debugging, and the service
   control manager only allows `start`, `qc`, `interrogate`, `sdshow` and `config start= auto` on
   the service. The service must **stop itself**, and must remove its own protection
   (`SERVICE_LAUNCH_PROTECTED_NONE`) before an uninstaller can delete it. A kernel debugger, and
   any kernel-level attacker, can still do anything (R-02).
5. **Eligibility.** The partner program's publicly documented criteria, as read on 2026-12-11,
   ask for an organisation that develops antimalware technology; a **commercially available**
   product that gives real-time detection, prevention **and remediation** of malicious software;
   an established reputation in the antimalware industry; signed non-disclosure and programme
   licence agreements; use of the OS vendor's cloud code-signing service; and **certification by
   a recognised independent antimalware test laboratory within the last 12 months**, renewed
   yearly. Palisade is an educational, non-commercial application control project with one
   maintainer ([ADR 0014](0014-educational-scope-statement.md)). It meets none of the
   organisational criteria, and an allow-list engine is not a detection-and-remediation product.
   The open-source licence is not itself a bar: an organisation that ships a product built on
   Palisade and meets the criteria could sign its own ELAM driver.

ISM-0846 ("users cannot disable or bypass") allows exemptions for local administrators and
break-glass accounts, so none of this blocks an Essential Eight maturity claim.

## Decision drivers

1. Feasibility for this project, with no partner-programme membership and none in prospect.
2. Protection against standard users and user-level malware (required, ISM-0846), then against
   administrators and SYSTEM (desirable).
3. No new way to make a device unbootable or the agent unremovable: a clean, documented
   uninstall and update path in every configuration.
4. The constraints PPL places on the agent: signed DLLs only, no script-signature checks
   in-process, limits on diagnostics, an update path through the service itself.
5. Coverage on Server Core, ARM64 and with hypervisor-enforced code integrity (HVCI) on.

## Considered options

1. **(a) Full PPL through the partner programme for every build.** The strongest user-mode
   protection: an administrator cannot kill or inject into the agent. **Unavailable**: Palisade
   fails the eligibility criteria above on several independent counts. It would also tie every
   release to a third party's signing service and agreements.
2. **(b) Driver-backed handle protection only** (#220 `moderate` and `strong`). The Palisade
   driver (#8) strips terminate, write and inject rights from handles to the agent for callers
   that are not Palisade. Feasible with test signing in the lab and with an attested or certified
   driver later (#112). Blocks standard users and administrators who leave the driver loaded;
   does not stop an administrator who unloads or disables the driver, or any kernel attacker.
   No signing route beyond what #8 already needs.
3. **(c) Optional PPL for organisations that can sign their own ELAM driver.** Palisade ships
   the plumbing, not the signature: a build feature `ppl` (off by default), an install property
   `PALISADE_ENABLE_PPL=0|1` (default 0), an ELAM certificate-info generator, and documented
   signing inputs the organisation supplies. Raises the bar against administrators and SYSTEM
   for those organisations. Costs a second build flavour, and only works if the agent's whole
   load graph is signed or cataloged.
4. **(d) A virtualization-based-security enclave for key material only.** Protects device and
   chain keys from a SYSTEM attacker, but not the agent's availability, and enclave signing has
   its own vendor-controlled route. A key-custody question for #224, not process protection.
5. **(e) User-mode hardening only:** service, file and registry ACLs, process mitigation
   policies and the mutual watchdog (#220 `minimal`). Stops standard users. Does not stop
   administrators.

## Decision

**(b) is the default protection, (c) is an opt-in scaffold for organisations that can sign an
ELAM driver, and (e) is the floor when no driver is present.** (a) is rejected as unavailable.
(d) is left to #224 and is not counted as process protection.

A later PR can be checked against these rules:

- Release builds and the published installer never enable PPL. The `ppl` Cargo feature on
  `palisade-agent` is off by default and is never turned on by another feature or by `default`.
  `PALISADE_ENABLE_PPL` defaults to `0`; any value other than `0` or `1` is refused by the
  installer and ignored, with a reported problem, by the agent.
- A request for PPL takes effect only in a build with the `ppl` feature **and** with
  `PALISADE_ENABLE_PPL=1`. Otherwise the agent runs unprotected and says why
  (`palisade_agent::ppl`).
- Palisade never ships, commits or generates an ELAM driver signed for production, and never
  describes a test-signed ELAM driver as a deployable protection. Test signing is only ever
  turned on in throwaway VMs.
- Uninstall and update never depend on an unprotected process stopping or reconfiguring the
  protected service. The protected service clears its own protection and stops only on a
  verified, single-use #222 unlock token (`stop` or `uninstall` scope), and the uninstall order is
  fixed in `palisade_agent::ppl::servicing_plan`. Without such a token the agent cannot be removed
  short of booting other media, which is the point of PPL and is documented as such.
- If PPL is productionised (follow-up issue), the agent is split: a small protected guardian that
  holds keys and enforces, and an unprotected helper for heavy parsing and for anything that
  needs DLLs outside the signed set (script signature checks, third-party providers).

The [spike](../spikes/ppl/README.md) measurements (termination, injection and debugger controls
with PPL on and off, DLL load checks, start-up and boot timing, clean uninstall) need a local
throwaway VM with test signing and are recorded in
[results](../spikes/ppl/results.md). They cannot move the default, which rests on eligibility,
not measurements. If they show that (c) cannot work for the Rust agent, a new ADR removes the
`ppl` scaffold.

## Consequences

### Positive

- The default needs no signing route Palisade does not already need for #8, so it works for
  every user of the project.
- Organisations that can sign an ELAM driver have a documented, tested path, and the uninstall
  guardrails exist before any protected build does.
- The research shows which agent features cannot run inside a protected process, which shapes
  the guardian and helper split before it is built.

### Negative

- Palisade makes **no claim** of protection against administrators who disable the driver, or
  against SYSTEM, in any build it publishes (R-01, R-06).
- Option (c) adds a build flavour and an install property that CI can only exercise with unit
  tests and test certificates; the end-to-end checks are manual, on a throwaway VM.
- A protected agent is harder to support: no user-mode debugger or memory dump, updates only
  through the service's own signed stop, and a lost ELAM registration stops the service from
  starting until the ELAM driver is reinstalled (see the spike's
  [clean-uninstall checklist](../spikes/ppl/clean-uninstall.md)).
- Productionising (c), including the release-pipeline signing inputs and the Windows service
  calls, is follow-up work.

## Security impact

The default leaves the trust boundary where #220 puts it: standard users and user-level malware
cannot stop or inject into the agent while the driver is loaded, and an administrator who unloads
or disables the driver can. SYSTEM-level and kernel attackers are not resisted (R-01, R-02). The
native code integrity policy keeps enforcing after the agent stops
([ADR 0018](0018-fail-open-vs-fail-closed-defaults-revised.md)), and a signed policy on a Secure
Boot device survives an administrator (#85, R-03).

With (c) on, administrators and SYSTEM can no longer terminate, inject into or debug the agent
from user mode. New risks come with it, and the guardrails above answer each one: an agent that
cannot be removed (signed self-unprotect before uninstall), an agent that cannot start after a
broken ELAM registration (reported, never a boot failure, because the ELAM driver classifies no
drivers), and a larger trusted signing set (only the agent's own binaries, Windows DLLs and a
catalog the organisation signs). A kernel attacker can still clear a process's protection, so R-02
is unchanged. Test-signed builds are not protections: test signing needs Secure Boot off and lets
any test-signed driver load, which is why it is confined to throwaway VMs. The residual-risk
register in the [threat model](../security/threat-model.md#residual-risk-register) records this
decision under R-06.

## Links

- Supersedes: [0013](0013-protected-process-light-feasibility.md)
- Issues #221 (this decision and spike), #220 (tamper protection), #8 (driver), #112 (driver
  signing), #85 (signed native policies), #219 (threat model), #222 (unlock tokens), #224 (key
  custody). Epics #8, #18.
- [PPL and ELAM spike notes](../spikes/ppl/README.md), [requirements](../spikes/ppl/requirements.md),
  [clean-uninstall checklist](../spikes/ppl/clean-uninstall.md), [results](../spikes/ppl/results.md).
