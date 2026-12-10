# PPL spike results (#221)

**Status: not yet measured.** Every measurement here needs a local throwaway Windows VM with
Secure Boot off and `bcdedit /set testsigning on`, a test-signed ELAM driver built with the
Windows Driver Kit, and the agent test-signed for it. CI runners never enable test signing, so
none of this can run in CI. The runs are follow-up work on #221; the decision in
[ADR 0021](../../adr/0021-protected-process-light.md) does not wait for them.

Fill in each table from a run of [the harness](README.md#running-the-spike), and commit the JSON
output of `verify-ppl.ps1`, the code integrity operational log export and any screenshots next to
this file.

## Environment

| Item | Value |
|---|---|
| Date | |
| OS build and edition | |
| Architecture | |
| HVCI | on / off |
| Agent commit | |
| ELAM driver commit and signer TBS hash | |

## Control matrix

`verify-ppl.ps1` asserts each attempt **fails with PPL on** and **succeeds with PPL off**.

| Attempt (as elevated administrator) | PPL off (control) | PPL on |
|---|---|---|
| `taskkill /f /pid <agent>` | | |
| `OpenProcess(PROCESS_TERMINATE)` | | |
| `OpenProcess(PROCESS_VM_WRITE \| PROCESS_VM_OPERATION)` (injection prerequisite) | | |
| `OpenProcess(PROCESS_CREATE_THREAD)` (injection prerequisite) | | |
| `DebugActiveProcess` (debugger attach) | | |
| `sc.exe stop PalisadeAgent` | | |
| `sc.exe config PalisadeAgent start= disabled` | | |

## DLL loads

| Check | Result |
|---|---|
| Code integrity operational log: refused images while the agent runs its subsystems | |
| Imports of every agent executable (only OS DLLs expected, static C runtime) | |
| `tracing` file log and Event Log channel work | |
| Process monitor ETW session works | |
| Signature check of a script file in-process (expected to fail: refused scripting engine) | |

## Timing

| Measure | PPL off | PPL on |
|---|---|---|
| `sc start` to `RUNNING` (median of 5) | | |
| Boot to agent `RUNNING` (median of 3) | | |
| Boot time to logon screen (median of 3) | | |

## Clean uninstall and update

Record each step of [clean-uninstall.md](clean-uninstall.md).

| Step | Result |
|---|---|
| Uninstall refused without a token | |
| Uninstall with an `uninstall` token | |
| Nothing left after uninstall | |
| Update with a `stop` token | |

## Server Core, ARM64, HVCI

| Configuration | Control matrix passes |
|---|---|
| Server Core | |
| ARM64 | |
| HVCI on | |
