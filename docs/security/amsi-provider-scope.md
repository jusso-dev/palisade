# AMSI Provider Scope and Architecture Boundary

This document records the exact boundary between what Palisade implements and
verifies in pure Rust today versus what requires an Authenticode-signed
Windows COM binary (`palisade_amsi.dll`) for production in-process AMSI
interception (issue `#96`).

## Implemented and Tested in Pure Rust (`palisade-agent::scripts::amsi`)

The following components are fully implemented with `#![forbid(unsafe_code)]`
and verified by deterministic cross-platform unit tests:

1. **Non-Executing Content Normaliser (`AmsiContentNormaliser`)**
   - Bounded buffer truncation (`16..=4096` KiB, default `256` KiB).
   - PowerShell backtick de-obfuscation, `cmd.exe` caret (`^`) and empty-quote
     (`""`) stripping, Unicode dash normalisation, adjacent string literal
     concatenation folding (`'I'+'E'+'X'`), and `[char]NN` codepoint folding.
   - Recursive non-executing Base64 UTF-16LE / UTF-8 decoding (up to 4 stages)
     for `-EncodedCommand` and `FromBase64String(...)`, plus GZip/Deflate
     compressed-payload detection and `0..=100` heuristic evasion scoring.
2. **AMSI Content Rule Engine (`AmsiRuleEngine`)**
   - Evaluates normalised buffers against the built-in dynamic-code pack
     (`palisade.builtin.amsi_dynamic_code`), credential-dumping primitives,
     AMSI bypass indicators (`AmsiUtils`, `amsiInitFailed`, `AmsiScanBuffer`),
     and policy-defined `ContentRule` entries.
   - Returns exact Windows `AMSI_RESULT` codes (`Clean = 0`,
     `NotDetected = 1`, `BlockedByAdmin = 16384`, `Detected = 32768`) with
     documented fail-open semantics when rules are unavailable.
3. **Bounded Session Aggregator (`AmsiSessionAggregator`)**
   - Correlates multi-chunk script fragments per `(pid, session_id)` inside a
     bounded LRU (default 512 sessions, 16 fragments / 1 MiB per session) so
     split-across-statements evasion is detected across chunks.
4. **`.NET` Reflection-Load Inspector (`DotNetReflectionInspector`)**
   - Evaluates in-memory `.NET` assembly byte buffers and all 9 reflection load
     primitives (`Assembly.Load(byte[])`, `Assembly.Load(byte[], byte[])`,
     `AppDomain.Load(byte[])`, `Assembly.LoadFile`, `Assembly.UnsafeLoadFrom`,
     `Assembly.LoadFrom`, `AssemblyBuilder`, `Add-Type`, `Reflection.Emit`)
     against `scripts.amsi.dotnet_reflection` settings, host exemptions,
     allowlisted SHA-256 digests, and trusted signer state.
   - **Runtime limitation:** OS-level `.NET` AMSI callbacks cover `.NET` 4.8+
     and `.NET` Core 3+ runtimes only.
5. **AMSI Registration & Tamper Probe (`AmsiTamperProbe`)**
   - Inspects 64-bit and 32-bit (`WOW6432Node`) `HKLM\...\AMSI\Providers`
     registrations, `CLSID\{...}\InprocServer32` DLL path and `ThreadingModel`,
     and the WSH `AmsiEnable` kill-switch value via the testable `Registry`
     trait, raising critical tamper findings on deregistration, path hijacking,
     or disablement.

## Out of Scope Without Production Authenticode Code-Signing (`palisade_amsi.dll`)

Registering an in-process Windows COM `IAntimalwareProvider` /
`IAntimalwareProvider2` DLL (`palisade_amsi.dll`) loaded by `amsi.dll` into
every AMSI-enlightened process (`powershell.exe`, `pwsh.exe`, `wscript.exe`,
`cscript.exe`, office-suite VBA hosts, `.NET` CLR) is **not** shipped in
unsigned cross-platform CI builds because:

- Windows requires registered AMSI providers to be compiled as native Windows
  COM `cdylib` binaries for each target architecture (`x64`, `x86`, `arm64`)
  and registered under `HKLM\SOFTWARE\...\AMSI\Providers\{CLSID}` and
  `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32` (`ThreadingModel=Both`).
- In production environments with Code Integrity / HVCI / PPL-adjacent host
  restrictions, an unsigned in-process provider DLL will fail to load or
  introduce stability and security risk into every host process.
- Shipping and registering `palisade_amsi.dll` is therefore gated on the
  release Authenticode code-signing pipeline (see `#18` / ADR 0020). When the
  signed COM shim is built, it bridges `IAmsiStream::GetAttribute` buffers
  directly into `AmsiRuleEngine`, `AmsiSessionAggregator`, and
  `DotNetReflectionInspector` over read-only shared memory and a lock-free
  event ring buffer.
