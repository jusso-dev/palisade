# Compliance

> **Evidence, not certification.** These pages map Palisade's controls to the Australian Signals
> Directorate's Essential Eight and the Information Security Manual (ISM) to show what a lab
> deployment could evidence and where to look for it. They are **not** an assessment, an
> attestation or a claim of compliance. Palisade is educational software
> ([ADR 0014](../../../adr/0014-educational-scope-statement.md)), and no part of it has been
> assessed. Maturity is assessed for a whole environment by a qualified assessor, using ASD's
> Essential Eight Assessment Process Guide.

- [Essential Eight](essential-eight.md): application control and restricting administrative
  privileges at Maturity Levels One to Three.
- [ISM controls](ism.md): every ISM control the code or docs cite, with where it is addressed.

## Control catalogue and mapping engine

The machine-readable catalogue, `compliance/catalogue/e8-ism.yaml`
([#208](https://github.com/jusso-dev/palisade/issues/208)), lists the Essential Eight
requirements for application control, user application hardening, macros and restricting
administrative privileges, the patching hooks Palisade can see, and the supporting ISM controls.
Each entry has the ISM wording (see `compliance/ATTRIBUTION.md`), its maturity levels, the
assessor's test, the asset classes in scope and the evaluators that observe it. The server
module `palisade_server::compliance` loads and validates it, and a test fails on any dangling
evaluator reference.

The engine applies the assessor's outcome labels per control and asset class: **effective**
only when every in-scope host passes (hosts in audit mode never pass an enforcement control),
**ineffective** when any fails, **no visibility** above 5% unknown, **not implemented**,
**alternate control**, **not applicable** with no in-scope assets, and **not assessed** before
evaluators report. Evidence is graded from excellent (harness runs) to poor (attestation). A
strategy's achieved level is the highest level at which every required control is effective, an
alternate control or not applicable. Accepted risk is shown with a badge and never counts as
met, and a strategy-wide acceptance without compensating controls gives ML0.

**Assessor evidence packs** ([#216](https://github.com/jusso-dev/palisade/issues/216)): the
server exports a signed ZIP per maturity level and scope, organised by ISM control, with an
offline `index.html`, a PDF summary, per-control `evaluation.json` files, policy snapshots,
coverage, allowed and blocked event samples, log integrity results and the governance
register. `pal evidence verify pack.zip --key evidence.pem` checks every file hash and the
signature. See the [server README](../../../../crates/palisade-server/README.md#assessor-evidence-packs).

Sources: the Essential Eight Maturity Model (November 2023) and the ISM (September 2026 release),
both published by ASD at [cyber.gov.au](https://www.cyber.gov.au/). Reporting and the control
mapping engine are epic [#17](https://github.com/jusso-dev/palisade/issues/17) (milestone M6).
