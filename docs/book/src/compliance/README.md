# Compliance

> **Evidence, not certification.** These pages map Palisade's controls to the Australian Signals
> Directorate's Essential Eight and the Information Security Manual (ISM) to show what a lab
> deployment could evidence and where to look for it. They are **not** an assessment, an
> attestation or a claim of compliance. Palisade is educational software
> ([ADR 0014](../../../adr/0014-educational-scope-statement.md)), and no part of it has been
> assessed. Maturity is assessed for a whole environment by a qualified assessor, using ASD's
> Essential Eight Assessment Process Guide.

- [Essential Eight](essential-eight.md): application control at Maturity Levels One to Three.
- [ISM controls](ism.md): every ISM control the code or docs cite, with where it is addressed.

**Assessor evidence packs** ([#216](https://github.com/jusso-dev/palisade/issues/216)): the
server exports a signed ZIP per maturity level and scope, organised by ISM control, with an
offline `index.html`, a PDF summary, per-control `evaluation.json` files, policy snapshots,
coverage, allowed and blocked event samples, log integrity results and the governance
register. `pal evidence verify pack.zip --key evidence.pem` checks every file hash and the
signature. See the [server README](../../../../crates/palisade-server/README.md#assessor-evidence-packs).

Sources: the Essential Eight Maturity Model (November 2023) and the ISM (September 2026 release),
both published by ASD at [cyber.gov.au](https://www.cyber.gov.au/). Reporting and the control
mapping engine are epic [#17](https://github.com/jusso-dev/palisade/issues/17) (milestone M6).
