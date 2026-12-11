# Microsoft Entra ID Authentication and Break-Glass Governance

Palisade supports two complementary administrative authentication paths designed for enterprise and government deployments:

1. **Enterprise SSO (OIDC / SAML 2.0 via Microsoft Entra ID)** — day-to-day console and API access with Conditional Access, phishing-resistant FIDO2 MFA, and Entra group-to-RBAC mapping.
2. **Break-Glass Local Super Admin (`palisade-server create-admin`)** — Argon2id (`64 MiB`) + RFC 6238 TOTP MFA local emergency accounts that remain accessible even when `tenant.settings.sso_only = true` if the external identity provider is unreachable.

## 1. Microsoft Entra ID app registration blueprint

In **Microsoft Entra admin center -> Identity -> Applications -> App registrations -> New registration**:

| Setting | Value |
|---|---|
| **Name** | `Palisade Application Control (Prod)` |
| **Supported account types** | Accounts in this organizational directory only (Single tenant) |
| **Redirect URI (Web — OIDC)** | `https://<adminPublicHostname>/api/v1/auth/oidc/callback` |
| **Assertion Consumer Service (SAML 2.0)** | `https://<adminPublicHostname>/api/v1/auth/saml/acs` |
| **Entity ID (SAML 2.0)** | `https://<adminPublicHostname>` |
| **Token claims** | `sub`, `oid`, `preferred_username`, `email`, `name`, `groups` (Security Groups) |

## 2. Conditional Access and MFA hardening

Create a dedicated Conditional Access policy targeting the `Palisade Application Control` Enterprise Application:

- **Users:** Scoped exclusively to approved security-group members (disable *Assignment required = No*; set **Assignment required = Yes** on the Enterprise Application).
- **Grant control:** Require **Phishing-resistant MFA** (FIDO2 security key or Windows Hello for Business) + **Compliant / Hybrid-joined device**.
- **Session control:** Sign-in frequency `8 hours` (aligns with Palisade's `12-hour` absolute / `30-minute` idle session timeouts in `mgmt/auth.rs`).

## 3. Recommended Entra security group to Palisade RBAC mapping

| Entra Security Group | Palisade Role | Operational Scope |
|---|---|---|
| `SG-Palisade-SuperAdmins` | Super Admin | Tenant settings, SSO config, break-glass management, full policy governance |
| `SG-Palisade-PolicyApprovers` | Policy Approver | Second-approver sign-off on dual-review guardrails (`G001`–`G019`) and policy publication |
| `SG-Palisade-PolicyAuthors` | Policy Author | Drafting rules, reviewing recommendations, staging simulations (cannot self-approve) |
| `SG-Palisade-Helpdesk` | Helpdesk / Responder | Reviewing self-service approval requests, viewing device health, issuing scoped OTPs |
| `SG-Palisade-Auditors` | Read-Only Auditor | Searching execution events, verifying audit chains, exporting Essential Eight evidence |

## 4. Break-glass emergency access governance

- Maintain exactly **two** break-glass accounts (`is_break_glass = true`) created via `palisade-server create-admin`, with 24+ character random passwords and hardware TOTP seeds sealed in physical tamper-evident envelopes or a separate privileged vault.
- Enable `tenant.settings.sso_only = true` once Entra ID SSO is verified so ordinary users cannot bypass Conditional Access via local password login.
- Configure a **Microsoft Sentinel / Log Analytics alert** firing immediately on any authentication event with `auth_method == "local"` in production.
