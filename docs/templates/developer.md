# Developer Policy Template Authoring Guide

Palisade ships a curated, versioned **developer template pack** under `templates/developer/v1/` (`palisade_policy::dev_templates`). Templates assemble workspace folder trust, toolchain allowlisting, containment, and AI-agent shell controls into ready-to-adopt policies for common developer personas.

All interactive developer templates ship in **audit mode** (`audit`) by default so teams can verify telemetry and review auto-created draft exceptions before enforcing. The `build-agent` persona ships in **enforce mode** (`enforce`) for self-hosted CI runners.

## Curated Personas (`v1`)

| Template ID | Default Mode | Interactive Dev Mode | AI Assistants | Summary |
|---|---|---|---|---|
| `dev-dotnet-cpp` | `audit` | Allowed | Included | IDE, platform build engine, C/C++ compilers, and scoped debugger profiles |
| `dev-web` | `audit` | Allowed | Included | JS runtime, package managers (`install_scripts: contain`), browser dev tools, loopback URL ACL task |
| `dev-rust-go` | `audit` | Allowed | Included | `rustup`, `cargo`, `rustc`, and Go toolchain with contained build scripts |
| `dev-python-data` | `audit` | Allowed | Included | Python, `pip`/`venv`/`uv`, notebooks, and dev-folder interpreter restrictions |
| `dev-jvm` | `audit` | Allowed | Included | Signed JDK binaries and dev-folder Gradle/Maven build wrappers |
| `dev-driver` | `audit` | Allowed | Included | Driver kit toolchain and time-boxed test-signing governance on isolated test VMs |
| `dev-containers` | `audit` | Allowed | Included | Approved container runtime CLI, OCI builders, and governed Linux subsystem allowances |
| `build-agent` | `enforce` | Prohibited | Excluded | Self-hosted CI build machine with pinned toolchain trust and CI signing service only |

## Template Structure

Every template module (`templates/developer/v1/<id>.yaml`) must provide:

1. **Identity and version metadata**: stable `id`, matching persona, `pack_path`, and `major.minor.patch` semantic version.
2. **Persona description**: concise statement of the workstation or runner role.
3. **Included rule sets**: named rule groups where every rule declares:
   - a unique rule ID,
   - an action (`allow`, `allow_contained`, `audit`, or `deny`),
   - explicit privilege hardening flags (`never_elevated`, `children_reevaluate`, `shell_guard`),
   - a non-zero `review_interval_days` so template-derived rules carry review dates (**ISM-1582**), and
   - Essential Eight / ISM control references.
4. **Default mode**: `audit` for interactive developer personas; `enforce` for `build-agent`.
5. **Required exceptions**: automatically created in `draft` status awaiting administrator review and approval. Exceptions for AI coding tools must use category `ai_tooling` with `requires_separate_review: true` so they remain isolated from the main ruleset.
6. **Compensating controls**: documented controls offsetting each workflow allowance.
7. **Plain-language summary**: a concise "what this allows" explanation for security reviewers.
8. **Test checklist and embedded `pal policy test` fixtures**: deterministic sample events and expected decisions validated in CI.

## Authoring the `ai-assistants` Section

Interactive developer templates bundle the `ai-assistants` section to govern CLI agents, IDE extension agent hosts, desktop assistants, local model runtimes, and local stdio Model Context Protocol (MCP) servers.

### 1. Discovery Rules (`ai_tool.detected`)

Prefer cryptographic identity whenever a tool is signed or published in the curated hash catalogue:

- **Strong (`strong_publisher_product`)**: Authenticode publisher CN + PE product name.
- **Strong (`strong_hash_set`)**: SHA-256 hash set maintained in the curated catalogue.
- **Weak fallback (`weak_user_profile_runtime_fallback`)**: for unsigned script-hosted tools installed via JS or Python package managers into user-profile folders, match on `runtime parent + user-profile script path + created_by package manager`.

> **Important:** Unsigned runtime + user-profile path matchers are strictly weaker than publisher+product or hash rules because any script placed in the matched user-profile path under the same interpreter can satisfy the path heuristic. Every weak fallback rule must document a `weakness_note` explaining this limitation, and admins should promote tools to signed publisher+product or hash-set rules whenever upstream signing becomes available.

Each discovery match emits an `ai_tool.detected` event containing `tool_family`, `match_strength`, `version`, `install_path`, `user`, and `device_id`.

### 2. Non-Elevation and Child-Process Controls

AI coding assistants must satisfy all of the following invariants:

- **Never elevated (`ISM-1508`)**: apply `enforce_default` even when the interactive user is a local administrator.
- **Child re-evaluation**: set `children: reevaluate` and enable the shell / living-off-the-land binary guard on every AI assistant rule.
- **Allowed direct children**: VCS clients (`git`), approved package managers with `install_scripts: contain`, and approved language runtimes.
- **Shell argument restrictions (`ISM-1491`)**: shells spawned by an AI assistant are inspected under the E07 command policy, denying:
  - encoded commands (`-enc`, `-encodedcommand`, `-ec`),
  - download cradles (`curl ... | sh`, `Invoke-Expression`, `DownloadString`, downloader utilities),
  - credential dumping (`lsass`, SAM/SYSTEM hive saves, vault dumpers), and
  - persistence creation (`schtasks /create`, `sc create`, Run-key writes).

### 3. The `ai_assistant` Containment Profile

Attach the E14 `ai_assistant` containment profile (with `inherit: descendants`) to AI assistants and their stdio MCP server children:

- **File writes**: permitted only inside declared dev folders (for example `C:\dev\**`) and the tool's own profile config directory.
- **Denied file reads**: `%USERPROFILE%\.ssh`, OS credential stores, DPAPI master keys, browser credential and cookie stores, cloud CLI credential files, `.git-credentials`, `.npmrc`, and `.pypirc`. Narrow, ticketed exceptions may be added explicitly when required.
- **Network**: deny-by-default except an explicit allowlist of AI API provider domains, code hosting, and internal package registries.
- **Process and persistence isolation**: block cross-process memory writes and autostart/service registry writes.

### 4. Local Stdio MCP Servers

Local stdio MCP servers launched by an AI assistant are governed as a separate child group:

- Allow only entries matched by **publisher+product**, **SHA-256 hash**, or **approved runtime + argument patterns** (for example `node.exe` with `*mcp-server-filesystem*` and `*--root*`).
- Every allowed MCP server inherits the `ai_assistant` containment profile across its process tree.
- Unknown MCP servers are **blocked in enforce mode** and **logged in audit mode**.

### 5. Project-Local Shims

Project-local executable shims such as `node_modules\.bin\*` and `.venv\Scripts\*` must never be allowed globally. Scope every shim rule to:

- inside declared dev folders (`require_dev_folder: true`), **and**
- `created_by` matching an approved package manager (`npm.cmd`, `pnpm.exe`, `yarn.cmd`, `pip.exe`, `uv.exe`, `python.exe`).

## Lifecycle, Dry-Run, and Upgrades

1. **Preview before applying**: run `pal template apply <id> --dry-run` (`apply_dry_run`) to inspect added rules, auto-created draft exceptions, and expected impact without modifying active policy.
2. **Audit first**: apply interactive developer templates in `audit` mode, confirm zero unexpected blocks and full allow logging, and review the AI control dashboard summary (devices, users, coverage counts, files touched outside dev folders, network destinations, and blocked child commands).
3. **Explicit upgrades only**: when a new Palisade release ships an updated template version, inspect the version diff (`diff_template_versions`). Palisade **never auto-applies** template upgrades (`auto_apply: false`); an administrator must review and explicitly approve every change.
4. **Automated tests**: run `pal policy test` (`run_template_tests`) on every template edit. A template change is ready only when `validate_template`, `validate_ai_assistant_policy`, and all embedded test fixtures pass.

## Vendor-Neutral Naming

Follow [`docs/NAMING.md`](../NAMING.md): do not name commercial vendors, commercial products, or trademarked feature names in template IDs, comments, matchers, or documentation. Use neutral placeholders (such as `Example AI Tooling Corp`, `api.ai-provider.example`, `git.example.internal`, `registry.example.internal`) that administrators replace in their tenant catalogue.

## Essential Eight / ISM Mapping

| Control | How Developer Templates Satisfy It |
|---|---|
| **ISM-1870 / ISM-1871** | User-profile AI tools, MCP servers, and package-manager shims stay discovered, allowlisted, and contained |
| **ISM-1491** | Shells spawned by AI coding assistants are argument-restricted against encoded commands, download cradles, credential dumping, and persistence |
| **ISM-1508** | AI tools run under `enforce_default` (never elevated, even for local admins); `build-agent` enforces pinned toolchains and CI signing only |
| **ISM-1582** | Every template-derived rule and draft exception carries an explicit review interval |
