# Deployment examples

Ready-to-use deployment, transform, MDM specification, detection, and verification examples for
the Palisade Windows MSI ([#57](https://github.com/jusso-dev/palisade/issues/57)). See
[deployment.md](../../deployment.md) for full context.

- [`deploy-silent.ps1`](deploy-silent.ps1): Silent `msiexec` wrapper that defaults to
  `%WINDIR%\Temp\PalisadeAgentInstall.log`, handles exit codes `0` and `3010`, and optionally
  delivers an enrolment token via the protected handoff file instead of the command line.
- [`generate-gpo-mst.ps1`](generate-gpo-mst.ps1): Creates a Windows Installer transform (`.mst`)
  for Group Policy Software Installation using the native `WindowsInstaller.Installer` COM API,
  refusing secret properties so credentials are never stored in `SYSVOL`.
- [`mdm-lob-app.json`](mdm-lob-app.json): Vendor-neutral MDM Line-of-Business (LOB) MSI / Win32
  app deployment specification (install/uninstall commands, return codes, requirements, and
  detection criteria).
- [`detect-agent.ps1`](detect-agent.ps1): Idempotent detection script for MDM rules, startup
  scripts, and configuration management tools.
- [`verify-install.ps1`](verify-install.ps1): Post-install verification script checking the
  service, recovery configuration, hardened directory and registry ACLs, agent status, and log
  secret hygiene.
