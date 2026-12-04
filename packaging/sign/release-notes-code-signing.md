## Code signing policy

Free code signing provided by SignPath.io, certificate by SignPath Foundation.

Status: Palisade is applying to the SignPath Foundation programme. Until that is approved, no
release file is signed with the SignPath Foundation certificate, and snapshot builds are unsigned.

- What is signed: Palisade's own user-mode executables (`palisade-agent.exe`, `palisade-tray.exe`,
  `pal.exe`) and the MSI packages, built in GitHub Actions. The optional kernel driver and the
  Linux server binary are not signed by SignPath.
- Team roles: committers, reviewers and approvers are Justin Middler
  ([@jusso-dev](https://github.com/jusso-dev)). Some commits are co-authored with AI coding assistants and Dependabot, and Justin
  reviews and merges every change. Every signing request is approved manually. All
  team members use multi-factor authentication on GitHub and SignPath.
- Privacy policy: this program will not transfer any information to other networked systems
  unless specifically requested by the user or the person installing or operating it. See
  [PRIVACY.md](https://github.com/jusso-dev/palisade/blob/main/PRIVACY.md).
- Full policy: <https://github.com/jusso-dev/palisade/blob/main/docs/code-signing-policy.md>
