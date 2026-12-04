# Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

This page is the code signing policy for Palisade. It is also summarised in the
[README](../README.md#code-signing-policy) and in the notes of every GitHub Release.

## Status

Palisade is applying to the SignPath Foundation's free programme for open source projects. Until
that application is approved, **no Palisade file is signed with the SignPath Foundation
certificate**, and the `main-snapshot` pre-release is unsigned by design. This section is updated
when the first signed release is published. See [releasing.md](releasing.md#code-signing) for how
the release pipeline signs files.

## What is signed

Only Palisade's own user-mode binaries and installers, built from this repository in GitHub Actions
on GitHub-hosted runners:

- `palisade-agent.exe`, `palisade-tray.exe` and `pal.exe` (x64 and ARM64);
- the `Palisade-<version>-x64.msi` and `Palisade-<version>-arm64.msi` packages.

Not covered by SignPath: the optional kernel-mode driver (`palisade-driver`) and the Linux server
binary. Third-party files are never signed with this certificate.

## Team roles

| Role | Who |
|---|---|
| Committers and reviewers | [Justin Middler](https://github.com/jusso-dev) |
| Approvers | [Justin Middler](https://github.com/jusso-dev) |

Palisade has one maintainer. Every change reaches `main` through a pull request. Most commits are
co-authored with AI coding assistants, credited in `Co-authored-by` trailers, and Dependabot
(`dependabot[bot]`) opens pull requests too. None of them holds a signing role, and Justin
Middler reviews and merges every change.
Every signing request is approved manually by an Approver before a file is signed. Release tags
are annotated and signed by the maintainer (see [releasing.md](releasing.md#versioning)).

Palisade requires multi-factor authentication for every team member on both GitHub and SignPath.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it.

Palisade has no telemetry, analytics, crash upload or update check that reports to the Palisade
project or to any third party. The agent contacts only the management server, relays and proxy
that the person installing or operating it configures. The full policy is in
[PRIVACY.md](../PRIVACY.md).

## System changes

Palisade is an application control product, so installing and running it changes the system on
purpose. The installer installs a Windows service, a tray application and the `pal` command line
tool. The agent starts in `audit` mode by default, which records what would be allowed or blocked
without blocking anything. Compiling and applying Windows application control policy happens only
when the operator turns on enforcement. Uninstall Palisade from Settings, Apps, or with
`msiexec /x`. For an agent enrolled with a management server, removal is deliberately protected
and needs the unlock token from that server (see
[packaging.md](packaging.md#stop-and-uninstall-protection)).
