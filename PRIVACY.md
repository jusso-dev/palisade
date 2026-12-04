# Privacy policy

Palisade is an open source application control project for Windows. This page says what data
Palisade handles and where it can go. It applies to the Palisade software built from this
repository.

## Short version

This program will not transfer any information to other networked systems unless specifically
requested by the user or the person installing or operating it.

The Palisade project does not run any service that receives data from Palisade. There is no
telemetry, analytics, crash upload, advertising or update check that reports to the project or to
any third party.

## What stays on the machine

By default the agent works locally. It reads the files and processes it is asked to assess, writes
its policy, decision logs, event logs and file inventory on the machine, and does not send them
anywhere.

## What can leave the machine, and only when an operator sets it up

An administrator can enrol the agent with a Palisade management server that they run themselves
(`SERVER_URL` and related installer properties, see [docs/packaging.md](docs/packaging.md)). The
agent then sends data to that server, over HTTPS, and to any relay or proxy the administrator
configures. Depending on the configuration, that data covers device identity and the agent
version, events (for example allow and block decisions, with file paths, hashes and signer
details), file inventory, and requests and approvals. The `TELEMETRYLEVEL` setting
(`minimal`, `standard` or `full`) controls how much event detail is sent. The administrator who
runs the server controls and is responsible for that data.

The same applies to any other destination the administrator configures, such as an event
collector. Palisade connects to nothing else.

## Files and downloads

Palisade releases and snapshot builds are published on GitHub. GitHub's own privacy statement
applies to downloading them. The project does not add tracking to downloads.

## Questions and reports

Ask a question in [GitHub Discussions](https://github.com/jusso-dev/palisade/discussions). Report
a privacy or security problem privately, as described in [SECURITY.md](SECURITY.md).
