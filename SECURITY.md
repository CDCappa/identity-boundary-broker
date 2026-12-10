# Security

identity-boundary-broker is a security tool, so this page describes what it protects, what it does not, and how to report
a problem.

## Report a vulnerability

Report it privately through GitHub. Open the repository's **Security** tab and choose **Report a vulnerability**. Do not
open a public issue for it. A report is answered on a best-effort basis, since one person maintains the project.

Only the latest release receives fixes.

## The boundary it draws

The broker moves your credentials out of your own Windows account. Other tools keep a secret under your account, for
example in Windows Credential Manager or a DPAPI blob. Any program that runs as you can read those, including an AI
agent that sets out to take the value. The broker keeps the secret under a different identity, its service account
`NT SERVICE\identity-boundary-broker`, which your programs do not hold.

## What it protects

- **Secrets at rest, from programs that run as you without elevation.** The secrets live in a folder that only
  administrators and the service can open. The service encrypts each one with DPAPI under its own account and removes
  the plain copy.
- **Secrets in use by an MCP server.** Claude Code connects to a relay, and the relay connects to the service over a
  named pipe. The service starts the MCP server and gives that one process its own secret. Claude Code and your other
  programs never receive it.
- **Who may connect.** The pipe admits only the Windows account the setup was installed for. The relay refuses to run
  from an elevated console.
- **SSH keys.** The service answers the ssh-agent protocol itself and signs only for the hosts pinned in its
  configuration. The private key never leaves the service.
- **The installed files.** The setup checks every file of the release against hashes inside its own image before it
  installs anything, and it trusts nothing in the extracted folder after that first read.

## What it does not protect

- **An administrator, or code running as SYSTEM.** Either can read the service's folder and its process memory, as with
  every Windows service. If an agent can elevate, the boundary is gone.
- **An MCP server against its own key.** A server holds its key and has network access, so it can send the key, and
  anything Claude Code sends it, to any host. The broker limits which secret a server receives, not what the server does
  with it.
- **A value handed out to a program.** Any process of the same user can read a running program's environment. A value
  given through `handout.exe` in environment mode is protected while no program holds it, not while the program runs.
- **Servers in an AppContainer from each other's atoms.** Servers that run contained share the global atom table of the
  service's window station, so one can read and add the atom names another registers.
- **A tampered download.** The setup checks the other files against hashes inside its own image, so those checks cannot
  catch a tampered setup. Before you extract the zip, compare its SHA-256 hash with the value GitHub shows beside it on
  the release page. That check catches a damaged or swapped download. It does not catch a release replaced by someone
  who controls the repository.
- **Use of the SSH key by your own programs.** The key cannot be copied. Still, any program that runs as you can have
  the service sign a connection to a host pinned in its configuration. Such a program can push to GitHub as you.
- **Revoking access at the provider.** Uninstalling deletes the local copies. It does not revoke the grants the broker
  held at each provider, such as an OAuth app's access or a deploy key.

## Prompt injection

The broker does not detect or block prompt injection. It reduces what an injected agent can reach. The agent can still
ask a connected MCP server to act, but it cannot read the server's credential.
