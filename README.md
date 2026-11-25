# identity-boundary-broker

A Windows service that holds the credentials your MCP servers use, so the programs that read and write with them never
see the secret.

Without the broker, an MCP server gets its API key or OAuth tokens from your environment or a file in your profile.
Any program that runs as you can read those. With the broker, the secrets live in a folder that only administrators and
the service itself can open. Claude Code talks to a small relay, the relay talks to the service over a named pipe, and
the service starts the MCP server with its secrets. For SSH, the service answers the ssh-agent protocol itself, and it
signs only for the hosts its configuration pins.

## What you need

- Windows 11, 64-bit.
- An account that can approve an administrator prompt.
- Claude Code, for the connection step.

## Install

1. **Check the setup's hash first.** The release page publishes the SHA-256 of `ibb-setup.exe`. Get that value from
   the page, never from a file inside the zip. In PowerShell, from the folder where you extracted the release:

   ```
   Get-FileHash -Algorithm SHA256 .\ibb-setup.exe
   ```

   The value must equal the published one, letter for letter. If it does not, stop: the file is not the one released.

2. **Run the setup in an administrator console.** Open PowerShell with "Run as administrator", go to the extracted
   folder, and run:

   ```
   .\ibb-setup.exe
   ```

   The setup prints the Windows account it will install for, with its SID. That account is the only one that can
   connect to the broker. Type `yes` if it is your account.

3. **Read what it printed.** A good install ends with the service running:
   - the install tree is `C:\Program Files\identity-boundary-broker`;
   - the state tree is `C:\ProgramData\identity-boundary-broker`;
   - the service is `identity-boundary-broker`, running as `NT SERVICE\identity-boundary-broker`.

   If it says the service did not reach running, the reason is in
   `C:\ProgramData\identity-boundary-broker\logs\broker.log`.

The setup checks every file of the release against the hashes it carries inside its own image before it installs
anything. The folder you extracted is read once, and nothing in it is trusted after that.

## Connect Claude Code

The setup prints one `claude mcp add` line per MCP backend of the release; an ssh-agent backend has no such line. Run
each line in an ordinary console, not the administrator
one, because it writes your own Claude Code configuration. It looks like this:

```
claude mcp add --scope user --transport stdio <backend> -- "C:\Program Files\identity-boundary-broker\relay.exe" <backend>
```

Then open Claude Code and check the server with `/mcp`.

The relay refuses to run from an elevated console. A session connects as your normal account, or not at all.

## Uninstall

In an administrator console, from the extracted release folder:

```
.\ibb-setup.exe --uninstall
```

Type `yes` to confirm. The service, the install tree and the state tree are deleted, secrets included. Before you
uninstall, revoke at each provider the grants the broker held (an OAuth app's access, a deploy key), because deleting the
local copy does not revoke them.

Windows can keep the service's profile folder in use until the next restart. The uninstall then says so. Run the same
command again after a restart and it deletes the profile.

## Not written yet

- Adding a backend that holds a secret (Google Workspace, an API key) to an installed broker.
- Adding an MCP server that is not on the reviewed list. Such a server runs only enclosed, so it cannot read your files
  or write outside its own folder; the enclosure is not built yet.
