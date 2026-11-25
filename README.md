# identity-boundary-broker

identity-boundary-broker is a Windows service that holds the credentials your MCP servers use. Claude Code and the other
programs you run never see those secrets. Only the MCP server the service starts receives its own secret.

Without the broker, an MCP server gets its API key or OAuth tokens from your environment or a file in your profile.
Any program that runs as you can read those. With the broker, the secrets live in a folder that only administrators and
the service itself can open. Claude Code talks to a small relay. The relay talks to the service over a named pipe. The
service then starts the MCP server with its secrets. For SSH, the service itself answers the ssh-agent protocol. It
signs only for the hosts pinned in its configuration.

## What you need

- Windows 11, 64-bit.
- An account that can approve an administrator prompt.
- Claude Code, for the connection step.

## Install

1. **Check the setup's hash first.** The release page publishes the SHA-256 of `ibb-setup.exe`. Get that value from
   the page, never from a file inside the zip. In PowerShell, run this command from the folder where you extracted the
   release:

   ```
   Get-FileHash -Algorithm SHA256 .\ibb-setup.exe
   ```

   The value must equal the published one, letter for letter. If it does not, stop. The file is not the one that was
   released.

2. **Run the setup in an administrator console.** Open PowerShell with "Run as administrator", go to the extracted
   folder, and run:

   ```
   .\ibb-setup.exe
   ```

   The setup prints the Windows account it will install for, with its SID. That account is the only one that can
   connect to the broker. Type `yes` if it is your account.

3. **Read what it printed.** A good install ends with the service running. The output shows these values:
   - the install folder is `C:\Program Files\identity-boundary-broker`;
   - the state folder is `C:\ProgramData\identity-boundary-broker`;
   - the service is `identity-boundary-broker`, running as `NT SERVICE\identity-boundary-broker`.

   If the output shows that the service did not reach the running state,
   `C:\ProgramData\identity-boundary-broker\logs\broker.log` records the reason.

The setup checks every file of the release against the hashes it carries inside its own image before it installs
anything. The folder you extracted is read once, and nothing in it is trusted after that.

## Connect Claude Code

The setup prints one `claude mcp add` line for each MCP backend in the release. An ssh-agent backend has no such line.
Run each line in an ordinary console, not the administrator one, because the command writes your own Claude Code
configuration. Each line looks like this:

```
claude mcp add --scope user --transport stdio <backend> -- "C:\Program Files\identity-boundary-broker\relay.exe" <backend>
```

Then open Claude Code and check the server with `/mcp`.

The relay refuses to run from an elevated console. A session connects as your normal account, or not at all.

## Add an MCP server that takes an API key

A release can carry MCP servers that need an API key. These are the reviewed list: servers whose code was reviewed for
this release. You add each one separately, after the install. At the end of the install, the setup asks about each one.
You can also add one later.

1. In an administrator console, go to the extracted release folder and list what the release carries:

   ```
   .\ibb-setup.exe --add
   ```

2. Add one by its name:

   ```
   .\ibb-setup.exe --add <name>
   ```

   The setup checks the server's files against the hashes inside its own image, as the install does. Then it asks for
   the key. Paste or type it and press Enter. The key does not appear on the screen. The setup also refuses to read the
   key from a pipe or a file.

3. If you pasted the key, clear the clipboard afterwards. Windows keeps a history of what you copied, and Windows key + V
   shows that history. Any program you run can read the clipboard while the key is there.

4. At the end, the setup prints one `claude mcp add` line for the server. Run it in an ordinary console, as in the
   section above.

The setup writes the key into a folder that only administrators and the service can open. The service encrypts the key
there and removes the plain copy before the setup ends. The setup keeps no copy of its own.

## Uninstall

In an administrator console, run this command from the extracted release folder:

```
.\ibb-setup.exe --uninstall
```

Type `yes` to confirm. The uninstall deletes the service, the install folder and the state folder, including the
secrets. Before you uninstall, go to each provider and revoke the grants the broker held there, such as an OAuth app's
access or a deploy key. Deleting the local copy does not revoke them.

Windows can keep the service's profile folder in use until the next restart. In that case, the uninstall shows that the
folder is still in use. After a restart, run the same command again to delete the profile folder.

## Not built yet

- The broker serves Google Workspace, but a release does not yet carry the OAuth client that lets you sign in with your
  own account.
- You cannot yet add an MCP server that is not on the reviewed list. Such a server will run only inside an enclosure, so
  it will not be able to read your files or write outside its own folder. The enclosure is built, but no release
  offers it yet.
