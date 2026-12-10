# identity-boundary-broker

identity-boundary-broker is a Windows service that holds the credentials your MCP servers use. Claude Code and the other
programs you run never see those secrets. Only the MCP server the service starts receives its own secret.

Without the broker, an MCP server gets its API key or OAuth tokens from your environment or a file in your profile.
Any program that runs as you can read those. With the broker, the secrets live in a folder that only administrators and
the service itself can open. Claude Code connects to a small relay. The relay connects to the service over a named pipe. The
service then starts the MCP server with its secrets. For SSH, the service itself answers the ssh-agent protocol. It
signs only for the hosts pinned in its configuration.

## What you need

- Windows 11, 64-bit.
- An account that can approve an administrator prompt.
- Claude Code, for the connection step.

## Install

1. **Check the download, then extract it.** On the release page, GitHub shows a SHA-256 hash beside each file of the
   release. In PowerShell, run this command from the folder where you saved the zip:

   ```
   Get-FileHash -Algorithm SHA256 .\identity-boundary-broker-<version>-win-x64.zip
   ```

   The hash that the command prints must match the one on the page. PowerShell prints the hash in capital letters.
   Compare the letters and ignore their case. If the two hashes differ, delete the file and download it again. Then extract
   the zip. The `SHA256SUMS` file inside it lists every file of the release, for your own checks.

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

## Use the broker's SSH key with GitHub

The release carries one ssh-agent backend, `github-ssh`. On its first start, the service generates an Ed25519 key for
it. The private key never leaves the service. The service signs only for a server that presents GitHub's published
host key.

1. **Print the public key.** The setup prints it at the end of the install. To print it again, run this command in an
   administrator console:

   ```
   & "C:\Program Files\identity-boundary-broker\broker.exe" ssh-key show --backend github-ssh
   ```

   The command prints the public key and its fingerprint. The command runs only in an administrator console, because
   the public key must come from a file that your own programs cannot change.

2. **Add the key on GitHub.** Open **Settings**, then **SSH and GPG keys**, then **New SSH key**, and paste the public
   key. Check that the fingerprint GitHub shows equals the one the command printed.

3. **Point SSH at the broker.** Add these lines to `%USERPROFILE%\.ssh\config`, and create the file if it does not
   exist:

   ```
   Host github.com
     IdentityAgent //./pipe/identity-boundary-broker/github-ssh
   ```

4. **Make git use the OpenSSH client built into Windows.** Git for Windows ships its own SSH client, which does not use the
   broker's pipe. Windows 11 installs the OpenSSH client by default. If `C:\Windows\System32\OpenSSH\ssh.exe` does not
   exist, open **Settings**, then **System**, then **Optional features**, and add **OpenSSH Client**. Then, in an
   ordinary console, run:

   ```
   git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe
   ```

5. **Check the connection** in an ordinary console:

   ```
   C:\Windows\System32\OpenSSH\ssh.exe -T git@github.com
   ```

   GitHub answers with a greeting that includes your user name.

To replace the key, run this command in an administrator console:

```
& "C:\Program Files\identity-boundary-broker\broker.exe" ssh-key regenerate --backend github-ssh --key GITHUB_SSH_KEY
```

Then print the new public key as in step 1, add it on GitHub, and delete the old key there.

## Add an MCP server that takes an API key

A release can carry MCP servers that need an API key. These servers form the reviewed list, and their code was reviewed
for that release. The releases published on GitHub carry no reviewed list yet. For now, add your servers as described in
the next section, "Add an MCP server outside the reviewed list".

When a release carries a reviewed list, the setup prompts you about each server at the end of the install. You can also
add one later.

1. In an administrator console, go to the extracted release folder and list what the release carries:

   ```
   .\ibb-setup.exe --add
   ```

2. Add one by its name:

   ```
   .\ibb-setup.exe --add <name>
   ```

   The setup checks the server's files against the hashes inside its own image, as the install does. Then it prompts for
   the key. Paste or type it and press Enter. The key does not appear on the screen. The setup also refuses to read the
   key from a pipe or a file.

3. If you pasted the key, clear the clipboard afterwards. Windows keeps a history of what you copied, and Windows key + V
   shows that history. Any program you run can read the clipboard while the key is there.

4. At the end, the setup prints one `claude mcp add` line for the server. Run it in an ordinary console, as in the
   section above.

The setup writes the key into a folder that only administrators and the service can open. The service encrypts the key
there and removes the plain copy before the setup ends. The setup keeps no copy of its own.

## Add an MCP server outside the reviewed list

Nobody reviewed the code of a server outside the reviewed list. So the broker runs it inside a Windows AppContainer of
its own, which has less privilege. Adding one takes two steps. First you prepare the server under your own account. Then
an administrator adds it.

1. **Prepare it in an ordinary console, not the administrator one.** The setup refuses to prepare from an elevated
   console. The command takes three values:
   - the server;
   - a backend name for it, after `--backend`;
   - the environment variable that the server reads its key from, after `--key-var`.

   ```
   .\ibb-setup.exe --prepare npm:<name>@<exact version> --backend <backend> --key-var <VARIABLE>
   .\ibb-setup.exe --prepare pypi:<name>==<exact version> --backend <backend> --key-var <VARIABLE>
   .\ibb-setup.exe --prepare C:\full\path\to\server.mcpb --backend <backend> --key-var <VARIABLE>
   ```

   The version must be exact. The prepare step refuses a range or a tag. When an npm package declares several
   programs, or a PyPI package declares several console scripts, add `--entry <name>` to choose one. The prepare step
   fetches the server and its dependencies from `https://registry.npmjs.org/` or `https://pypi.org/simple`, or reads
   the bundle you named. None of the server's code runs during the prepare step. At the end, the prepare step prints the
   package folder and the package's SHA-256.

2. **Add it in an administrator console.** Paste the line that the prepare step printed:

   ```
   .\ibb-setup.exe --add-unreviewed "<package folder>" --manifest-sha256 <digest>
   ```

   The setup copies the package into an admin-only folder and checks every file against the digest you pasted. If any
   file changed after the prepare step, the setup refuses the whole package. Then the setup prompts for the key, as
   `--add` does, and prints the `claude mcp add` line.

The digest you paste guarantees that the administrator adds exactly the files that the prepare step checked.

### What the prepare step refuses

- An npm package or dependency that declares an install script. Installing it would mean running that script's code.
- An npm optional dependency. These are usually per-platform native builds, which this version does not install.
- A PyPI package or dependency that has no wheel. Building a source distribution runs its code.
- Any link, and any file name Windows treats specially, in the tree the prepare step builds.
- In a bundle (an `.mcpb` file):
  - a stored name with `..`, an absolute path, a drive, a `:`, a `\`, a device name such as `CON` or `NUL`, or two names
    that differ only by case;
  - a link or an encrypted entry;
  - a `uv` server, because it bundles no dependencies and would have to be resolved;
  - any template in `mcp_config` other than `${__dirname}`, such as `${user_config.*}` or `${HOME}`;
  - any environment entry other than the key variable. A python server may also set `PYTHONPATH` to folders of the
    bundle;
  - for node and python, anything before the script in `args`, such as a runtime option;
  - for python, a compiled module built for a different Python version than the release's.

A node or python bundle runs on the release's own Node or Python, never on one from your PATH. A `binary` bundle runs
its own executable. Tests cover how the prepare step turns a `binary` bundle's manifest into the server's
configuration. No binary MCP server has yet gone the whole way, from the prepare step to a live session. For a python server, each `PYTHONPATH`
folder is also treated as a site directory, so the `.pth` files in it run. A folder filled by `pip install --target`
needs this behaviour, because pywin32 adds its own folders to the import path through a `.pth` file. The prepare step removes a signature that `mcpb sign`
appended, and it does not verify that signature. The digest you paste protects the package, not the signer.

### What the AppContainer gives, and what it does not

- The server runs with less privilege than your account. It cannot read your files or the broker's other secrets.
- The server can read its own folder and cannot write to it. So it cannot plant a link there after the prepare step
  checked the tree.
- The runtime's options come only from the configuration that the prepare step writes. A `package.json` or a bundle
  cannot add one.
- The server holds its own key and has network access. It can send its key, and anything Claude Code sends it, to any
  host.
- If another program running as you plants code during the prepare step, that code becomes part of the package the
  administrator adds. It runs inside the AppContainer, so it reaches only what the server reaches.
- A server does not run if it needs any of these:
  - an install script;
  - a callback on a local port;
  - a folder it can write to.
- The servers that run in an AppContainer share the global atom table of the service's window station. One of these
  servers can read and add the atom names that another one registers.
- Preparing a PyPI package does not give byte-for-byte reproducible results, because pip writes the build folder's path
  into its launchers. Preparing the same version twice gives two different digests. Preparing an npm package or a
  bundle gives the same digest every time.

## Give a stored value to a program that must hold it

Some programs need the value itself, for example a command-line tool that reads a token from its environment. For
them the broker keeps the value in its store and hands it to one program at a time. A conf of `kind = handout` holds
the name of the stored value and the name of the one variable the program receives it in:

```
kind = handout
secret = EXAMPLE_TOKEN
env = EXAMPLE_TOKEN
armed = yes
arm-ceiling-minutes = 15
```

The caller starts the program through `handout.exe`:

```
handout.exe --name <conf name> -- <program> [<arg>...]
```

- `handout.exe` checks that the broker's service owns the pipe before it sends anything. It then starts the program
  with the variable added to its environment, and exits with the program's exit code.
- `handout.exe` never prints the value and never writes it to a file. It exits with code 2 when it or the broker
  refuses, and the program is not started.
- With `armed = yes`, the value is handed out only while an administrator keeps an arm open with
  `broker arm --handout <conf name> --minutes <m>`. The arm closes by itself after its minutes, which never exceed
  `arm-ceiling-minutes`.
- A hand-out's `secret` cannot be a value that another backend uses. The service refuses to load a hand-out whose `secret`
  is an MCP backend's secret or an `ssh-agent` backend's key, because those values are built never to leave the service.
- The service writes the requests to `logs\handout-<month>.log` in its state folder, a new file each month. Each line
  holds the time, the conf name, the client's process, the process that started it and its image, the program the
  client reported it would start, the arm's nonce, and the outcome. The value is never in it.
- A request that reaches the value gets a `requested` line before the value is sent. If that line cannot be written,
  the request is refused and nothing is sent. Every request then gets a line with `served` or the reason for the refusal.
- `served` means the service sent the value to `handout.exe`. It does not mean the program started. `handout.exe` can
  still refuse to start the program after it has the value, for example when an argument for a `.cmd` or `.bat` file
  holds a line feed. In that case it exits with code 2 and drops the value, and the log keeps the `served` line.
- A client has 5 seconds to send its whole request. A slower client is refused.

Any process of the same user can read a running program's environment. So a value handed out this way is protected from
other users, and it is protected while no program holds it. It is not protected from the user's other processes while
the program runs.

### Give a stored value to a Windows service

A service that runs under its own virtual account can read a value that the user's processes never reach. Its conf holds
the name of the service instead of the name of a variable:

```
kind = handout
secret = EXAMPLE_BOT_TOKEN
service = example-bot-service
```

The service starts `handout.exe` as a child, with no shell, and reads the child's standard output into memory:

```
handout.exe --name <conf name> --stdout
```

- The pipe of such a conf grants access to `NT SERVICE\<service>` alone. The client user and SYSTEM get no entry in its
  DACL, and the broker also compares the client's user to that account before it reads the request.
- The service's SID is derived from its name the way Windows derives it, so the conf loads before the service exists.
- `handout.exe` checks that the broker's service owns the pipe before it sends anything, as in program mode. It writes
  the value once to its standard output, with no newline, and exits with code 0. It exits with code 2 and writes
  nothing to standard output when it or the broker refuses, and when its standard output is a console.
- A conf sets `env` or `service`, never both. A `service` conf takes no `armed` window, because a service restarts
  unattended. Each mode of `handout.exe` refuses the other kind of conf.
- The log line of a request reports `<stdout>` as the program.
- The service's name is lowercase letters, digits and dashes, starts with a letter, and is at most 64 characters.

The value then lives in the memory of a process that runs as the service's account, which is another identity than the
user's. An unelevated process of the user is not granted access to read that process's memory or environment. An
administrator still is, as with every service.

## Uninstall

In an administrator console, run this command from the extracted release folder:

```
.\ibb-setup.exe --uninstall
```

Type `yes` to confirm. The uninstall deletes the service, the install folder and the state folder, including the
secrets. Before you uninstall, go to each provider and revoke the grants the broker held there, such as an OAuth app's
access, a deploy key, or the SSH key you added on GitHub. Deleting the local copy does not revoke them.

Windows can keep the service's profile folder in use until the next restart. In that case, the uninstall shows that the
folder is still in use. After a restart, run the same command again to delete the profile folder.

## Not built yet

- The broker serves Google Workspace, but a release does not yet carry the OAuth client that lets you sign in with your
  own account.
- The setup does not yet add a `kind = handout` conf. A conf of that kind is added with `broker backend add` from an install source.
- The setup does not yet update or remove a server you added. A new version of a server outside the reviewed list
  cannot be added over the old one.
