# The checks `ibb-setup --prepare` runs on what npm and pip resolved, before either builds a tree, and the reading of a
# server's entry point after. It runs in the release's own Python as `python.exe -I -B -c <this text> <mode> ...`, so no
# file of it sits in a folder another process could rewrite. Each mode prints its answer on standard output and exits
# 0, or prints `refused: <reason>` on standard error and exits 1. It imports the standard library only and runs no
# code of the server it reads.
import configparser, json, re, sys

PLAIN_BAD = set('<>:"/\\|?*')
DEVICES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}


def refuse(reason):
    sys.stderr.write("refused: " + reason + "\n")
    sys.exit(1)


def plain(c):
    # A port of install.rs `is_plain_component`; keep the two equal.
    if not c or len(c) > 255 or c in (".", "..") or c.endswith(".") or c.endswith(" "):
        return False
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F or ch in PLAIN_BAD for ch in c):
        return False
    stem = c.split(".")[0].rstrip().upper()
    if stem in DEVICES:
        return False
    return not ((stem.startswith("COM") or stem.startswith("LPT")) and len(stem) == 4 and stem[3].isdigit())


def load_json(path):
    with open(path, "rb") as f:
        raw = f.read()
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    except (UnicodeDecodeError, ValueError) as e:
        refuse(f"{path} is not one JSON document ({e})")


def no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            refuse(f"a JSON object names `{k}` twice")
        out[k] = v
    return out


def npm_lock(lock_path, name, version):
    # The rules of release/NpmClosure.ps1 `Get-NpmLockPackages`, plus: the root depends on exactly the one server.
    lock = load_json(lock_path)
    if lock.get("lockfileVersion") != 3:
        refuse(f"the lock is version {lock.get('lockfileVersion')!r}, 3 is expected")
    packages = lock.get("packages")
    if not isinstance(packages, dict):
        refuse("the lock has no packages object")
    root = packages.get("")
    if not isinstance(root, dict) or root.get("dependencies") != {name: version}:
        refuse(f"the lock's root does not depend on exactly {name}@{version}")
    count = 0
    for key, e in packages.items():
        if key == "":
            continue
        if not isinstance(e, dict):
            refuse(f"{key}: not an object")
        if e.get("link"):
            refuse(f"{key}: is a link; only registry packages are accepted")
        if e.get("hasInstallScript"):
            refuse(f"{key}: declares an install script, and a server whose tree runs code at install is not prepared")
        for flag in ("dev", "optional", "devOptional", "inBundle"):
            if e.get(flag):
                refuse(f"{key}: is {flag}; this cut prepares only plain registry dependencies")
        resolved = e.get("resolved")
        if not isinstance(resolved, str) or not resolved.startswith("https://registry.npmjs.org/") or not resolved.endswith(".tgz"):
            refuse(f"{key}: resolved {resolved!r} is not a tarball of https://registry.npmjs.org/")
        integrity = e.get("integrity")
        if not isinstance(integrity, str) or not re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", integrity):
            refuse(f"{key}: integrity {integrity!r} is not one sha512")
        parts = key.split("/")
        i = 0
        while i < len(parts):
            if parts[i] != "node_modules" or i + 1 >= len(parts):
                refuse(f"{key}: is not a chain of node_modules/<name> folders")
            i += 1
            if parts[i].startswith("@"):
                if not plain(parts[i]) or i + 1 >= len(parts):
                    refuse(f"{key}: has a scope with no name after it")
                i += 1
            if not plain(parts[i]):
                refuse(f"{key}: `{parts[i]}` is not a plain name")
            i += 1
        count += 1
    server = packages.get("node_modules/" + name)
    if not isinstance(server, dict) or server.get("version") != version:
        refuse(f"the lock does not hold {name} at {version} at the top of node_modules")
    print(f"packages {count}")


def relative_plain(rel, what):
    rel = rel.replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    parts = rel.split("/")
    if rel.startswith("/") or not all(plain(p) for p in parts):
        refuse(f"{what} `{rel}` is not a relative path of plain names")
    return "\\".join(parts)


def stored(root, rel, folder=False):
    # True when every component of `rel` (plain names joined by `\`) is a name its parent folder LISTS, spelled exactly,
    # and the last one is a folder or a file as asked. Asking the filesystem whether the path resolves is not enough:
    # Windows resolves an 8.3 short name (`SERVER~1.JS`) and any change of case, so a conf could name a file the bundle
    # never stored, and the copy under Program Files may resolve it to another file or to none.
    import os
    cur = root
    for part in rel.split("\\"):
        try:
            if part not in os.listdir(cur):
                return False
        except OSError:
            return False
        cur = os.path.join(cur, part)
    return os.path.isdir(cur) if folder else os.path.isfile(cur)


def npm_bin(app, name, entry):
    meta = load_json(app + "\\node_modules\\" + name.replace("/", "\\") + "\\package.json")
    if meta.get("name") != name:
        refuse(f"node_modules/{name}/package.json names {meta.get('name')!r}")
    bins = meta.get("bin")
    if isinstance(bins, str):
        bins = {name.split("/")[-1]: bins}
    if not isinstance(bins, dict) or not bins or not all(isinstance(v, str) for v in bins.values()):
        refuse(f"{name} declares no program to run (its package.json has no bin)")
    if entry:
        if entry not in bins:
            refuse(f"{name} has no bin named {entry}; it has {', '.join(sorted(bins))}")
        chosen = bins[entry]
    elif len(bins) == 1:
        chosen = next(iter(bins.values()))
    else:
        refuse(f"{name} has several bins ({', '.join(sorted(bins))}); name one with --entry")
    rel = relative_plain(chosen, "the bin")
    if not stored(app + "\\node_modules\\" + name.replace("/", "\\"), rel):
        refuse(f"the bin {rel} is not a file of {name}, spelled as stored")
    print("bin " + rel)


def normalise(n):
    return re.sub(r"[-_.]+", "-", n).lower()


def pip_lock(report_path, name, version, out_lock):
    report = load_json(report_path)
    items = report.get("install")
    if not isinstance(items, list) or not items:
        refuse("the report installs nothing")
    lines, requested = [], 0
    for it in items:
        meta = it.get("metadata") or {}
        n, v = meta.get("name"), meta.get("version")
        info = it.get("download_info") or {}
        url = info.get("url")
        sha = ((info.get("archive_info") or {}).get("hashes") or {}).get("sha256")
        if not isinstance(n, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", n) or not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9.!+-]+", v):
            refuse(f"a report item has no plain name and version ({n!r} {v!r})")
        if not isinstance(url, str) or not url.startswith("https://files.pythonhosted.org/") or not url.endswith(".whl"):
            refuse(f"{n}=={v}: {url!r} is not a wheel from https://files.pythonhosted.org/")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            refuse(f"{n}=={v}: the report carries no sha256 for it")
        if it.get("requested"):
            requested += 1
            if normalise(n) != normalise(name) or v != version:
                refuse(f"the report's requested item is {n}=={v}, not {name}=={version}")
        lines.append(f"{n}=={v} --hash=sha256:{sha}\n")
    if requested != 1:
        refuse(f"the report requests {requested} items, not one")
    with open(out_lock, "x", encoding="utf-8", newline="\n") as f:
        f.writelines(lines)
    print(f"packages {len(lines)}")


def pip_entry(site, name, entry):
    import os
    want = normalise(name)
    infos = [d for d in os.listdir(site) if d.endswith(".dist-info") and normalise(d[:-len(".dist-info")].rsplit("-", 1)[0]) == want]
    if len(infos) != 1:
        refuse(f"site-packages holds {len(infos)} dist-info folders for {name}")
    path = os.path.join(site, infos[0], "entry_points.txt")
    if not os.path.isfile(path):
        refuse(f"{name} declares no console script (no entry_points.txt)")
    cp = configparser.ConfigParser(delimiters=("=",), interpolation=None, strict=True)
    cp.optionxform = str
    try:
        cp.read(path, encoding="utf-8")
    except configparser.Error as e:
        refuse(f"{name}'s entry_points.txt does not parse ({e})")
    scripts = dict(cp["console_scripts"]) if cp.has_section("console_scripts") else {}
    if not scripts:
        refuse(f"{name} declares no console script")
    if entry:
        if entry not in scripts:
            refuse(f"{name} has no console script named {entry}; it has {', '.join(sorted(scripts))}")
        target = scripts[entry]
    elif len(scripts) == 1:
        target = next(iter(scripts.values()))
    else:
        refuse(f"{name} has several console scripts ({', '.join(sorted(scripts))}); name one with --entry")
    m = re.fullmatch(r"\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*:\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*", target)
    if not m:
        refuse(f"the console script {target!r} is not module:function")
    print("module " + m.group(1))
    print("attr " + m.group(2))


# An MCP Bundle (`.mcpb`, https://github.com/modelcontextprotocol/mcpb): a zip holding `manifest.json`, the server and
# its dependencies. `mcpb sign` appends a block after the zip, `MCPB_SIG_V1`, a 4-byte little-endian length, the
# signature, `MCPB_SIG_END`. The block is cut off and NOT verified: the lock is the package digest the administrator
# pastes, never the bundle's signer.
MCPB_TOTAL_BYTES = 1 << 30
MCPB_ENTRIES = 200_000
S_IFMT, S_IFREG, S_IFDIR = 0o170000, 0o100000, 0o040000
DOS_REPARSE_POINT = 0x400


def mcpb_zip_bytes(raw):
    end, start = b"MCPB_SIG_END", b"MCPB_SIG_V1"
    if not raw.endswith(end):
        return raw
    at = raw.rfind(start, 0, len(raw) - len(end))
    if at < 0:
        refuse("the bundle ends with MCPB_SIG_END and holds no MCPB_SIG_V1")
    body = raw[at + len(start):len(raw) - len(end)]
    if len(body) < 4 or int.from_bytes(body[:4], "little") != len(body) - 4:
        refuse("the bundle's signature block does not have the length it declares")
    return raw[:at]


def mcpb_unzip(bundle, out):
    # Every entry is judged before anything is written: plain names only, no link, no `..`, no absolute path, no
    # stream (`:`), no device name, no two names that differ only by case, and a ceiling on entries and bytes.
    import io, os, zipfile
    if os.listdir(out):
        refuse(f"{out} is not empty")
    with open(bundle, "rb") as f:
        raw = mcpb_zip_bytes(f.read())
    try:
        z = zipfile.ZipFile(io.BytesIO(raw))
        infos = z.infolist()
    except (zipfile.BadZipFile, ValueError) as e:
        refuse(f"the bundle is not a zip ({e})")
    if len(infos) > MCPB_ENTRIES:
        refuse(f"the bundle holds {len(infos)} entries, more than {MCPB_ENTRIES}")
    seen, dirs, files, file_names = {}, set(), [], set()
    for info in infos:
        name = info.filename
        # zipfile turns a `\` in a stored name into `/` and cuts the name at a NUL; the raw name is judged instead.
        if info.orig_filename != name:
            refuse(f"`{info.orig_filename!r}` is stored with a `\\` or a NUL; a bundle names entries with `/` only")
        if info.flag_bits & 0x1:
            refuse(f"`{name}` is encrypted")
        mode = info.external_attr >> 16
        if info.create_system == 3 and (mode & S_IFMT) not in (0, S_IFREG, S_IFDIR):
            refuse(f"`{name}` is a link or a special file")
        if info.external_attr & DOS_REPARSE_POINT:
            refuse(f"`{name}` is a reparse point")
        is_dir = name.endswith("/")
        rel = name[:-1] if is_dir else name
        if rel.startswith("/") or not rel:
            refuse(f"`{name}` is an absolute path or has no name")
        parts = rel.split("/")
        for p in parts:
            if not plain(p):
                refuse(f"`{name}`: `{p}` is not a plain name (no `..`, `:`, `\\`, device name or control character)")
        for i in range(1, len(parts) + 1):
            prefix = "/".join(parts[:i])
            folded = prefix.lower()
            if seen.setdefault(folded, prefix) != prefix:
                refuse(f"`{seen[folded]}` and `{prefix}` differ only by case")
            if i < len(parts) or is_dir:
                dirs.add(folded)
        if not is_dir:
            if rel.lower() in file_names:
                refuse(f"`{name}` appears twice")
            file_names.add(rel.lower())
            files.append((rel, info))
    for rel, _ in files:
        if rel.lower() in dirs:
            refuse(f"`{rel}` is both a file and a folder")
    if "manifest.json" not in {rel for rel, _ in files}:
        refuse("the bundle has no manifest.json at its root")
    total = 0
    for rel, info in files:
        path = os.path.join(out, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with z.open(info) as src, open(path, "xb") as dst:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > MCPB_TOTAL_BYTES:
                    refuse(f"the bundle unpacks to more than {MCPB_TOTAL_BYTES} bytes")
                dst.write(chunk)
    for d in dirs:
        os.makedirs(os.path.join(out, *seen[d].split("/")), exist_ok=True)
    print(f"files {len(files)}")


TEMPLATE = re.compile(r"\$\{[^}]*\}")
DIRNAME = "${__dirname}"


def mcpb_text(v, what):
    # One line of plain text with no template other than ${__dirname}; it goes into the conf as one line.
    if not isinstance(v, str) or not v or v != v.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in v):
        refuse(f"{what} {v!r} is not one line of text without surrounding spaces")
    for t in TEMPLATE.findall(v):
        if t != DIRNAME:
            refuse(f"{what} {v!r} uses {t}; a prepared server takes only ${{__dirname}}")
    if "${" in TEMPLATE.sub("", v):
        refuse(f"{what} {v!r} holds an unclosed template")
    return v


def mcpb_rel(v, root, what, folder=False):
    import os
    if not v.startswith(DIRNAME + "/") and not v.startswith(DIRNAME + "\\"):
        refuse(f"{what} {v!r} is not ${{__dirname}}/<path>")
    rel = relative_plain(v[len(DIRNAME) + 1:], what)
    if not stored(root, rel, folder):
        refuse(f"{what} {v!r} names no {'folder' if folder else 'file'} the bundle stored under that exact name")
    return rel


def mcpb_manifest(root, key_var):
    import importlib.machinery, os
    m = load_json(os.path.join(root, "manifest.json"))
    for field in ("manifest_version", "name", "version"):
        if not isinstance(m.get(field), str) or not m[field]:
            refuse(f"manifest.json has no {field}")
    server = m.get("server")
    if not isinstance(server, dict):
        refuse("manifest.json has no server")
    kind = server.get("type")
    if kind == "uv":
        refuse("a uv server bundles no dependencies, so it cannot be prepared without resolving; this cut refuses it")
    if kind not in ("node", "python", "binary"):
        refuse(f"server.type {kind!r} is not node, python or binary")
    entry = server.get("entry_point")
    if not isinstance(entry, str):
        refuse("server has no entry_point")
    entry = relative_plain(entry, "server.entry_point")
    if not stored(root, entry) and not (kind == "binary" and stored(root, entry + ".exe")):
        refuse(f"server.entry_point {entry} is not a file the bundle stored under that exact name")
    cfg = server.get("mcp_config")
    if not isinstance(cfg, dict):
        refuse("server has no mcp_config")
    for k in cfg:
        if k not in ("command", "args", "env", "platform_overrides"):
            refuse(f"mcp_config.{k} is not a field this cut understands")
    over = cfg.get("platform_overrides", {})
    if not isinstance(over, dict):
        refuse("mcp_config.platform_overrides is not an object")
    win = over.get("win32", {})
    if not isinstance(win, dict) or any(k not in ("command", "args", "env") for k in win):
        refuse("platform_overrides.win32 holds a field other than command, args and env")
    command = win.get("command", cfg.get("command"))
    args = win.get("args", cfg.get("args", []))
    env = win.get("env", cfg.get("env", {}))
    if not isinstance(args, list) or not isinstance(env, dict):
        refuse("mcp_config.args is not a list or mcp_config.env is not an object")
    command = mcpb_text(command, "mcp_config.command")
    args = [mcpb_text(a, "an argument") for a in args]

    # The environment: the one key variable becomes the stored secret, whatever its value names; a python server's
    # PYTHONPATH becomes folders the conf puts on sys.path. Anything else could reach the runtime (NODE_OPTIONS,
    # PYTHONSTARTUP...), so it refuses.
    paths = []
    if key_var not in env:
        refuse(f"mcp_config.env does not set {key_var}; give --key-var the variable it sets ({', '.join(sorted(env)) or 'none'})")
    for k, v in env.items():
        if k == key_var:
            continue
        if kind == "python" and k == "PYTHONPATH" and isinstance(v, str):
            for part in v.split(";"):
                paths.append(mcpb_rel(mcpb_text(part, "a PYTHONPATH entry"), root, "a PYTHONPATH entry", folder=True))
            continue
        refuse(f"mcp_config.env sets {k}; a prepared server takes only its key ({key_var})")

    if kind == "node":
        if command != "node" or not args or mcpb_rel(args[0], root, "the first argument") != entry:
            refuse(f"a node server runs `node ${{__dirname}}/{entry} ...`; an option before the script is never taken")
        rest = args[1:]
    elif kind == "python":
        if command not in ("python", "python3") or not args or mcpb_rel(args[0], root, "the first argument") != entry:
            refuse(f"a python server runs `python ${{__dirname}}/{entry} ...`; an option before the script is never taken")
        rest = args[1:]
        # A module tagged for a CPython build is loaded only by that build; an untagged `.pyd` is the stable ABI's.
        tagged = re.compile(r"\.cp\d+-[A-Za-z0-9_]+\.pyd$", re.IGNORECASE)
        for dirpath, _, names in os.walk(root):
            for n in names:
                tag = tagged.search(n)
                if tag and tag.group(0).lower() not in importlib.machinery.EXTENSION_SUFFIXES:
                    refuse(f"{n} is built for another Python than the release's ({importlib.machinery.EXTENSION_SUFFIXES[0]})")
    else:
        program = command[len(DIRNAME) + 1:] if command.startswith(DIRNAME + "/") else command
        # The spec's own example names the binary relative to the bundle, with no ${__dirname}; Windows adds `.exe`.
        bare = lambda s: s[:-4] if s.lower().endswith(".exe") else s
        program = relative_plain(program, "mcp_config.command")
        if bare(program) != bare(entry):
            refuse(f"a binary server's command {command!r} is not its entry_point {entry}")
        if not program.lower().endswith(".exe"):
            program += ".exe"
        if not stored(root, program):
            refuse(f"{program} is not a file the bundle stored under that exact name")
        print("program " + program)
        rest = args
    print("type " + kind)
    print("name " + mcpb_text(m["name"], "name"))
    print("version " + mcpb_text(m["version"], "version"))
    print("entry " + entry)
    for p in paths:
        print("path " + p)
    for a in rest:
        print("arg " + a)


MODES = {"npm-lock": (npm_lock, 3), "npm-bin": (npm_bin, 3), "pip-lock": (pip_lock, 4), "pip-entry": (pip_entry, 3),
         "mcpb-unzip": (mcpb_unzip, 2), "mcpb-manifest": (mcpb_manifest, 2)}

if len(sys.argv) < 2 or sys.argv[1] not in MODES or len(sys.argv) - 2 != MODES[sys.argv[1]][1]:
    refuse("usage: <mode> <arguments>; the modes are " + ", ".join(MODES))
MODES[sys.argv[1]][0](*sys.argv[2:])
