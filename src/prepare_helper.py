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
    print("bin " + relative_plain(chosen, "the bin"))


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


MODES = {"npm-lock": (npm_lock, 3), "npm-bin": (npm_bin, 3), "pip-lock": (pip_lock, 4), "pip-entry": (pip_entry, 3)}

if len(sys.argv) < 2 or sys.argv[1] not in MODES or len(sys.argv) - 2 != MODES[sys.argv[1]][1]:
    refuse("usage: <mode> <arguments>; the modes are " + ", ".join(MODES))
MODES[sys.argv[1]][0](*sys.argv[2:])
