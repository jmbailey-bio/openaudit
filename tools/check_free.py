"""Inspect both distributions without executing or extracting archive entries."""
from __future__ import annotations

import hashlib
import stat
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "openaudit_cli-1.0.0"
MODULES = {f"openaudit/{name}.py" for name in (
    "__init__ __main__ _issuer baseline cli evidence exceptions licensing "
    "rules/__init__ rules/core sarif scanner util"
).split()}
INFO = BASE + ".dist-info/"
WHEEL = MODULES | {INFO + name for name in (
    "METADATA WHEEL entry_points.txt top_level.txt RECORD licenses/LICENSE licenses/NOTICE.md"
).split()}
EGG = "src/openaudit_cli.egg-info/"
TOP = {"LICENSE", "NOTICE.md", "pyproject.toml", "setup.py", "MANIFEST.in", "README.md"}
SOURCE = {"src/" + name for name in MODULES} | TOP | {"PKG-INFO", "setup.cfg"} | {
    EGG + name for name in (
        "PKG-INFO SOURCES.txt dependency_links.txt entry_points.txt requires.txt top_level.txt"
    ).split()
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def member(name, data, seen, allowed, *, root):
    require(name in allowed and name not in seen, "unexpected or duplicate archive entry")
    require(b"PRIVATE KEY-----" not in data and b"/Users/" not in data, "nonpublic material")
    seen.add(name)
    reference = name.removeprefix("src/")
    if reference in MODULES:
        require(data == (root / "src" / reference).read_bytes(), "source mismatch")
    if name in TOP:
        require(data == (root / name).read_bytes(), "top-level file mismatch")
    if name.startswith(INFO + "licenses/"):
        require(data == (root / Path(name).name).read_bytes(), "license mismatch")
    if name in {"PKG-INFO", INFO + "METADATA"}:
        for line in (b"Name: openaudit-cli", b"Version: 1.0.0", b"License-Expression: Apache-2.0"):
            require(line in data.splitlines(), "wrong project identity")


def verify(root=ROOT):
    folder = root / "dist"
    wheel = folder / (BASE + "-py3-none-any.whl")
    source = folder / (BASE + ".tar.gz")
    require(set(folder.iterdir()) == {wheel, source} and not folder.is_symlink(), "bad dist")
    for path in (wheel, source):
        require(not path.is_symlink() and path.is_file(), "bad object")
    seen = set()
    with zipfile.ZipFile(wheel) as z:
        for m in z.infolist():
            require(not stat.S_ISLNK(m.external_attr >> 16), "wheel link")
            member(m.filename, z.read(m), seen, WHEEL, root=root)
    require(seen == WHEEL, "incomplete wheel")
    seen.clear()
    allowed_dirs = {BASE, BASE + "/src", BASE + "/src/openaudit", BASE + "/src/openaudit/rules",
                    BASE + "/src/openaudit_cli.egg-info"}
    with tarfile.open(source, "r:gz") as tar:
        for m in tar:
            if m.isdir() and m.name in allowed_dirs:
                continue
            require(m.isfile() and m.name.startswith(BASE + "/"), "unexpected tar member")
            member(m.name[len(BASE)+1:], tar.extractfile(m).read(), seen, SOURCE, root=root)
    require(seen == SOURCE, "incomplete source package")
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (source, wheel)}


if __name__ == "__main__":
    for name, digest in verify().items():
        print(digest, name)
