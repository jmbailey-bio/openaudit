"""Only the allowlisted Free scanner can be built from the repository root."""

from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

PUBLIC = {
    "openaudit": {
        "__init__",
        "__main__",
        "_issuer",
        "baseline",
        "cli",
        "evidence",
        "exceptions",
        "licensing",
        "sarif",
        "scanner",
        "util",
    },
    "openaudit.rules": {"__init__", "core"},
}


class PublicBuild(build_py):
    def find_package_modules(self, package, package_dir):
        allowed = PUBLIC[package]
        matches = [
            row for row in super().find_package_modules(package, package_dir) if row[1] in allowed
        ]
        if {row[1] for row in matches} != allowed:
            raise RuntimeError("missing public module")
        return matches

    def run(self):
        expected = {
            Path(*pkg.split("."), mod + ".py") for pkg, modules in PUBLIC.items() for mod in modules
        }
        for p in Path(self.build_lib).rglob("*"):
            if p.is_symlink() or (p.is_file() and p.relative_to(self.build_lib) not in expected):
                raise RuntimeError("unexpected build output. Use a clean directory")
        super().run()


setup(cmdclass={"build_py": PublicBuild})
