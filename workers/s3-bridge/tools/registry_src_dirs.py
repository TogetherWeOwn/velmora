#!/usr/bin/env python3
"""Prints rustc flags that remap registry source directories to `crates.io`.

Reads `cargo metadata --format-version 1` on stdin. A package from a
registry has its manifest at `<registry src dir>/<name>-<version>/Cargo.toml`;
each distinct `<registry src dir>` (for crates.io
`$CARGO_HOME/registry/src/index.crates.io-<hash>`) gets one
` --remap-path-prefix=<dir>=crates.io`, printed on one line for
bundle.sh to append to RUSTFLAGS. The panic locations in the wasm then
name `crates.io/<name>-<version>/src/..` instead of the build host's path.

RUSTFLAGS is split on whitespace, so a directory with whitespace (or an
`=`, which would end the prefix early) is not remapped: it is reported
on stderr and left out. Only the size of the wasm changes in that case.
Workspace and path packages are never remapped (their paths are already
relative to the workspace).
"""

from collections.abc import Callable
from dataclasses import dataclass
import os
from pathlib import Path
import sys

_BOUNDARY_DIR = str(Path(__file__).resolve().parents[3] / ".github/scripts")
if _BOUNDARY_DIR not in sys.path:
    sys.path.insert(0, _BOUNDARY_DIR)

from json_boundary import (
    expect_object,
    load_json_stream,
    require_list,
    require_nullable_str,
    require_str,
)


@dataclass(frozen=True)
class CargoPackage:
    name: str
    version: str
    source: str | None
    manifest_path: str


def parse_cargo_metadata(raw: object) -> list[CargoPackage]:
    obj = expect_object(raw, label="cargo metadata")
    raw_packages = require_list(obj, "packages", label="cargo metadata")
    packages: list[CargoPackage] = []
    for index, item in enumerate(raw_packages):
        label = f"cargo metadata.packages[{index}]"
        pkg = expect_object(item, label=label)
        packages.append(
            CargoPackage(
                name=require_str(pkg, "name", label=label, non_empty=True),
                version=require_str(pkg, "version", label=label, non_empty=True),
                source=require_nullable_str(pkg, "source", label=label),
                manifest_path=require_str(pkg, "manifest_path", label=label, non_empty=True),
            )
        )
    return packages


def registry_src_dirs(metadata: object) -> list[str]:
    dirs: set[str] = set()
    for pkg in parse_cargo_metadata(metadata):
        source = pkg.source or ""
        if not (source.startswith("registry+") or source.startswith("sparse+")):
            continue
        pkg_dir = os.path.dirname(pkg.manifest_path)
        if os.path.basename(pkg_dir) != f"{pkg.name}-{pkg.version}":
            continue
        dirs.add(os.path.dirname(pkg_dir))
    return sorted(dirs)


def flags(dirs: list[str], warn: Callable[[str], None] = lambda msg: None) -> str:
    out: list[str] = []
    for d in dirs:
        if not d or any(c.isspace() for c in d) or "=" in d:
            warn(f"registry_src_dirs: not remapped (whitespace or '='): {d!r}")
            continue
        out.append(f" --remap-path-prefix={d}=crates.io")
    return "".join(out)


def main() -> int:
    metadata = load_json_stream(sys.stdin, label="cargo metadata")
    sys.stdout.write(flags(registry_src_dirs(metadata), lambda m: print(m, file=sys.stderr)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
