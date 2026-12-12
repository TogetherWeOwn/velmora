#!/usr/bin/env python3
"""Fingerprint exactly the two modules Wrangler uploads with --no-bundle."""

import hashlib
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
modules = sorted(root.iterdir())
names = {module.name for module in modules}
if (
    len(modules) != 2
    or "entry.js" not in names
    or not any(re.fullmatch(r"[0-9a-f]{40}-index_bg\.wasm", name) for name in names)
    or any(module.is_symlink() or not module.is_file() for module in modules)
):
    sys.exit("Unexpected S3 release modules")

manifest = hashlib.sha256()
for module in modules:
    with module.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    manifest.update(f"{digest}  {module.name}\n".encode("ascii"))
print(manifest.hexdigest())
