"""Protect the deploy jobs from implicit success() across skipped ancestors."""

import re
import sys
from pathlib import Path

workflow = Path(sys.argv[1] if len(sys.argv) > 1 else ".github/workflows/ci.yml").read_text()

# public-pr-security is intentionally skipped on main pushes. It is an
# ancestor of both protected deploy jobs through the Check aggregate.
for name in ("deploy", "deploy-alerts"):
    job = re.search(rf"^  {name}:\n(.*?)(?=^  [\w-]+:[ \t]*$|\Z)", workflow, re.M | re.S)
    if job is None or not re.search(r"^    if:\s*\$\{\{\s*!cancelled\(\)\s*&&", job[1], re.M):
        sys.exit(f"{name} must explicitly check cancellation before evaluating its prerequisites")
