"""Render the production alerts config without logging deployment values."""

import json
import os
from pathlib import Path
import re
import sys
import tomllib


source = Path("wrangler.toml").read_text()
values = {
    "<zone with email routing>": ("VELMORA_ALERTS_FROM", r"[^\s@<>]+@[^\s@<>]+"),
    "<from wrangler d1 create velmora-alerts>": (
        "VELMORA_ALERTS_STATE_ID", r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
    ),
    "<read Hyperdrive config ID>": ("VELMORA_HYPERDRIVE_READ_ID", r"[0-9a-f]{32}"),
}
for placeholder, (name, pattern) in values.items():
    value = os.environ.get(name, "")
    if not re.fullmatch(pattern, value) or source.count(placeholder) != 1:
        sys.exit(f"invalid or missing production alerts value: {name}")
    marker = f'"alerts@{placeholder}"' if name == "VELMORA_ALERTS_FROM" else f'"{placeholder}"'
    if source.count(marker) != 1:
        sys.exit(f"missing production alerts config marker: {name}")
    source = source.replace(marker, json.dumps(value, ensure_ascii=False))

# Mail ingress is enabled in the production Worker.
source = source.replace('MAIL_ALERTS_ENABLED = "off"', 'MAIL_ALERTS_ENABLED = "on"')
config = tomllib.loads(source)
if (
    config["name"] != "velmora-alerts"
    or [b["binding"] for b in config["d1_databases"]] != ["STATE"]
    or config["hyperdrive"] != [
        {"binding": "CATALOG_PG_R", "id": os.environ["VELMORA_HYPERDRIVE_READ_ID"]}
    ]
    or config["vars"]["MAIL_ALERTS_ENABLED"] != "on"
):
    sys.exit("invalid production alerts bindings or settings")

Path(sys.argv[1]).write_text(source)
