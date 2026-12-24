#!/usr/bin/env python3
"""Install the acquisition-only DNS and pinned HTTPS firewall allowlist."""

from __future__ import annotations

import json
import os
import subprocess
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tripwire.egress import configure_model_acquisition_egress


def main() -> int:
    if os.geteuid() != 0:
        print("ERROR: model acquisition egress setup must run as guest root", file=sys.stderr)
        return 1
    if subprocess.run(["systemd-detect-virt", "--quiet"], check=False).returncode != 0:
        print("ERROR: no VM/container detected; refusing acquisition firewall changes",
              file=sys.stderr)
        return 1
    try:
        result = configure_model_acquisition_egress(
            reporter=lambda event: print(json.dumps(event, sort_keys=True), flush=True))
    except (OSError, RuntimeError, TypeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: model acquisition egress setup failed: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1
    print(json.dumps({"stage": "complete", **result}, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
