#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate the reviewed registry manifest, or check that it is fresh."""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from plugins.plugin_utils.kit.ast_gate import DeclarationError
from plugins.plugin_utils.kit.manifest_build import ManifestError, build


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--output", type=Path, help="generate or check a copy of the manifest")
    args = parser.parse_args(argv)
    try:
        changed = build(ROOT / "plugins/plugin_utils", output=args.output, check=args.check)
    except (DeclarationError, ManifestError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print("manifest written" if changed else "manifest matches")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
