#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate the reviewed registry manifest, or check that it is fresh."""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COLLECTIONS = ROOT / ".collections"
LINK = COLLECTIONS / "ansible_collections/converg/verify"
LINK.parent.mkdir(parents=True, exist_ok=True)
if not LINK.exists():
    LINK.symlink_to(ROOT, target_is_directory=True)
if LINK.resolve() != ROOT:
    raise SystemExit("collection_path_mismatch")
sys.path.insert(0, str(COLLECTIONS))

from ansible_collections.converg.verify.plugins.plugin_utils.kit.ast_gate import DeclarationError
from ansible_collections.converg.verify.plugins.plugin_utils.kit.manifest_build import (
    ManifestError,
    build,
)
from ansible_collections.converg.verify.plugins.plugin_utils.kit.registration import check_owners


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--output", type=Path, help="generate or check a copy of the manifest")
    args = parser.parse_args(argv)
    try:
        changed = build(ROOT / "plugins/plugin_utils", output=args.output, check=args.check)
        # Copies never cause an unchecked runtime manifest to be imported.
        if args.output is not None:
            build(ROOT / "plugins/plugin_utils", check=True)
        from ansible_collections.converg.verify.plugins.plugin_utils import manifest

        check_owners(manifest.category_modules(), manifest.binding_modules(), manifest.platform_modules())
    except (DeclarationError, ManifestError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except (ImportError, AttributeError, TypeError, ValueError):
        print("manifest_import_failed", file=sys.stderr)
        return 1
    print("manifest written" if changed else "manifest matches")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
