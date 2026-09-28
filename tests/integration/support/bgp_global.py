# SPDX-License-Identifier: GPL-3.0-or-later
"""Test vendor config module. Validate with the vendor's own argument spec, configure nothing.

The replay fixture installs this file as each vendor's BGP global module and points the
import below at that vendor's argument spec, so arguments are validated, defaulted and
masked exactly as the real module does.
"""

import json
import os

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.ios.plugins.module_utils.network.ios.argspec.bgp_global.bgp_global import (
    Bgp_globalArgs,
)


def main():
    module = AnsibleModule(
        argument_spec=Bgp_globalArgs.argument_spec,
        mutually_exclusive=[["config", "running_config"]],
        required_if=[
            ["state", "merged", ["config"]],
            ["state", "replaced", ["config"]],
            ["state", "overridden", ["config"]],
            ["state", "rendered", ["config"]],
            ["state", "parsed", ["running_config"]],
        ],
        supports_check_mode=True,
    )
    log = os.environ.get("CONVERG_TEST_MODULE_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"direct_execution": __name__ != "__main__"}) + "\n")
    module.exit_json(changed=True)


if __name__ == "__main__":
    main()
