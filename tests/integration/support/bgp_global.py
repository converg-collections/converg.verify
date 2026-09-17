# SPDX-License-Identifier: GPL-3.0-or-later
"""Test vendor config module. Report arguments without configuring a device."""

from ansible.module_utils.basic import AnsibleModule


def main():
    module = AnsibleModule(
        argument_spec={
            "config": {"type": "dict", "required": True},
            "state": {"type": "str", "choices": ["merged"], "default": "merged"},
        },
        supports_check_mode=True,
    )
    module.exit_json(changed=True)


if __name__ == "__main__":
    main()
