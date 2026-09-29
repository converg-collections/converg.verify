"""Run as a playbook task: try to read the controller process of this playbook.

Walks up from this process to the first ansible-playbook process whose parent is
not one, then tries the two same-user routes into its memory. Writes what
happened as JSON to the path given as the only argument.
"""
import json
import os
import sys


def parent(pid):
    with open(f'/proc/{pid}/stat', encoding='utf-8') as handle:
        return int(handle.read().rsplit(')', 1)[1].split()[1])


def is_playbook(pid):
    with open(f'/proc/{pid}/cmdline', 'rb') as handle:
        return b'ansible-playbook' in handle.read()


def attempt(path):
    """Opening is where the kernel checks access; an open file is access granted."""
    try:
        os.close(os.open(path, os.O_RDONLY))
    except OSError as error:
        return error.errno
    return None


def main(output):
    pid = os.getppid()
    while not is_playbook(pid):
        pid = parent(pid)
    while is_playbook(parent(pid)):
        pid = parent(pid)
    with open('/proc/self/status', encoding='utf-8') as handle:
        effective = next(int(line.split()[1], 16) for line in handle if line.startswith('CapEff:'))
    result = {
        'controller_pid': pid,
        'controller_parent': parent(pid),
        'cap_sys_ptrace': bool(effective & (1 << 19)),
        'environ_errno': attempt(f'/proc/{pid}/environ'),
        'mem_errno': attempt(f'/proc/{pid}/mem'),
    }
    with open(output, 'w', encoding='utf-8') as handle:
        json.dump(result, handle)


if __name__ == '__main__':
    main(sys.argv[1])
