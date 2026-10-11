"""Registry startup includes every category sharing a platform."""
import os
import subprocess
import sys
from pathlib import Path


def test_registry_loads_all_categories_on_shared_platforms(tmp_path):
    root = Path(__file__).resolve().parents[2]
    program = """
from ansible_collections.converg.verify.plugins.plugin_utils import bindings

for platform in ('cisco.ios.ios', 'arista.eos.eos'):
    for category in ('bgp', 'lag'):
        binding = bindings.get(category, platform)
        assert binding is not None, (category, platform)
        for declaration in binding.reads:
            if not declaration.parameters:
                assert bindings.read_for(platform, declaration.read_id, declaration.cell) is not None
"""
    process = subprocess.run(
        [sys.executable, '-B', '-X', f'pycache_prefix={tmp_path / "bytecode"}', '-c', program],
        cwd=root, env={**os.environ, 'PYTHONPATH': str(root / '.collections')},
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert process.returncode == 0, process.stdout + process.stderr
