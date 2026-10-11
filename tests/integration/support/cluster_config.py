"""Return a recorded configuration result to the real capture callback."""
import json
import os
from pathlib import Path

from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    def run(self, tmp=None, task_vars=None):
        super().run(tmp, task_vars)
        value = json.loads(Path(os.environ['CONVERG_CLUSTER_CONFIG']).read_text())
        return {**value, 'invocation': {'module_args': self._task.args}}
