"""Write the collected node ids, then exact node ids and phase outcomes, for the guard baseline only."""
import json


def pytest_addoption(parser):
    parser.addoption("--guard-baseline-report", required=True)


def pytest_configure(config):
    config.pluginmanager.register(BaselineRecords(config.getoption("--guard-baseline-report")))


class BaselineRecords:
    def __init__(self, filename):
        self.filename = filename
        self.outcomes = {}

    def pytest_collection_finish(self, session):
        with open(self.filename, "a", encoding="utf-8") as stream:
            stream.write(json.dumps({"collected": [item.nodeid for item in session.items]},
                                    ensure_ascii=False) + "\n")

    def pytest_runtest_logreport(self, report):
        phases = self.outcomes.setdefault(report.nodeid, {})
        phases[report.when] = report.outcome
        if report.when == "teardown":
            with open(self.filename, "a", encoding="utf-8") as stream:
                stream.write(json.dumps({"nodeid": report.nodeid, "outcomes": phases}, ensure_ascii=False) + "\n")
            del self.outcomes[report.nodeid]
