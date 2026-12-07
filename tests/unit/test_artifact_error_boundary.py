"""Every malformed artifact body fails as ArtifactError, never as a raw Python error."""
import json
import time
from copy import deepcopy

import pytest
from ansible.errors import AnsibleError
from ansible_collections.converg.verify.plugins.plugin_utils import artifact, deciding, spool
from test_bgp_graceful_timer import CLEAR, callback, ios_commands, ios_plan  # noqa: F401
from test_bgp_replaced import observe
from test_bgp_review19_semantics import body
from test_deciding import action, decided_run, enforce_action

# Each field is replaced by each of these values in turn.
VALUES = (None, 0, "x", [], {}, True)
DEPTH = 6
# Only the first entries of a list are walked; the later ones repeat their shape.
LIST_ENTRIES = 3


def passing_body(capture_callback):
    plan = ios_plan(capture_callback, CLEAR)
    sealed, fragments, _ = observe(plan, ios_commands("no_timer"))
    decision = deciding.reconcile(sealed, fragments)
    document = body(sealed, fragments)
    assert decision.status == "PASS", decision.summary
    assert artifact.recomputed_result(decision, deepcopy(document))["status"] == "PASS"
    return decision, document


def paths(node, prefix=()):
    """Every path to a field of the body, at most DEPTH steps deep."""
    if prefix:
        yield prefix
    if len(prefix) == DEPTH:
        return
    if isinstance(node, dict):
        for key, child in node.items():
            yield from paths(child, prefix + (key,))
    elif isinstance(node, list):
        for index, child in enumerate(node[:LIST_ENTRIES]):
            yield from paths(child, prefix + (index,))


def changed(document, path, value):
    result = document.copy()
    node = result
    for step in path[:-1]:
        node[step] = node[step].copy()
        node = node[step]
    node[path[-1]] = value
    return result


def test_each_malformed_field_is_an_artifact_error_or_accepted(callback):  # noqa: F811
    decision, document = passing_body(callback)
    original = deepcopy(document)
    started = time.monotonic()
    raw = []
    count = 0
    for path in paths(document):
        for value in VALUES:
            count += 1
            try:
                artifact.recomputed_result(decision, changed(document, path, value))
            except artifact.ArtifactError:
                continue
            except Exception as error:  # noqa: BLE001 - the test names every escape
                raw.append((path, repr(value), type(error).__name__))
    assert document == original
    assert count > 1_000
    assert raw == []
    assert time.monotonic() - started < 30


def test_an_obligation_cell_of_none_is_an_artifact_error(callback):  # noqa: F811
    decision, document = passing_body(callback)
    document["obligations"][0]["cell"] = None
    with pytest.raises(artifact.ArtifactError, match=r"body\.obligations\[0\]\.cell"):
        artifact.recomputed_result(decision, document)


def test_intents_relabelled_as_eos_in_a_readless_body_are_an_artifact_error(callback):  # noqa: F811
    decision, document = passing_body(callback)
    for intent in document["intent"]:
        intent["platform"] = "arista.eos.eos"
    document["reads"], document["observations"] = [], []
    for obligation in document["obligations"]:
        obligation["reads"] = []
        obligation["expected"].pop("graceful_timer", None)
        obligation["rows"] = [row for row in obligation["rows"]
                              if row["field"] not in ("graceful_timer", "detail_state")]
    with pytest.raises(artifact.ArtifactError, match=r"body\.intent\[0\]"):
        artifact.recomputed_result(decision, document)


def call(entry, decision, document, tmp_path):
    if entry == "write":
        return artifact.write(tmp_path, "run-1", decision, document, runtime={})
    if entry == "recomputed_result":
        return artifact.recomputed_result(decision, document)
    written = artifact.WrittenArtifact(tmp_path / "converg-run-1.json", "0" * 64, ())
    return artifact.public_result("run-1", decision, written, {"tasks": 1, "obligations": 4, "observations": 3})


@pytest.mark.parametrize("error", [ValueError, TypeError, KeyError, AttributeError])
@pytest.mark.parametrize("entry", ["write", "recomputed_result", "public_result"])
def test_each_entry_point_raises_remaining_errors_as_artifact_errors(callback, tmp_path, monkeypatch,  # noqa: F811
                                                                     entry, error):
    decision, document = passing_body(callback)
    raised = error("inner failure")

    def fail(*args, **kwargs):
        raise raised

    # Every entry point validates the decision first; an unnamed failure there must not escape raw.
    monkeypatch.setattr(artifact, "_validate_decision", fail)
    with pytest.raises(artifact.ArtifactError, match=rf"malformed \({error.__name__}\)") as caught:
        call(entry, decision, document, tmp_path)
    assert caught.value.__cause__ is raised


def test_a_written_artifact_path_that_is_not_a_path_is_an_artifact_error(callback, tmp_path):  # noqa: F811
    decision, _document = passing_body(callback)
    written = artifact.WrittenArtifact("converg-run-1.json", "0" * 64, ())
    with pytest.raises(artifact.ArtifactError):
        artifact.public_result("run-1", decision, written, {"tasks": 1, "obligations": 4, "observations": 3})


def test_enforce_reports_a_malformed_replay_input_as_a_mismatch(callback, tmp_path, monkeypatch):  # noqa: F811
    plan = ios_plan(callback, CLEAR)
    sealed, fragments, _ = observe(plan, ios_commands("no_timer"))
    spool.close_run()
    try:
        run = decided_run(tmp_path, monkeypatch, sealed, fragments)
        assert spool.read_document(run, "verdict")["status"] == "PASS"

        def malformed(*args, **kwargs):
            raise AttributeError("inner failure")

        # Building the replay body reads stored documents; a wrong type there must not escape raw.
        monkeypatch.setattr(deciding, "build_body_and_counts", malformed)
        with pytest.raises(AnsibleError, match="does not match the evidence"):
            action(enforce_action, monkeypatch).run()
    finally:
        spool.close_run()


def test_an_expected_value_nested_too_deep_to_walk_is_an_artifact_error(callback):  # noqa: F811
    decision, document = passing_body(callback)
    # JSON reads this value, but walking it recurses past the interpreter's limit.
    document["obligations"][0]["expected"]["graceful_timer"] = json.loads("[" * 600 + "]" * 600)
    with pytest.raises(artifact.ArtifactError, match=r"malformed \(RecursionError\)"):
        artifact.recomputed_result(decision, document)
