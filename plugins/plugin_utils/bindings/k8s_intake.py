# SPDX-License-Identifier: GPL-3.0-or-later
"""Result-aware resource intake with closed projections and named coverage gaps."""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType

from ansible_collections.converg.verify.plugins.plugin_utils import engine, proof
from ansible_collections.converg.verify.plugins.plugin_utils.adapting import UnclaimedReasons
from ansible_collections.converg.verify.plugins.plugin_utils.categories import advertisement as a
from ansible_collections.converg.verify.plugins.plugin_utils.packs import cluster_projection as p
from ansible_collections.converg.verify.plugins.plugin_utils.packs.openshift import PLATFORM, UUID

WITHHELD = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
KINDS = {
    ("k8s.ovn.org/v1", "RouteAdvertisements"): "routeadvertisements",
    ("frrk8s.metallb.io/v1beta1", "FRRConfiguration"): "frrconfiguration",
}
# The four selector fields the RouteAdvertisements schema requires; a withdrawal is scoped by them.
SELECTION = ("advertisements", "networkSelectors", "frrConfigurationSelector", "nodeSelector")
# Refused resource-module states, said in this module's own words.
STATE_REASONS = {
    "merged": "this module spells both as present",
    "replaced": "this module spells both as present",
    "deleted": "this module spells it absent",
    "overridden": "the module has no override state",
}
PATCH_REASONS = {
    "merged": "this module applies a JSON patch, verified as patched",
    "replaced": "this module applies a JSON patch, verified as patched",
    "deleted": "this module cannot delete an object",
    "overridden": "the module has no override state",
}


def objects(value):
    if isinstance(value, list):
        return [obj for item in value for obj in objects(item)]
    if not isinstance(value, Mapping):
        return []
    if "results" in value:
        return objects(value["results"])
    if "result" in value:
        return objects(value["result"])
    if value.get("kind") == "List":
        return objects(value.get("items"))
    return [value] if "kind" in value else []


def located_definitions(value, path="resource_definition"):
    """Keep the written list positions when flattening Kubernetes manifests."""
    if isinstance(value, list):
        for index, item in enumerate(value):
            yield from located_definitions(item, f"{path}[{index}]")
    elif isinstance(value, Mapping):
        if value.get("kind") == "List":
            yield from located_definitions(value.get("items"), path + ".items")
        elif "kind" in value:
            yield path, value


def inline_objects(definitions, returned, args):
    """Keep written spec fields, with stored identity and unspecified server fields."""
    source = []
    for definition in definitions:
        metadata = definition.get("metadata") or {}
        namespace = metadata.get("namespace", args.get("namespace"))
        matches = [obj for obj in returned
                   if (obj.get("apiVersion"), obj.get("kind"), (obj.get("metadata") or {}).get("name"))
                   == (definition.get("apiVersion"), definition.get("kind"), metadata.get("name"))
                   and (namespace is None or (obj.get("metadata") or {}).get("namespace") == namespace)]
        admitted = (definition.get("apiVersion"), definition.get("kind")) in KINDS
        if returned and admitted and len(matches) != 1:
            raise ValueError("cluster_result_identity_invalid: returned object is missing or ambiguous")
        stored = matches[0] if matches else {}
        combined_metadata = {**metadata, **(stored.get("metadata") or {})}
        if namespace is not None:
            combined_metadata["namespace"] = namespace
        source.append({**definition, "metadata": combined_metadata,
                       "spec": {**(stored.get("spec") or {}), **(definition.get("spec") or {})}})
    return source


def deleted_uid(name, statuses, stored):
    """The uid the API reported for the deleted RouteAdvertisements, or None when it reported none.

    A delete returns a v1 Status whose details name the object; a returned object carries its own.
    """
    found = set()
    for status in statuses:
        details = status.get("details") or {}
        if (details.get("name"), details.get("group"), details.get("kind")) == (name, "k8s.ovn.org", "routeadvertisements"):
            found.add(details.get("uid"))
    for obj in stored:
        metadata = obj.get("metadata") or {}
        if KINDS.get((obj.get("apiVersion"), obj.get("kind"))) == "routeadvertisements" and metadata.get("name") == name:
            found.add(metadata.get("uid"))
    if len(found) > 1 or any(not isinstance(uid, str) or not UUID.fullmatch(uid) for uid in found):
        raise ValueError("cluster_result_identity_invalid: deleted object identity is missing or ambiguous")
    return found.pop() if found else None


def gaps(obj, prefix):
    """Name known unsupported features without preserving their values or arbitrary keys."""
    spec = obj.get("spec") or {}
    kind = KINDS.get((obj.get("apiVersion"), obj.get("kind")))
    found = []
    if kind == "routeadvertisements":
        for index, value in enumerate(spec.get("advertisements") or []):
            if value != "PodNetwork":
                found.append(f"{prefix}.spec.advertisements[{index}]")
        for index, value in enumerate(spec.get("networkSelectors") or []):
            if value.get("networkSelectionType") != "DefaultNetwork":
                found.append(f"{prefix}.spec.networkSelectors[{index}]")
        if spec.get("targetVRF"):
            found.append(prefix + ".spec.targetVRF")
        known = {"advertisements", "networkSelectors", "frrConfigurationSelector", "nodeSelector", "targetVRF"}
    elif kind == "frrconfiguration":
        if "raw" in spec:
            found.append(prefix + ".spec.raw")
        for ri, router in enumerate(spec.get("bgp", {}).get("routers", [])):
            root = f"{prefix}.spec.bgp.routers[{ri}]"
            if set(router) - {"asn", "vrf", "prefixes", "neighbors"}:
                found.append(root)
            if router.get("vrf"):
                found.append(root + ".vrf")
            for ni, neighbor in enumerate(router.get("neighbors", [])):
                branch = root + f".neighbors[{ni}]"
                known_neighbor = {"address", "asn", "toAdvertise", "toReceive", "passwordSecret"}
                for direction, allowed in (("toAdvertise", {"prefixes"}), ("toReceive", {"mode"})):
                    value = neighbor.get(direction) or {}
                    if set(value) - {"allowed"} or set(value.get("allowed") or {}) - allowed:
                        found.append(branch + "." + direction)
                if set(neighbor.get("passwordSecret") or {}) - {"name"}:
                    found.append(branch + ".passwordSecret")
                for feature in {
                    "disableMP",
                    "dualStackAddressFamily",
                    "holdTime",
                    "keepaliveTime",
                    "bfd",
                    "ebgpMultiHop",
                } & neighbor.keys():
                    found.append(branch + "." + feature)
                if (
                    set(neighbor)
                    - known_neighbor
                    - {"disableMP", "dualStackAddressFamily", "holdTime", "keepaliveTime", "bfd", "ebgpMultiHop"}
                ):
                    found.append(branch)
        if set(spec.get("bgp") or {}) - {"routers"}:
            found.append(prefix + ".spec.bgp")
        known = {"bgp", "nodeSelector", "raw"}
    else:
        return [prefix]
    if set(spec) - known:
        found.append(prefix + ".spec")
    if obj.get("metadata", {}).get("annotations"):
        found.append(prefix + ".metadata.annotations")
    return found


# Dynamic label names and secret references stay inside the typed object projection.
# Coverage paths use only these known schema fields and numeric positions.
SPEC_FIELDS = {"advertisements": "advertisements", "networkSelectors": "network_selectors",
               "frrConfigurationSelector": "frr_configuration_selector", "nodeSelector": "node_selector",
               "bgp": "routers"}
DEFINITION_PATHS = (
    "apiVersion", "kind", "metadata.name", "metadata.namespace", "metadata.uid",
    "spec.advertisements", "spec.advertisements[]", "spec.networkSelectors", "spec.networkSelectors[].networkSelectionType",
    *(f"spec.{field}.{slot}" for field in ("frrConfigurationSelector", "nodeSelector")
      for slot in ("matchLabels", "matchExpressions")),
    "spec.frrConfigurationSelector", "spec.nodeSelector", "spec.bgp.routers", "spec.bgp.routers[]",
)


def definition_links(obj, definition, state):
    """Bind each written object option to the stored component its projection keeps."""
    root = obj["location"]
    paths = {}
    for field in ("apiVersion", "kind"):
        if field in definition:
            paths[root + "." + field] = ("record_kind", None)
    meta = definition.get("metadata") or {}
    for field in ("name", "namespace"):
        if meta.get(field) is not None and (field == "name" or obj["record_kind"] == "frrconfiguration"):
            paths[root + ".metadata." + field] = ("record_kind", None)
    if meta.get("uid") == obj["uid"] and obj["uid"] is not None:
        paths[root + ".metadata.uid"] = ("uid", None)
    config = obj["configuration"] or {}
    for source, value in (definition.get("spec") or {}).items():
        attr = SPEC_FIELDS.get(source)
        if attr not in config:
            continue
        base = root + ".spec." + source
        if source == "bgp":
            if "routers" not in value:
                continue
            base += ".routers"
            value = value["routers"]
        if state != "absent":
            paths[base] = (attr, {"exact": True})
        if source in ("nodeSelector", "frrConfigurationSelector"):
            for slot in ("matchLabels", "matchExpressions"):
                if slot in (value or {}):
                    paths[base + "." + slot] = (attr, {"slot": slot})
        elif source == "advertisements":
            for index, member in enumerate(value):
                if member == "PodNetwork":
                    paths[f"{base}[{index}]"] = (attr, {"member": member})
        elif source == "networkSelectors":
            position = 0
            for index, item in enumerate(value):
                if item.get("networkSelectionType") == "DefaultNetwork":
                    paths[f"{base}[{index}].networkSelectionType"] = (attr, {"position": position})
                    position += 1
        elif source == "bgp":
            for index in range(len(value)):
                paths[f"{base}[{index}]"] = (attr, {"position": index})
    return paths


class Adapter:
    platform = PLATFORM.platform
    category = a.CATEGORY
    # The engine state each module word stands for: present and patched store a complete
    # snapshot, absent deletes the object.
    engine_states = MappingProxyType({"present": "replaced", "patched": "replaced", "absent": "deleted"})
    argspec_module = "ansible_collections.converg.verify.plugins.plugin_utils.bindings.k8s_spec"
    accepts_result = True
    proof = True
    proof_entry_pattern = r"objects\[\d+\]"
    proof_state_paths = frozenset({"state"})

    @staticmethod
    def unchecked_kinds(fields):
        """Identify failed writes from projected objects, never the task name."""
        kinds = set()
        requested = list(fields.get("requested_kinds", ()))
        requested.extend(obj.get("record_kind") for obj in fields.get("objects", ()) if isinstance(obj, Mapping))
        if "routeadvertisements" in requested:
            kinds.add(a.WITHDRAWN if fields.get("state") == "absent" else a.REALIZED)
        if "frrconfiguration" in requested:
            kinds.add(a.CONFIGURED)
        return kinds

    def __init__(self, action, patch=False):
        self.action = action
        self.patch = patch
        self.argspec_class = "PatchSpec" if patch else "K8sSpec"
        # A JSON patch cannot delete an object.
        self.states = frozenset({"present", "patched"} if patch else {"present", "patched", "absent"})
        self.state_reasons = MappingProxyType(PATCH_REASONS if patch else STATE_REASONS)

    @property
    def claimed_fields(self):
        common = ("name", "kind", "api_version", "namespace", "host", "context", "kubeconfig")
        return common + (
            ("patch",) if self.patch else ("resource_definition", "state", "src", "template", "apply", "server_side_apply.field_manager")
        )

    def extract(self, args, result=None, written=None):
        # Unknown objects and annotations never enter the captured task body.
        state = "patched" if self.patch else args.get("state", "present")
        state = state if state in {"present", "patched", "absent"} else "unsupported"
        fields = {
            "state": state,
            "objects": [],
            "invalid": [],
            "leaf_paths": [],
            "gaps": [],
            "intent_source": "stored_object",
            "target": {},
        }
        for key in ("host", "context", "kubeconfig"):
            value = args.get(key)
            if value is not None:
                fields["target"][key] = value if isinstance(value, str) else WITHHELD
        located = dict(located_definitions(args.get("resource_definition", args.get("definition"))))
        definitions = list(located.values())
        if (result or {}).get("failed"):
            # A rejected create has no server identity. Keep only known kinds
            # for the failure notice. These never create an obligation.
            requested = {(version, kind) for version, kind in KINDS
                         if (args.get("api_version"), args.get("kind")) == (version, kind)
                         or any((obj.get("apiVersion"), obj.get("kind")) == (version, kind)
                                for obj in definitions)}
            if requested:
                fields["requested_kinds"] = sorted(KINDS[key] for key in requested)
        returned = objects((result or {}).get("result")) or objects((result or {}).get("results"))
        source = returned or definitions
        if state == "absent":
            self._deleted(fields, located, returned, args)
            return self._leaves(fields, args, written)
        try:
            if definitions and not self.patch and not args.get("src"):
                for root, definition in located.items():
                    fields["gaps"].extend(gaps(definition, root))
                source = inline_objects(definitions, returned, args)
                fields["intent_source"] = "definition"
            roots = list(located) if fields["intent_source"] == "definition" else []
            for index, obj in enumerate(source):
                root = roots[index] if roots else (f"resource_definition[{index}]" if len(source) > 1 else "resource_definition")
                kind = KINDS.get((obj.get("apiVersion"), obj.get("kind")))
                metadata = obj.get("metadata") or {}
                identity = {
                    "apiVersion": obj.get("apiVersion"),
                    "kind": obj.get("kind"),
                    "name": p.name(metadata["name"]),
                    "namespace": p.name(metadata["namespace"]) if metadata.get("namespace") else None,
                }
                fields["leaf_paths"].append("resource_definition")
                if kind is None:
                    # Only known identity fields are retained for unadmitted kinds.
                    if all(isinstance(v, str) and len(v) <= 253 for v in (identity["apiVersion"], identity["kind"])):
                        fields["objects"].append({"identity": identity, "admitted": False})
                    fields["gaps"].append(root)
                    continue
                if kind == "frrconfiguration" and identity["namespace"] != p.NAMESPACE:
                    fields["gaps"].append(root + ".metadata.namespace")
                    continue
                uid = metadata.get("uid")
                if not isinstance(uid, str) or not UUID.fullmatch(uid):
                    fields["invalid"].append(root + ".metadata.uid")
                    continue
                generation = p.integer(metadata["generation"])
                resource_version = p.integer(int(metadata["resourceVersion"]))
                fields["gaps"].extend(gaps(obj, root))
                if kind == "routeadvertisements":
                    spec = p.ra_spec(obj.get("spec") or {})
                    value = {
                        "advertisements": spec["advertisements"],
                        "network_selectors": spec["networkSelectors"],
                        "frr_configuration_selector": spec["frrConfigurationSelector"],
                        "node_selector": spec["nodeSelector"],
                    }
                    # A target VRF changes every member's cell. Do not assert the default cell for it.
                    if (obj.get("spec") or {}).get("targetVRF"):
                        continue
                else:
                    projected = p.frr(obj)
                    value = {"routers": projected["routers"], "node_selector": projected["node_selector"]}
                    if any(r["vrf"] != "default" for r in projected["routers"]):
                        continue
                fields["objects"].append(
                    {
                        "location": root,
                        "identity": identity,
                        "admitted": True,
                        "record_kind": kind,
                        "uid": uid,
                        "generation": generation,
                        "resource_version": resource_version,
                        "configuration": value,
                    }
                )
        except Exception:  # noqa: BLE001
            fields["objects"] = []
            fields["invalid"] = ["resource_definition"]
        return self._leaves(fields, args, written)

    def _deleted(self, fields, located, returned, args):
        """Keep what a delete removed: identity, the uid the API returned, and the projected selectors.

        kubernetes.core answers a delete with a v1 Status, so the selectors come from the task's
        definition (inline or rendered from a template) or from a returned object. A delete by
        name alone is kept on the strength of the uid the Status names; its selectors are unknown.
        A definition without all four selectors is not guessed at, and a delete with neither a
        definition nor a returned uid is unclaimed as withheld.
        """
        statuses = [obj for obj in returned if (obj.get("apiVersion"), obj.get("kind")) == ("v1", "Status")]
        stored = [obj for obj in returned if (obj.get("apiVersion"), obj.get("kind")) != ("v1", "Status")]
        source = list(located.values()) or stored
        roots = list(located)
        named = None
        if (not source and statuses and isinstance(args.get("name"), str) and not args.get("delete_all")
                and not args.get("label_selectors")
                and KINDS.get((args.get("api_version"), args.get("kind"))) == "routeadvertisements"):
            named = {"apiVersion": args["api_version"], "kind": args["kind"],
                     "metadata": {"name": args["name"], "namespace": args.get("namespace")}}
            source = [named]
        try:
            if not source:
                fields["spec_unknown"] = True
                fields["invalid"].append("resource_definition")
            for index, obj in enumerate(source):
                root = roots[index] if roots else (f"resource_definition[{index}]" if len(source) > 1 else "resource_definition")
                kind = KINDS.get((obj.get("apiVersion"), obj.get("kind")))
                metadata = obj.get("metadata") or {}
                if obj is not named:
                    fields["leaf_paths"].append("resource_definition")
                if kind != "routeadvertisements":
                    # Only a RouteAdvertisements withdrawal is a designed claim.
                    fields["gaps"].append(root)
                    continue
                spec = obj.get("spec") or {}
                if obj is not named and not set(SELECTION) <= set(spec):
                    fields["spec_unknown"] = True
                    fields["invalid"].append(root + ".spec")
                    continue
                name = p.name(metadata["name"])
                uid = deleted_uid(name, statuses, stored)
                configuration = None
                if obj is named:
                    if uid is None:
                        fields["spec_unknown"] = True
                        fields["invalid"].append(root)
                        continue
                else:
                    fields["gaps"] += gaps(obj, root)
                    # A target VRF changes every member's cell, as for a present object.
                    if spec.get("targetVRF"):
                        continue
                    projected = p.ra_spec(spec)
                    configuration = {
                        "advertisements": projected["advertisements"],
                        "network_selectors": projected["networkSelectors"],
                        "frr_configuration_selector": projected["frrConfigurationSelector"],
                        "node_selector": projected["nodeSelector"],
                    }
                fields["objects"].append(
                    {
                        "location": root,
                        "identity": {
                            "apiVersion": obj.get("apiVersion"),
                            "kind": obj.get("kind"),
                            "name": name,
                            "namespace": p.name(metadata["namespace"]) if metadata.get("namespace") else None,
                        },
                        "admitted": True,
                        "record_kind": kind,
                        "uid": uid,
                        "configuration": configuration,
                    }
                )
        except Exception:  # noqa: BLE001
            fields["objects"] = []
            fields["invalid"] = ["resource_definition"]

    def _leaves(self, fields, args, written):
        located = dict(located_definitions(args.get("resource_definition", args.get("definition"))))
        has_definition = bool(located) and (written is None or any(
            path.startswith(("resource_definition", "definition")) for path in written))
        gaps = set(fields["gaps"])
        paths = {key for key in self.claimed_fields if args.get(key) is not None
                 and (written is None or key in written)}
        options = written if written is not None else {key for key, value in args.items() if value is not None}
        for option in ("template", "server_side_apply.field_manager"):
            if any(path == option or path.startswith((option + ".", option + "[")) for path in options):
                paths.add(option)
        apply_options = args.get("server_side_apply")
        if written is None and isinstance(apply_options, Mapping) and apply_options.get("field_manager") is not None:
            paths.add("server_side_apply.field_manager")
        if has_definition:
            for location in located:
                for prefix in re.finditer(r"\.items(?=\[)", location):
                    wrapper = location[:prefix.start()]
                    gaps.add(wrapper + ".kind")
                    if written is not None and wrapper + ".apiVersion" in written:
                        gaps.add(wrapper + ".apiVersion")
            paths.add("resource_definition")
        else:
            paths.discard("resource_definition")
        if "src" in options:
            gaps.add("src")
        if self.patch and any(path == "patch" or path.startswith("patch[") for path in options):
            gaps.add("patch")
        gaps.update(paths & {"apply", "template", "server_side_apply.field_manager"})
        entries = []
        for index, obj in enumerate(fields["objects"]):
            if not obj.get("admitted"):
                continue
            entry = f"objects[{index}]"
            kind = obj["record_kind"]
            identity = obj["identity"]
            key = (identity["namespace"] + "/" if kind == "frrconfiguration" else "") + identity["name"]
            implicit = [{"attribute": attr, "component": component, "rule": "cluster_stored_value"}
                        for attr, component in self._parts(fields, obj)]
            entries.append({"entry": entry, "category": "advertisement", "key": key,
                            "cell": a.CELL.to_dict(), "implicit": implicit})
            for option, name in (("kind", "kind"), ("name", "name"), ("api_version", "apiVersion"),
                                 ("namespace", "namespace")):
                if option in paths and (args[option] != identity[name] or option == "namespace" and kind != "frrconfiguration"):
                    gaps.add(option)
            obj["source_fields"] = {}
            if has_definition:
                location = obj["location"]
                if location in located:
                    definition = located[location]
                    obj["source_fields"] = definition_links(obj, definition, fields["state"])
                    paths.update(obj["source_fields"])
                    meta = definition.get("metadata") or {}
                    for key in ("namespace", "uid", "generation", "resourceVersion", "labels"):
                        leaf = location + ".metadata." + key
                        if key in meta and leaf not in obj["source_fields"]:
                            gaps.add(leaf)
        if fields["target"].get("kubeconfig") == WITHHELD:
            gaps.add("kubeconfig")
        if "context" in paths and not fields["target"].get("kubeconfig"):
            gaps.add("context")
        if not entries:
            gaps.update(paths)
        fields["gaps"] = sorted(gaps)
        fields["leaf_paths"] = sorted(paths | gaps)
        fields["proof"] = {"version": proof.CAPTURE_PROOF_VERSION, "entries": entries, "leaves": [
            ({"path": path, "no_claim": "no_admission_for_leaf", "rule": "cluster_gap"} if path in gaps else
             {"path": path, "role": "state" if path == "state" else self.proof_source_role(path)})
            for path in fields["leaf_paths"]]}
        return fields

    @staticmethod
    def _parts(fields, obj):
        selectors = obj["configuration"] or {}
        for attr in ("record_kind", "present", "uid"):
            if attr != "uid" or obj["uid"] is not None:
                yield attr, None
        if "generation" in obj:
            yield "minimum_generation", None
        for name, value in selectors.items():
            spec = a.CATEGORY.attribute(name)
            assertion = a.c.Assertion(name, value, a.c.Polarity.ASSERTED)
            for component, _value in proof.components(spec.kind, assertion, fields["state"] != "absent"):
                yield name, component

    @staticmethod
    def proof_source_fields(fields):
        # The local endpoint and credential file are needed only when comparing targets at seal.
        stored = {key: value for key, value in fields.items() if key != "target"}
        stored["objects"] = [obj if obj.get("admitted") else {"admitted": False}
                             for obj in fields.get("objects", ())]
        return stored

    @staticmethod
    def projected_path(path):
        match = re.fullmatch(r"resource_definition(?:\[\d+\]|\.items\[\d+\])*\.(.+)", path)
        return bool(match and re.sub(r"\[\d+\]", "[]", match[1]) in DEFINITION_PATHS)

    def proof_source_role(self, path):
        if self.projected_path(path) or path in {"resource_definition", "name", "api_version", "kind", "namespace", "kubeconfig", "host", "context"}:
            return "sources"
        return None

    def proof_source_links(self, path, fields):
        result = []
        for index, obj in enumerate(fields["objects"]):
            if not obj.get("admitted"):
                continue
            if path in obj["source_fields"]:
                attr, component = obj["source_fields"][path]
                result.append((f"objects[{index}]", attr, component))
            elif path == "resource_definition":
                result.extend((f"objects[{index}]", attr, component)
                              for attr, component in obj["source_fields"].values())
                result.append((f"objects[{index}]", "present", None))
            elif not path.startswith("resource_definition"):
                result.extend((f"objects[{index}]", attr, component) for attr, component in self._parts(fields, obj)
                              if attr in ("present", "record_kind", "uid"))
        return result

    def proof_implicit_holds(self, rule, record, expression):
        return (rule == "cluster_stored_value" and expression["category"] == "advertisement"
                and record["attribute"] in {"present", "record_kind", "uid", "minimum_generation", *a.SELECTOR_NAMES, "routers"})

    def proof_no_claim_holds(self, rule, path, context=None):
        return bool(rule == "cluster_gap" and context is not None and context.fields is not None
                    and path in context.fields["gaps"])

    def invalid_fields(self, fields):
        return tuple(fields.get("invalid", ())) + tuple(fields.get("alias_conflicts", ()))

    def withhold_invalid(self, fields):
        return fields

    def supports(self, fields):
        return fields.get("state") in self.states and not self.invalid_fields(fields)

    def unclaimed_reasons(self, fields):
        task = "arguments_withheld" if fields.get("spec_unknown") else None
        return UnclaimedReasons(task, {path: "no_admission_for_leaf" for path in fields.get("gaps", ())})

    def subject_keys(self, device, fields):
        return tuple(
            a.c.SubjectKey(
                device,
                a.CELL,
                (obj["identity"]["namespace"] + "/" if obj["record_kind"] == "frrconfiguration" else "") + obj["identity"]["name"],
            )
            for obj in fields.get("objects", ())
            if obj.get("admitted")
        )

    def to_assertions(self, device, fields, binding):
        if not self.supports(fields):
            return []
        if fields.get("state") == "absent":
            return self.withdrawal(device, fields, binding)
        result = []
        admitted = [obj for obj in fields.get("objects", ()) if obj.get("admitted")]
        for subject, obj in zip(self.subject_keys(device, fields), admitted):
            values = {
                "present": True,
                "record_kind": obj["record_kind"],
                "uid": obj["uid"],
                "minimum_generation": obj["generation"],
                **obj["configuration"],
            }
            values["advertisements"] = frozenset(values["advertisements"]) if "advertisements" in values else frozenset()
            if obj["record_kind"] == "frrconfiguration":
                del values["advertisements"]
            # A stored object is a complete snapshot; later results replace its earlier snapshot.
            result.append(engine.assert_named(a.CATEGORY, binding, subject, values, state="replaced", resets=frozenset(values)))
        return result

    def withdrawal(self, device, fields, binding):
        """An absent task's intent: presence absent, with the deleted object's uid and selectors.

        The uid and selectors, when the task carried them, are declared deletion context:
        composition keeps them, and nothing an earlier task configured, and omega seals them
        into the withdrawal scope.
        """
        result = []
        admitted = [obj for obj in fields.get("objects", ()) if obj.get("admitted")]
        for subject, obj in zip(self.subject_keys(device, fields), admitted):
            context = {"record_kind": obj["record_kind"], **(obj["configuration"] or {})}
            if "advertisements" in context:
                context["advertisements"] = frozenset(context["advertisements"])
            if obj["uid"] is not None:
                context["uid"] = obj["uid"]
            result.append(engine.assert_named(a.CATEGORY, binding, subject, {"present": True}, state="deleted",
                                              context=context))
        return result


K8S = Adapter("kubernetes.core.k8s")
ADAPTERS = {action: K8S for action in ("kubernetes.core.k8s", "community.okd.k8s", "redhat.openshift.k8s")}
ADAPTERS["kubernetes.core.k8s_json_patch"] = Adapter("kubernetes.core.k8s_json_patch", patch=True)
