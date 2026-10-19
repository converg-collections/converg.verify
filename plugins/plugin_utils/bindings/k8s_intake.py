# SPDX-License-Identifier: GPL-3.0-or-later
"""Result-aware resource intake with closed projections and named coverage gaps."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from ansible_collections.converg.verify.plugins.plugin_utils import engine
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


class Adapter:
    platform = PLATFORM.platform
    category = a.CATEGORY
    # The engine state each module word stands for: present and patched store a complete
    # snapshot, absent deletes the object.
    engine_states = MappingProxyType({"present": "replaced", "patched": "replaced", "absent": "deleted"})
    argspec_module = "ansible_collections.converg.verify.plugins.plugin_utils.bindings.k8s_spec"
    accepts_result = True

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
        del written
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
        definitions = objects(args.get("resource_definition", args.get("definition")))
        returned = objects((result or {}).get("result")) or objects((result or {}).get("results"))
        source = returned or definitions
        if state == "absent":
            self._deleted(fields, definitions, returned, args)
            return self._leaves(fields, args)
        try:
            if definitions and not self.patch and not args.get("src"):
                for index, definition in enumerate(definitions):
                    root = f"resource_definition[{index}]" if len(definitions) > 1 else "resource_definition"
                    fields["gaps"].extend(gaps(definition, root))
                source = inline_objects(definitions, returned, args)
                fields["intent_source"] = "definition"
            for index, obj in enumerate(source):
                root = f"resource_definition[{index}]" if len(source) > 1 else "resource_definition"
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
        return self._leaves(fields, args)

    def _deleted(self, fields, definitions, returned, args):
        """Keep what a delete removed: identity, the uid the API returned, and the projected selectors.

        kubernetes.core answers a delete with a v1 Status, so the selectors come from the task's
        definition (inline or rendered from a template) or from a returned object. A delete by
        name alone is kept on the strength of the uid the Status names; its selectors are unknown.
        A definition without all four selectors is not guessed at, and a delete with neither a
        definition nor a returned uid is unclaimed as withheld.
        """
        statuses = [obj for obj in returned if (obj.get("apiVersion"), obj.get("kind")) == ("v1", "Status")]
        stored = [obj for obj in returned if (obj.get("apiVersion"), obj.get("kind")) != ("v1", "Status")]
        source = definitions or stored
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
                root = f"resource_definition[{index}]" if len(source) > 1 else "resource_definition"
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

    def _leaves(self, fields, args):
        fields["leaf_paths"] = sorted(
            set(fields["leaf_paths"] + fields["gaps"] + [k for k in self.claimed_fields if args.get(k) is not None])
        )
        if args.get("src") or self.patch:
            fields["gaps"].append("src" if args.get("src") else "patch")
        fields["leaf_paths"] = sorted(set(fields["leaf_paths"] + fields["gaps"]))
        return fields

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
                "generation": obj["generation"],
                **obj["configuration"],
            }
            values["advertisements"] = frozenset(values["advertisements"]) if "advertisements" in values else frozenset()
            if obj["record_kind"] == "frrconfiguration":
                del values["advertisements"]
            # A stored object is a complete snapshot; later results replace its earlier snapshot.
            result.append(engine.assert_named(a.CATEGORY, binding, subject, values, state="replaced"))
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
