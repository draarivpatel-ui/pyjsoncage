"""Iterative safe RFC 7396 JSON Merge Patch implementation."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from ._data import (
    clone_json_value,
    create_resource_context,
    is_json_container,
    validate_container_type,
    validate_json_key_entries,
    validate_json_primitive,
)
from ._unicode import pointer_escape
from .errors import JsonCageError, JSONCAGE_ERROR_CODES
from .options import options_from_arguments


_ERROR = JSONCAGE_ERROR_CODES


def validate_json_input_graph(value: Any, options: Dict[str, Any]) -> None:
    """Validate and reject cycles anywhere in an input graph without recursion.

    Merge patch can discard or replace branches, but attacker-controlled input is
    still validated before the merge begins. Unsupported objects therefore fail
    closed even when RFC 7396 semantics would later remove that branch.
    """

    if not is_json_container(value):
        validate_json_primitive(value, options, "")
        return
    context = create_resource_context(options)
    visiting = set()  # type: Set[int]
    done = set()  # type: Set[int]
    stack = [(value, False, 1, "")]
    while stack:
        node, expanded, depth, path = stack.pop()
        node_id = id(node)
        if expanded:
            visiting.discard(node_id)
            done.add(node_id)
            continue
        if node_id in done:
            continue
        if node_id in visiting:
            raise JsonCageError(_ERROR["CYCLE_DETECTED"], "cyclic object graph detected", {"path": path})
        validate_container_type(node, path)
        context.count_node(depth, path, True)
        visiting.add(node_id)
        stack.append((node, True, depth, path))
        children = []
        if type(node) is list:
            if len(node) > options["max_array_length"]:
                raise JsonCageError(_ERROR["MAX_ARRAY_LENGTH"], "maximum array length exceeded", {
                    "limit": options["max_array_length"],
                    "actual": len(node),
                    "path": path,
                })
            for index, child in enumerate(node):
                children.append((child, path + "/" + str(index)))
        else:
            keys = list(node.keys())
            if len(keys) > options["max_keys"]:
                raise JsonCageError(_ERROR["MAX_KEYS"], "maximum object key count exceeded", {
                    "limit": options["max_keys"],
                    "actual": len(keys),
                    "path": path,
                })
            for key, normalized_key, _keep in validate_json_key_entries(keys, options, path):
                children.append((node[key], path + "/" + pointer_escape(normalized_key)))
        for child, child_path in children:
            if is_json_container(child):
                stack.append((child, False, depth + 1, child_path))
            else:
                validate_json_primitive(child, options, child_path)
                context.count_node(depth, child_path, False)


def assert_acyclic_json_graph(value: Any) -> None:
    """Backward-compatible internal cycle check used by older callers."""

    if not is_json_container(value):
        return
    visiting = set()  # type: Set[int]
    done = set()  # type: Set[int]
    stack = [(value, False)]
    while stack:
        node, expanded = stack.pop()
        node_id = id(node)
        if expanded:
            visiting.discard(node_id)
            done.add(node_id)
            continue
        if node_id in done:
            continue
        if node_id in visiting:
            raise JsonCageError(_ERROR["CYCLE_DETECTED"], "cyclic object graph detected")
        visiting.add(node_id)
        stack.append((node, True))
        if type(node) is list:
            children = node
        else:
            children = list(node.values())
        for child in children:
            if is_json_container(child):
                stack.append((child, False))


def _object_key_entries(value: Dict[str, Any], options: Dict[str, Any], path: str) -> List[Tuple[str, str]]:
    keys = list(value.keys())
    if len(keys) > options["max_keys"]:
        raise JsonCageError(_ERROR["MAX_KEYS"], "maximum object key count exceeded", {
            "limit": options["max_keys"],
            "actual": len(keys),
            "path": path,
        })
    return [
        (source_key, normalized_key)
        for source_key, normalized_key, keep in validate_json_key_entries(keys, options, path)
        if keep
    ]


def _make_merge_frame(
    target_object: Optional[Dict[str, Any]],
    patch_object: Dict[str, Any],
    output: Dict[str, Any],
    depth: int,
    path: str,
    options: Dict[str, Any],
    context: Any,
    active_patches: Set[int],
    active_targets: Set[int],
) -> Dict[str, Any]:
    patch_id = id(patch_object)
    if patch_id in active_patches:
        raise JsonCageError(_ERROR["CYCLE_DETECTED"], "cyclic merge patch object graph detected", {"path": path})
    if target_object is not None and id(target_object) in active_targets:
        raise JsonCageError(_ERROR["CYCLE_DETECTED"], "cyclic merge target object graph detected", {"path": path})
    active_patches.add(patch_id)
    if target_object is not None:
        active_targets.add(id(target_object))

    patch_entries = _object_key_entries(patch_object, options, path)
    target_entries = _object_key_entries(target_object, options, path) if target_object is not None else []
    union = set(normalized_key for _source_key, normalized_key in patch_entries)
    union.update(normalized_key for _source_key, normalized_key in target_entries)
    if len(union) > options["max_keys"]:
        raise JsonCageError(_ERROR["MAX_KEYS"], "maximum merged object key count exceeded", {
            "limit": options["max_keys"],
            "actual": len(union),
            "path": path,
        })

    patch_key_set = set(normalized_key for _source_key, normalized_key in patch_entries)
    target_key_map = {}
    for target_source_key, target_normalized_key in target_entries:
        target_key_map[target_normalized_key] = target_source_key
        if target_normalized_key in patch_key_set:
            continue
        child_path = path + "/" + pointer_escape(target_normalized_key)
        cloned = clone_json_value(target_object[target_source_key], options, context, depth, child_path, set())
        output[target_normalized_key] = cloned

    return {
        "target_object": target_object,
        "target_key_map": target_key_map,
        "patch_object": patch_object,
        "output": output,
        "depth": depth,
        "path": path,
        "patch_keys": patch_entries,
        "index": 0,
    }


def apply_safe_merge_patch(target: Any, patch: Any, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> Any:
    """Apply RFC 7396 merge patch and return a fresh deep copy."""

    normalized = options_from_arguments(options, overrides)
    validate_json_input_graph(target, normalized)
    validate_json_input_graph(patch, normalized)
    context = create_resource_context(normalized)

    if type(patch) is not dict:
        if is_json_container(patch):
            validate_container_type(patch, "")
        return clone_json_value(patch, normalized, context, 0, "", set())

    if not is_json_container(target):
        validate_json_primitive(target, normalized, "")
    else:
        validate_container_type(target, "")

    root_output = {}
    context.count_node(1, "", True)
    active_patches = set()  # type: Set[int]
    active_targets = set()  # type: Set[int]
    root_target = target if type(target) is dict else None
    stack = [_make_merge_frame(
        root_target,
        patch,
        root_output,
        1,
        "",
        normalized,
        context,
        active_patches,
        active_targets,
    )]

    while stack:
        frame = stack[-1]
        if frame["index"] >= len(frame["patch_keys"]):
            active_patches.discard(id(frame["patch_object"]))
            if frame["target_object"] is not None:
                active_targets.discard(id(frame["target_object"]))
            stack.pop()
            continue

        patch_source_key, output_key = frame["patch_keys"][frame["index"]]
        frame["index"] += 1
        child_path = frame["path"] + "/" + pointer_escape(output_key)
        patch_value = frame["patch_object"][patch_source_key]

        if patch_value is None:
            continue

        if type(patch_value) is dict:
            child_output = {}
            context.count_node(frame["depth"] + 1, child_path, True)
            frame["output"][output_key] = child_output
            child_target = None
            target_source_key = frame["target_key_map"].get(output_key)
            if frame["target_object"] is not None and target_source_key is not None:
                possible_target = frame["target_object"][target_source_key]
                if type(possible_target) is dict:
                    child_target = possible_target
            stack.append(_make_merge_frame(
                child_target,
                patch_value,
                child_output,
                frame["depth"] + 1,
                child_path,
                normalized,
                context,
                active_patches,
                active_targets,
            ))
        else:
            cloned = clone_json_value(patch_value, normalized, context, frame["depth"], child_path, set())
            frame["output"][output_key] = cloned

    return root_output
