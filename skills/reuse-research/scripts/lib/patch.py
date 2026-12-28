"""Small, stdlib-only patches for decision records, so a fix re-sends only the changed fields.

A JSON object is an RFC 7386 merge patch (null deletes, arrays are replaced whole). A JSON array is a list of
RFC 6902 operations limited to add, remove and replace, for changing one array item without re-sending the array.
"""

from __future__ import annotations

import copy


class PatchError(ValueError):
    pass


def apply(doc, patch):
    if isinstance(patch, dict):
        return merge(copy.deepcopy(doc), patch)
    if isinstance(patch, list):
        out = copy.deepcopy(doc)
        for i, op in enumerate(patch):
            out = _op(out, op, i)
        return out
    raise PatchError("a patch is a JSON object (merge patch) or an array of add/remove/replace operations")


def merge(target, patch):
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    if not isinstance(target, dict):
        target = {}
    for k, v in patch.items():
        if v is None:
            target.pop(k, None)
        else:
            target[k] = merge(target.get(k), v)
    return target


def _pointer(path) -> list[str]:
    if not isinstance(path, str) or (path and not path.startswith("/")):
        raise PatchError(f"bad JSON pointer {path!r}")
    return [p.replace("~1", "/").replace("~0", "~") for p in path.split("/")[1:]]


def _op(doc, op, i):
    if not isinstance(op, dict) or op.get("op") not in ("add", "remove", "replace"):
        raise PatchError(f"operation {i}: op must be add, remove or replace")
    if op["op"] != "remove" and "value" not in op:
        raise PatchError(f"operation {i}: {op['op']} needs a value")
    parts = _pointer(op.get("path"))
    if not parts:
        if op["op"] == "remove":
            raise PatchError(f"operation {i}: cannot remove the whole record")
        return copy.deepcopy(op.get("value"))
    parent = doc
    for p in parts[:-1]:
        parent = _child(parent, p, i)
    last = parts[-1]
    if isinstance(parent, list):
        if op["op"] == "add" and last == "-":
            parent.append(copy.deepcopy(op.get("value")))
            return doc
        idx = _index(parent, last, i, allow_end=op["op"] == "add")
        if op["op"] == "add":
            parent.insert(idx, copy.deepcopy(op.get("value")))
        elif op["op"] == "replace":
            parent[idx] = copy.deepcopy(op.get("value"))
        else:
            del parent[idx]
    elif isinstance(parent, dict):
        if op["op"] != "add" and last not in parent:
            raise PatchError(f"operation {i}: {op['path']} does not exist")
        if op["op"] == "remove":
            del parent[last]
        else:
            parent[last] = copy.deepcopy(op.get("value"))
    else:
        raise PatchError(f"operation {i}: {op['path']} is inside a scalar")
    return doc


def _child(node, key, i):
    if isinstance(node, list):
        return node[_index(node, key, i)]
    if isinstance(node, dict) and key in node:
        return node[key]
    raise PatchError(f"operation {i}: path segment {key!r} does not exist")


def _index(arr: list, key: str, i: int, allow_end: bool = False) -> int:
    if not key.isdigit() or (len(key) > 1 and key[0] == "0"):
        raise PatchError(f"operation {i}: {key!r} is not an array index")
    n = int(key)
    if n > len(arr) or (n == len(arr) and not allow_end):
        raise PatchError(f"operation {i}: index {n} is out of range")
    return n
