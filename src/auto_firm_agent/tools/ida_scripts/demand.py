import json
import os
from pathlib import Path
from typing import Any

import ida_auto
import ida_funcs
import ida_hexrays
import ida_kernwin
import ida_name
import ida_nalt
import ida_xref


_OPERATION = os.environ.get("AFA_IDA_OPERATION", "")
_PARAMS = json.loads(os.environ.get("AFA_IDA_PARAMS", "{}"))
_OUTPUT = Path(os.environ["AFA_IDA_OUTPUT"])


def main() -> None:
    ida_auto.auto_wait()
    result: dict[str, Any] = {
        "binary": ida_nalt.get_input_file_path(),
        "operation": _OPERATION,
        "params": _PARAMS,
        "imports": [],
        "xrefs": [],
        "functions": [],
        "strings": [],
        "callgraph": [],
        "limitations": [],
    }
    try:
        if _OPERATION == "ida_list_imports":
            result["imports"] = _imports()
        elif _OPERATION == "ida_find_xrefs":
            result["xrefs"] = _xrefs(str(_PARAMS.get("symbol", "")))
        elif _OPERATION == "ida_decompile_function":
            result["functions"] = [_decompile_function(str(_PARAMS.get("function", "")))]
        elif _OPERATION == "ida_strings_near_function":
            result["strings"] = _strings_near_function(str(_PARAMS.get("function", "")))
        elif _OPERATION == "ida_callgraph_slice":
            result["callgraph"] = _callgraph_slice(str(_PARAMS.get("function", "")), int(_PARAMS.get("depth", 1)))
        else:
            result["limitations"].append(f"unknown operation: {_OPERATION}")
    except Exception as exc:
        result["limitations"].append(f"{type(exc).__name__}: {str(exc)[:500]}")
    _OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    _OUTPUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    ida_kernwin.qexit(0)


def _imports() -> list[str]:
    names: list[str] = []
    for index in range(ida_nalt.get_import_module_qty()):
        def callback(_ea: int, name: str, _ordinal: int) -> bool:
            if name:
                names.append(name)
            return True
        ida_nalt.enum_import_names(index, callback)
    return sorted(set(names))[:500]


def _xrefs(symbol: str) -> list[dict[str, Any]]:
    target = _name_ea(symbol)
    if target is None:
        return []
    refs: list[dict[str, Any]] = []
    for xref in ida_xref.XrefsTo(target):
        func = ida_funcs.get_func(xref.frm)
        refs.append({
            "from": hex(xref.frm),
            "to": hex(target),
            "caller": ida_funcs.get_func_name(func.start_ea) if func else "",
            "type": str(xref.type),
        })
    return refs[:200]


def _decompile_function(function: str) -> dict[str, Any]:
    ea = _function_ea(function)
    if ea is None:
        return {"name": function, "pseudocode": "", "limitations": ["function not found"]}
    try:
        pseudocode = str(ida_hexrays.decompile(ea))
    except Exception as exc:
        return {"name": function, "address": hex(ea), "pseudocode": "", "limitations": [f"decompile failed: {type(exc).__name__}: {str(exc)[:200]}"]}
    return {"name": ida_funcs.get_func_name(ea), "address": hex(ea), "pseudocode": pseudocode[:20000], "limitations": []}


def _strings_near_function(function: str) -> list[dict[str, Any]]:
    ea = _function_ea(function)
    func = ida_funcs.get_func(ea) if ea is not None else None
    if func is None:
        return []
    matches: list[dict[str, Any]] = []
    strings = list(idautils.Strings()) if _idautils() else []
    for item in strings:
        for xref in ida_xref.XrefsTo(item.ea):
            if func.start_ea <= xref.frm < func.end_ea:
                matches.append({"address": hex(item.ea), "value": str(item)[:500], "xref": hex(xref.frm)})
                break
    return matches[:100]


def _callgraph_slice(function: str, depth: int) -> list[dict[str, Any]]:
    root = _function_ea(function)
    if root is None:
        return []
    seen = {root}
    frontier = [(root, 0)]
    edges: list[dict[str, Any]] = []
    while frontier:
        ea, current_depth = frontier.pop(0)
        if current_depth >= max(1, min(depth, 3)):
            continue
        func = ida_funcs.get_func(ea)
        if func is None:
            continue
        for target in _function_callees(func.start_ea, func.end_ea):
            edges.append({"caller": ida_funcs.get_func_name(func.start_ea), "callee": ida_funcs.get_func_name(target), "depth": current_depth + 1})
            if target not in seen:
                seen.add(target)
                frontier.append((target, current_depth + 1))
    return edges[:200]


def _function_callees(start: int, end: int) -> list[int]:
    callees: list[int] = []
    ea = start
    while ea < end:
        for xref in ida_xref.XrefsFrom(ea):
            target_func = ida_funcs.get_func(xref.to)
            if target_func is not None:
                callees.append(target_func.start_ea)
        ea = ida_bytes.next_head(ea, end) if _ida_bytes() else end
    return sorted(set(callees))


def _name_ea(name: str) -> int | None:
    if not name:
        return None
    ea = ida_name.get_name_ea(ida_idaapi.BADADDR, name) if _ida_idaapi() else ida_name.get_name_ea(-1, name)
    return None if ea == -1 else ea


def _function_ea(name: str) -> int | None:
    ea = _name_ea(name)
    if ea is not None:
        func = ida_funcs.get_func(ea)
        return func.start_ea if func else ea
    for index in range(ida_funcs.get_func_qty()):
        func = ida_funcs.getn_func(index)
        if ida_funcs.get_func_name(func.start_ea) == name:
            return func.start_ea
    return None


def _idautils():
    global idautils
    try:
        import idautils
        return idautils
    except Exception:
        return None


def _ida_bytes():
    global ida_bytes
    try:
        import ida_bytes
        return ida_bytes
    except Exception:
        return None


def _ida_idaapi():
    global ida_idaapi
    try:
        import ida_idaapi
        return ida_idaapi
    except Exception:
        return None


main()
