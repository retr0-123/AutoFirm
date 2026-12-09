import json
import os
import sys

DANGEROUS_NAMES = {"system", "popen", "execve", "strcpy", "strcat", "sprintf", "memcpy", "gets", "scanf"}


def main() -> None:
    output = _output_path()
    result = {
        "binary": "",
        "functions": [],
        "imports": [],
        "strings": [],
        "dangerous_xrefs": [],
        "pseudocode": [],
        "limitations": [],
    }
    try:
        import ida_funcs
        import ida_hexrays
        import ida_name
        import ida_nalt
        import idautils

        result["binary"] = ida_nalt.get_input_file_path()
        for ea in idautils.Functions():
            name = ida_funcs.get_func_name(ea)
            result["functions"].append({"name": name, "address": hex(ea)})
        imports = []
        for index in range(ida_nalt.get_import_module_qty()):
            ida_nalt.enum_import_names(index, lambda ea, name, ordinal: imports.append(name or hex(ea)) or True)
        result["imports"] = imports
        result["strings"] = [str(item) for item in idautils.Strings()]
        hexrays_available = ida_hexrays.init_hexrays_plugin()
        for name in DANGEROUS_NAMES:
            ea = ida_name.get_name_ea(0, name)
            if ea == 0xFFFFFFFFFFFFFFFF:
                continue
            for xref in idautils.XrefsTo(ea):
                caller = ida_funcs.get_func(xref.frm)
                caller_name = ida_funcs.get_func_name(caller.start_ea) if caller else ""
                result["dangerous_xrefs"].append({"sink": name, "caller": caller_name, "address": hex(xref.frm)})
                if hexrays_available and caller:
                    try:
                        result["pseudocode"].append({"function": caller_name, "text": str(ida_hexrays.decompile(caller.start_ea))[:4000]})
                    except Exception as exc:
                        result["limitations"].append(f"decompile failed for {caller_name}: {exc}")
        if not hexrays_available:
            result["limitations"].append("hexrays unavailable")
    except Exception as exc:
        result["limitations"].append(f"ida api unavailable: {exc}")
    with open(output, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)


def _output_path() -> str:
    env_output = os.environ.get("AFA_IDA_OUTPUT")
    if env_output:
        return env_output
    for index, arg in enumerate(sys.argv):
        if arg == "--out" and index + 1 < len(sys.argv):
            return sys.argv[index + 1]
        if arg.startswith("--out="):
            return arg.split("=", 1)[1]
    return sys.argv[-1]


if __name__ == "__main__":
    main()
