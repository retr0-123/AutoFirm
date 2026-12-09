from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Literal

from auto_firm_agent.emulation.models import EmulationPreflight, ElfProfile, EmulationArchitecture, EmulationTarget
from auto_firm_agent.inventory.models import Asset


_MACHINE_ARCHITECTURES: dict[int, EmulationArchitecture] = {
    3: "i386",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
}
_SERVICE_NAMES = {
    "boa",
    "busybox",
    "dropbear",
    "httpd",
    "lighttpd",
    "nginx",
    "sshd",
    "telnetd",
    "uhttpd",
}
_SERVICE_DIRS = {"bin", "sbin", "usr/bin", "usr/sbin", "www/cgi-bin"}
_LIBRARY_DIRS = ("lib", "lib64", "usr/lib", "usr/lib64")


@dataclass(frozen=True)
class _ProgramHeader:
    kind: int
    offset: int
    virtual_address: int
    file_size: int


def profile_elf(path: Path) -> ElfProfile | None:
    try:
        with path.open("rb") as stream:
            header = stream.read(64)
            if len(header) < 20 or header[:4] != b"\x7fELF":
                return None
            if header[4] not in {1, 2} or header[5] not in {1, 2}:
                return None
            byteorder = "little" if header[5] == 1 else "big"
            program_headers = _read_program_headers(stream, header, byteorder)
            if program_headers is None or not any(program_header.kind == 1 for program_header in program_headers):
                return None
            interpreter = _read_interpreter(stream, program_headers)
            dynamic_metadata, needed_libraries = _read_needed_libraries(
                stream,
                program_headers,
                is_64_bit=header[4] == 2,
                byteorder=byteorder,
            )
    except OSError:
        return None
    machine = int.from_bytes(header[18:20], byteorder)
    architecture = ("mipsel" if byteorder == "little" else "mips") if machine == 8 else _MACHINE_ARCHITECTURES.get(machine)
    if architecture is None:
        return None
    return ElfProfile(
        architecture=architecture,
        bits=32 if header[4] == 1 else 64,
        endianness=byteorder,
        interpreter=interpreter,
        needed_libraries=needed_libraries,
        dynamic_metadata=dynamic_metadata,
    )


def preflight_emulation_target(rootfs: Path, target: EmulationTarget) -> EmulationPreflight:
    root = rootfs.resolve()
    profile = profile_elf(target.path)
    if profile is None:
        return EmulationPreflight(
            target=target.path,
            status="invalid",
            limitations=["Target is not a supported ELF file."],
        )
    if profile.dynamic_metadata == "invalid":
        return EmulationPreflight(
            target=target.path,
            status="inconclusive",
            interpreter=profile.interpreter,
            needed_libraries=profile.needed_libraries,
            limitations=["ELF dynamic metadata could not be parsed safely."],
        )
    if profile.interpreter is None:
        if profile.needed_libraries:
            return EmulationPreflight(
                target=target.path,
                status="inconclusive",
                needed_libraries=profile.needed_libraries,
                limitations=["ELF declares shared libraries without a PT_INTERP loader."],
            )
        return EmulationPreflight(target=target.path, status="static")
    if not profile.interpreter.startswith("/"):
        return EmulationPreflight(
            target=target.path,
            status="invalid",
            interpreter=profile.interpreter,
            limitations=["ELF interpreter path is not absolute."],
        )
    interpreter_path = (root / profile.interpreter.lstrip("/")).resolve()
    if not _is_within(interpreter_path, root):
        return EmulationPreflight(
            target=target.path,
            status="invalid",
            interpreter=profile.interpreter,
            interpreter_path=interpreter_path,
            limitations=["ELF interpreter resolves outside the rootfs."],
        )
    if not interpreter_path.is_file():
        return EmulationPreflight(
            target=target.path,
            status="missing_interpreter",
            interpreter=profile.interpreter,
            interpreter_path=interpreter_path,
            needed_libraries=profile.needed_libraries,
            limitations=["Required ELF interpreter is missing from the rootfs."],
        )
    library_paths, missing_libraries = _resolve_libraries(root, profile.needed_libraries)
    return EmulationPreflight(
        target=target.path,
        status="missing_libraries" if missing_libraries else "ready",
        interpreter=profile.interpreter,
        interpreter_path=interpreter_path,
        needed_libraries=profile.needed_libraries,
        missing_libraries=missing_libraries,
        library_paths=library_paths,
        limitations=[] if not missing_libraries else ["Required shared libraries are missing from the rootfs."],
    )


def discover_emulation_targets(
    rootfs: Path,
    assets: list[Asset],
    max_targets: int,
) -> list[EmulationTarget]:
    root = rootfs.resolve()
    targets: list[EmulationTarget] = []
    seen_hashes: set[str] = set()
    for asset in assets:
        if asset.kind != "elf" or asset.is_symlink or asset.sha256 in seen_hashes:
            continue
        if not _is_executable(asset.mode) or _is_library(asset.relative_path):
            continue
        path = asset.path.resolve()
        if not _is_within(path, root):
            continue
        profile = profile_elf(path)
        if profile is None:
            continue
        score, reasons = _target_score(asset.relative_path)
        seen_hashes.add(asset.sha256)
        targets.append(EmulationTarget(
            path=path,
            relative_path=asset.relative_path,
            architecture=profile.architecture,
            sha256=asset.sha256,
            score=score,
            reasons=reasons,
        ))
    targets.sort(key=lambda target: (-target.score, target.relative_path))
    return targets[:max_targets]


def _target_score(relative_path: str) -> tuple[int, list[str]]:
    path = Path(relative_path)
    parent = path.parent.as_posix()
    score = 0
    reasons: list[str] = []
    if path.name.lower() in _SERVICE_NAMES:
        score += 10
        reasons.append("service_name")
    if parent in _SERVICE_DIRS:
        score += 4
        reasons.append("executable_directory")
    if "init.d" in path.parts or path.name == "init":
        score += 3
        reasons.append("startup_path")
    return score, reasons or ["executable_elf"]


def _read_program_headers(
    stream: BinaryIO,
    header: bytes,
    byteorder: str,
) -> list[_ProgramHeader] | None:
    is_64_bit = header[4] == 2
    if len(header) < (58 if is_64_bit else 46):
        return None
    phoff = int.from_bytes(header[32:40] if is_64_bit else header[28:32], byteorder)
    phentsize = int.from_bytes(header[54:56] if is_64_bit else header[42:44], byteorder)
    phnum = int.from_bytes(header[56:58] if is_64_bit else header[44:46], byteorder)
    minimum_size = 56 if is_64_bit else 32
    if phoff == 0 or phnum == 0:
        return []
    if phentsize < minimum_size or phnum > 4096:
        return None
    stream.seek(0, 2)
    file_size = stream.tell()
    if phoff > file_size or phnum * phentsize > file_size - phoff:
        return None
    headers: list[_ProgramHeader] = []
    for index in range(phnum):
        stream.seek(phoff + index * phentsize)
        program_header = stream.read(phentsize)
        if len(program_header) < minimum_size:
            return None
        offset = int.from_bytes(program_header[8:16] if is_64_bit else program_header[4:8], byteorder)
        virtual_address = int.from_bytes(program_header[16:24] if is_64_bit else program_header[8:12], byteorder)
        segment_size = int.from_bytes(program_header[32:40] if is_64_bit else program_header[16:20], byteorder)
        if offset > file_size or segment_size > file_size - offset:
            return None
        headers.append(_ProgramHeader(
            kind=int.from_bytes(program_header[0:4], byteorder),
            offset=offset,
            virtual_address=virtual_address,
            file_size=segment_size,
        ))
    return headers


def _read_interpreter(stream: BinaryIO, program_headers: list[_ProgramHeader]) -> str | None:
    interpreters = [header for header in program_headers if header.kind == 3]
    if len(interpreters) != 1:
        return None
    interpreter = interpreters[0]
    if interpreter.file_size < 2 or interpreter.file_size > 4096:
        return None
    stream.seek(interpreter.offset)
    value = stream.read(interpreter.file_size)
    if len(value) != interpreter.file_size or not value.endswith(b"\x00"):
        return None
    try:
        return value[:-1].decode("utf-8")
    except UnicodeDecodeError:
        return None


def _read_needed_libraries(
    stream: BinaryIO,
    program_headers: list[_ProgramHeader],
    *,
    is_64_bit: bool,
    byteorder: str,
) -> tuple[Literal["parsed", "absent", "invalid"], list[str]]:
    dynamic_headers = [header for header in program_headers if header.kind == 2]
    if not dynamic_headers:
        return "absent", []
    entry_size = 16 if is_64_bit else 8
    needed_offsets: list[int] = []
    string_address: int | None = None
    string_size: int | None = None
    terminated = False
    for dynamic in dynamic_headers:
        if dynamic.file_size % entry_size or dynamic.file_size // entry_size > 4096:
            return "invalid", []
        stream.seek(dynamic.offset)
        data = stream.read(dynamic.file_size)
        if len(data) != dynamic.file_size:
            return "invalid", []
        for offset in range(0, len(data), entry_size):
            tag_size = 8 if is_64_bit else 4
            tag = int.from_bytes(data[offset:offset + tag_size], byteorder)
            value = int.from_bytes(data[offset + tag_size:offset + entry_size], byteorder)
            if tag == 0:
                terminated = True
                break
            if tag == 1:
                needed_offsets.append(value)
            elif tag == 5:
                string_address = value
            elif tag == 10:
                string_size = value
    if not terminated:
        return "invalid", []
    if not needed_offsets:
        return "parsed", []
    if string_address is None or string_size is None or string_size > 16 * 1024 * 1024:
        return "invalid", []
    string_offset = _virtual_address_to_offset(program_headers, string_address, string_size)
    if string_offset is None:
        return "invalid", []
    stream.seek(string_offset)
    string_table = stream.read(string_size)
    if len(string_table) != string_size:
        return "invalid", []
    libraries: list[str] = []
    for offset in needed_offsets:
        if offset >= len(string_table):
            return "invalid", []
        end = string_table.find(b"\x00", offset)
        if end < 0:
            return "invalid", []
        try:
            libraries.append(string_table[offset:end].decode("utf-8"))
        except UnicodeDecodeError:
            return "invalid", []
    return "parsed", list(dict.fromkeys(libraries))


def _virtual_address_to_offset(
    program_headers: list[_ProgramHeader],
    virtual_address: int,
    size: int,
) -> int | None:
    for header in program_headers:
        if header.kind != 1 or virtual_address < header.virtual_address:
            continue
        relative = virtual_address - header.virtual_address
        if relative <= header.file_size and size <= header.file_size - relative:
            return header.offset + relative
    return None


def _resolve_libraries(rootfs: Path, libraries: list[str]) -> tuple[dict[str, Path], list[str]]:
    resolved: dict[str, Path] = {}
    missing: list[str] = []
    for library in libraries:
        candidates = _library_candidates(rootfs, library)
        match = next((candidate for candidate in candidates if candidate.is_file() and _is_within(candidate, rootfs)), None)
        if match is None:
            missing.append(library)
        else:
            resolved[library] = match
    return resolved, missing


def _library_candidates(rootfs: Path, library: str) -> list[Path]:
    if "/" in library:
        return [(rootfs / library.lstrip("/")).resolve()]
    candidates: list[Path] = []
    for relative_dir in _LIBRARY_DIRS:
        base = rootfs / relative_dir
        candidates.append((base / library).resolve())
        if base.is_dir():
            candidates.extend((child / library).resolve() for child in sorted(base.iterdir()) if child.is_dir())
    return candidates


def _is_executable(mode: str) -> bool:
    try:
        return bool(int(mode, 8) & 0o111)
    except ValueError:
        return False


def _is_library(relative_path: str) -> bool:
    path = Path(relative_path)
    return any(part in {"lib", "lib32", "lib64"} for part in path.parts[:-1]) or ".so" in path.name


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False
