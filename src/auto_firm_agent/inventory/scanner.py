import hashlib
from pathlib import Path

from auto_firm_agent.inventory.models import Asset, Inventory

_SCRIPT_SUFFIXES = {".sh", ".cgi", ".php", ".lua", ".py", ".pl"}
_WEB_HINTS = {"www", "htdocs", "cgi-bin", "web", "html"}
_CONFIG_NAMES = {"uhttpd", "boa", "lighttpd", "nginx", "inetd.conf"}
_STARTUP_HINTS = {"init.d", "rcS", "S00", "S01", "S50", "S99"}
_ARCHIVE_SUFFIXES = {
    ".7z",
    ".bz2",
    ".gz",
    ".ipk",
    ".rar",
    ".tar",
    ".tbz2",
    ".tgz",
    ".txz",
    ".xz",
    ".zip",
}
_ARCHIVE_MULTI_SUFFIXES = {".tar.gz", ".tar.bz2", ".tar.xz"}
_ARCHIVE_MAGIC = (
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ\x00",
    b"PK\x03\x04",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!",
)


_GENERATED_DIRS = {".luabyte-output"}
_GENERATED_PREFIXES = ("auto-firm-agent-luabyte-",)


class InventoryScanner:
    def __init__(self, max_file_size_mb: int) -> None:
        self.max_bytes = max_file_size_mb * 1024 * 1024

    def scan(self, firmware_root: Path) -> Inventory:
        if not firmware_root.exists() or not firmware_root.is_dir():
            raise FileNotFoundError(firmware_root)

        assets: list[Asset] = []
        files = sorted(
            item for item in firmware_root.rglob("*")
            if (item.is_file() or item.is_symlink()) and not _is_generated_path(item, firmware_root)
        )
        for path in files:
            stat = path.lstat() if path.is_symlink() else path.stat()
            size = 0 if path.is_symlink() else stat.st_size
            kind = "file" if path.is_symlink() else ("oversized" if size > self.max_bytes else self._classify(path, firmware_root))
            assets.append(Asset(
                path=path,
                relative_path=path.relative_to(firmware_root).as_posix(),
                kind=kind,
                size=size,
                sha256=self._sha256(path) if not path.is_symlink() else "",
                mode=oct(stat.st_mode & 0o777),
                is_symlink=path.is_symlink(),
                symlink_target=path.readlink().as_posix() if path.is_symlink() else None,
            ))
        return Inventory(root=firmware_root, assets=assets)

    def _classify(self, path: Path, firmware_root: Path) -> str:
        rel_parts = set(path.relative_to(firmware_root).parts)
        name = path.name
        suffix = path.suffix.lower()
        data = path.read_bytes()[:4096] if not path.is_symlink() else b""
        if data.startswith(b"\x7fELF"):
            return "elf"
        if _is_archive(path, data):
            return "archive"
        if _is_binary(data):
            return "binary"
        if self._is_startup(path, firmware_root):
            return "startup"
        if suffix in _SCRIPT_SUFFIXES or data.startswith(b"#!"):
            return "script"
        if any(part in _WEB_HINTS for part in rel_parts):
            return "web"
        if name in _CONFIG_NAMES or suffix in {".conf", ".config"}:
            return "config"
        return "file"

    def _is_startup(self, path: Path, firmware_root: Path) -> bool:
        rel = path.relative_to(firmware_root).as_posix()
        return "/init.d/" in f"/{rel}" or path.name == "rcS" or any(path.name.startswith(prefix) for prefix in ("S00", "S01", "S50", "S99"))

    def _sha256(self, path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()


def is_generated_luabyte_path(path: Path, firmware_root: Path) -> bool:
    return any(
        part in _GENERATED_DIRS or any(part.startswith(prefix) for prefix in _GENERATED_PREFIXES)
        for part in path.relative_to(firmware_root).parts
    )


def _is_generated_path(path: Path, firmware_root: Path) -> bool:
    return is_generated_luabyte_path(path, firmware_root)


def _is_archive(path: Path, data: bytes) -> bool:
    suffix = path.suffix.lower()
    combined_suffix = "".join(path.suffixes[-2:]).lower()
    return suffix in _ARCHIVE_SUFFIXES or combined_suffix in _ARCHIVE_MULTI_SUFFIXES or data.startswith(_ARCHIVE_MAGIC)


def _is_binary(data: bytes) -> bool:
    return bool(data) and b"\x00" in data
