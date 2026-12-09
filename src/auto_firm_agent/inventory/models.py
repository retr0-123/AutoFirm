from pathlib import Path

from pydantic import BaseModel


class Asset(BaseModel):
    path: Path
    relative_path: str
    kind: str
    size: int
    sha256: str
    mode: str
    is_symlink: bool = False
    symlink_target: str | None = None


class Inventory(BaseModel):
    root: Path
    assets: list[Asset]
