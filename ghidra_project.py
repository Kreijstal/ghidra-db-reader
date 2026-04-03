#!/usr/bin/env python3
"""Python translation of Ghidra project loading logic.

This module translates the core Ghidra Java classes for project management
into pure Python (stdlib-only).  It covers the same logical flow as:

  - ProjectLocator        (Framework/Project/.../model/ProjectLocator.java)
  - GhidraURL             (Framework/Project/.../protocol/ghidra/GhidraURL.java)
  - ProjectLock           (Framework/Project/.../data/ProjectLock.java)
  - DefaultProjectData    (Framework/Project/.../data/DefaultProjectData.java)
  - DefaultProject        (Framework/Project/.../project/DefaultProject.java)
  - DefaultProjectManager (Framework/Project/.../project/DefaultProjectManager.java)
  - GhidraFolder          (Framework/Project/.../data/GhidraFolder.java)
  - GhidraFile            (Framework/Project/.../data/GhidraFile.java)
  - LocalFileSystem       (Framework/FileSystem/.../local/LocalFileSystem.java)
  - DomainFileIndex       (Framework/Project/.../data/DomainFileIndex.java)

Usage
-----
    from ghidra_project import GhidraProject

    # Open an existing project
    project = GhidraProject.open("/home/kreijstal/git/seclab", "ghidraproject")

    # Inspect project metadata
    print(project.name)
    print(project.owner)
    print(project.workspace)

    # Walk the folder tree
    root = project.root_folder
    for child in root.children:
        print(child.name, child.is_folder)

    # Close when done
    project.close()

All operations are read-only; no project files are modified.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Iterator
from urllib.parse import quote, unquote, urlparse

# ---------------------------------------------------------------------------
# Constants (mirroring Java constants)
# ---------------------------------------------------------------------------

PROJECT_FILE_SUFFIX = ".gpr"
PROJECT_DIR_SUFFIX = ".rep"
LOCK_FILE_SUFFIX = ".lock"

# Sub-directories inside the .rep directory
INDEXED_DATA_FOLDER_NAME = "idata"
USER_FOLDER_NAME = "user"
VERSIONED_FOLDER_NAME = "versioned"

# Index file markers
INDEX_VERSION_PREFIX = "VERSION="
INDEX_MD5_PREFIX = "MD5:"
INDEX_NEXT_ID_PREFIX = "NEXT-ID:"

# LocalBufferFile constants
LOCALBUFFER_MAGIC = 0x2F30312C34292C2A
LOCALBUFFER_HEADER_FORMAT_VERSION = 1
LOCALBUFFER_PREFIX_SIZE = 5
EMPTY_BUFFER_FLAG = 0x01

# Ghidra URL protocol
GHIDRA_PROTOCOL = "ghidra"

# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------


def _read_exact(handle: BinaryIO, size: int) -> bytes:
    data = handle.read(size)
    if len(data) != size:
        raise EOFError(f"expected {size} bytes, got {len(data)}")
    return data


def _read_be_i32(handle: BinaryIO) -> int:
    return struct.unpack(">i", _read_exact(handle, 4))[0]


def _read_be_i64(handle: BinaryIO) -> int:
    return struct.unpack(">q", _read_exact(handle, 8))[0]


def _coerce_property_value(value_type: str | None, raw_value: str | None) -> Any:
    """Coerce a .prp property value to a Python type (mirrors SaveState)."""
    if raw_value is None:
        return None
    if value_type == "int":
        try:
            return int(raw_value)
        except ValueError:
            return raw_value
    if value_type == "long":
        try:
            return int(raw_value)
        except ValueError:
            return raw_value
    if value_type == "boolean":
        return raw_value.lower() == "true"
    if value_type == "double":
        try:
            return float(raw_value)
        except ValueError:
            return raw_value
    return raw_value


def _element_to_dict(elem: ET.Element) -> dict[str, Any]:
    """Recursively convert an XML element to a dict."""
    children = [_element_to_dict(c) for c in list(elem)]
    text = (elem.text or "").strip()
    result: dict[str, Any] = {"tag": elem.tag, "attributes": dict(elem.attrib)}
    if text:
        result["text"] = text
    if children:
        result["children"] = children
    return result


# ---------------------------------------------------------------------------
# NamingUtilities.checkName (simplified)
# ---------------------------------------------------------------------------

# Characters not allowed in file/folder names inside a Ghidra project
_INVALID_NAME_CHARS = set('/\\:*?"<>|')


def _check_name(name: str, context: str = "Name") -> None:
    """Validate a project/folder/file name like NamingUtilities.checkName()."""
    if not name:
        raise ValueError(f"{context} must not be empty")
    bad = _INVALID_NAME_CHARS & set(name)
    if bad:
        raise ValueError(f"{context} contains invalid characters: {bad}")
    if name in (".", ".."):
        raise ValueError(f"{context} must not be '.' or '..'")


def _check_project_name(name: str) -> None:
    """Validate a Ghidra project name."""
    _check_name(name, "Project name")


# ---------------------------------------------------------------------------
# GhidraURL (translated from GhidraURL.java)
# ---------------------------------------------------------------------------


class GhidraURLBuilder:
    """Utility for building and parsing Ghidra URLs (ghidra:/path/projectName).

    Java source: Ghidra/Framework/Project/.../protocol/ghidra/GhidraURL.java
    """

    @staticmethod
    def check_local_absolute_path(absolute_path: str, is_directory: bool) -> str:
        """Normalise an absolute path for use in a local Ghidra URL.

        Mirrors GhidraURL.checkLocalAbsolutePath().
        """
        path = absolute_path.replace("\\", "/")

        # Windows drive path like C:/ or /C:/a/b
        drive_match = re.match(r"^[/]{0,1}[A-Za-z]:(/.*)?$", path)
        if drive_match:
            if not path.startswith("/"):
                path = "/" + path
            if len(path) == 3:  # e.g. '/C:'
                path += "/"
            # Validate each path element
            scan_index = 4
        elif not path.startswith("/"):
            raise ValueError(f"Absolute path required: {absolute_path}")
        else:
            scan_index = 1

        _validate_project_path(path, scan_index)

        if is_directory and not path.endswith("/"):
            path += "/"
        return path

    @staticmethod
    def make_url(dir_path: str, project_name: str,
                 project_file_path: str | None = None,
                 ref: str | None = None) -> str:
        """Create a Ghidra URL string.

        Form: ghidra:/normalized/dir/path/projectName[?/folder/path][#ref]
        """
        _check_project_name(project_name)
        path = GhidraURLBuilder.check_local_absolute_path(dir_path, True)
        path += project_name

        url = f"{GHIDRA_PROTOCOL}:{path}"
        if project_file_path:
            if not project_file_path.startswith("/"):
                raise ValueError("project_file_path must start with '/'")
            url += "?" + project_file_path
        if ref:
            url += "#" + ref
        return url

    @staticmethod
    def parse_url(url_str: str) -> dict[str, str | None]:
        """Parse a ghidra: URL into its components.

        Returns dict with keys: location, name, content_path, ref
        """
        if not url_str.startswith(GHIDRA_PROTOCOL + ":"):
            raise ValueError(f"Not a Ghidra URL: {url_str}")

        rest = url_str[len(GHIDRA_PROTOCOL) + 1:]  # strip 'ghidra:'

        # Split off fragment (ref)
        ref: str | None = None
        if "#" in rest:
            rest, ref = rest.split("#", 1)
            ref = unquote(ref)

        # Split off query (content path)
        content_path: str | None = None
        if "?" in rest:
            rest, content_path = rest.split("?", 1)
            content_path = unquote(content_path)

        # rest is now the project path: /dir/path/projectName
        # or ////server/share/projectName (UNC)
        if rest.startswith("////"):
            # UNC path - strip two slashes for filesystem path
            rest = rest[2:]

        # Split into directory and project name
        idx = rest.rfind("/")
        if idx <= 0:
            raise ValueError(f"Invalid Ghidra URL path: {rest}")

        location = rest[:idx]
        name = rest[idx + 1:]

        # Normalise location: remove leading slash for filesystem use
        # (Java prepends '/' to Windows drive letters for URL form)
        fs_location = location
        if fs_location.startswith("/") and len(fs_location) > 2 and fs_location[2] == ":":
            # Windows path: /C:/foo -> C:/foo
            fs_location = fs_location[1:]

        return {
            "location": fs_location,
            "name": name,
            "content_path": content_path,
            "ref": ref,
        }


def _validate_project_path(path: str, start_index: int) -> None:
    """Validate each path element in a project path."""
    sub = path[start_index:]
    if sub:
        for part in sub.split("/"):
            if part:
                _check_name(part)


# ---------------------------------------------------------------------------
# ProjectLocator (translated from ProjectLocator.java)
# ---------------------------------------------------------------------------


@dataclass
class ProjectLocator:
    """Lightweight descriptor of a local Ghidra project storage location.

    Java source: Ghidra/Framework/Project/.../model/ProjectLocator.java
    """

    location: str   # absolute path to parent directory
    name: str       # project name (without .gpr suffix)

    def __post_init__(self) -> None:
        _check_project_name(self.name)
        # Strip .gpr suffix if present
        if self.name.endswith(PROJECT_FILE_SUFFIX):
            self.name = self.name[: -len(PROJECT_FILE_SUFFIX)]
        # Normalise path
        self.location = self.location.replace("\\", "/")

    @property
    def marker_file(self) -> Path:
        """The .gpr marker file path."""
        return Path(self.location) / (self.name + PROJECT_FILE_SUFFIX)

    @property
    def project_dir(self) -> Path:
        """The .rep project directory path."""
        return Path(self.location) / (self.name + PROJECT_DIR_SUFFIX)

    @property
    def lock_file(self) -> Path:
        """The .lock file path."""
        return Path(self.location) / (self.name + LOCK_FILE_SUFFIX)

    @property
    def url(self) -> str:
        """Ghidra URL for this project."""
        return GhidraURLBuilder.make_url(self.location, self.name)

    def exists(self) -> bool:
        """Check if both marker file and project directory exist."""
        return self.marker_file.is_file() and self.project_dir.is_dir()

    def check_existence(self) -> None:
        """Verify project exists, raising FileNotFoundError if not."""
        if not self.marker_file.is_file():
            raise FileNotFoundError(
                f"Project marker file not found: {self.marker_file}"
            )
        if not self.project_dir.is_dir():
            raise FileNotFoundError(
                f"Project directory not found: {self.project_dir}"
            )

    def check_location_existence(self) -> None:
        """Verify the parent directory exists for creating a new project."""
        parent = Path(self.location)
        if not parent.is_dir():
            raise FileNotFoundError(f"Project location not found: {parent}")

    @classmethod
    def from_path(cls, project_path: str) -> ProjectLocator:
        """Create a ProjectLocator from a filesystem path.

        Accepts paths with or without .gpr/.rep suffixes.
        """
        p = Path(project_path)
        name = p.name
        location = str(p.parent)

        # Strip suffixes
        if name.endswith(PROJECT_FILE_SUFFIX):
            name = name[: -len(PROJECT_FILE_SUFFIX)]
        elif name.endswith(PROJECT_DIR_SUFFIX):
            name = name[: -len(PROJECT_DIR_SUFFIX)]
            location = str(p.parent)

        return cls(location=location, name=name)

    @classmethod
    def from_url(cls, url_str: str) -> ProjectLocator:
        """Create a ProjectLocator from a ghidra: URL."""
        parts = GhidraURLBuilder.parse_url(url_str)
        return cls(location=parts["location"], name=parts["name"])

    def __str__(self) -> str:
        return self.url

    def __repr__(self) -> str:
        return f"ProjectLocator(location={self.location!r}, name={self.name!r})"


# ---------------------------------------------------------------------------
# ProjectLock (translated from ProjectLock.java)
# ---------------------------------------------------------------------------


@dataclass
class ProjectLockInfo:
    """Information about a project lock."""
    locked: bool
    pid: int | None = None
    user: str | None = None
    host: str | None = None
    timestamp: str | None = None
    raw_content: str = ""


class ProjectLock:
    """Manages project lock files to prevent concurrent access.

    Java source: Ghidra/Framework/Project/.../data/ProjectLock.java

    Lock file format:
        <pid> <user> <host> <timestamp>
    """

    def __init__(self, locator: ProjectLocator):
        self.locator = locator
        self.lock_path = locator.lock_file

    def is_locked(self) -> bool:
        """Check if the project is currently locked."""
        if not self.lock_path.exists():
            return False
        try:
            content = self.lock_path.read_text(encoding="utf-8").strip()
            return len(content) > 0
        except OSError:
            return False

    def get_lock_info(self) -> ProjectLockInfo:
        """Read lock file contents."""
        if not self.lock_path.exists():
            return ProjectLockInfo(locked=False)
        try:
            content = self.lock_path.read_text(encoding="utf-8").strip()
            if not content:
                return ProjectLockInfo(locked=False)
            parts = content.split()
            info = ProjectLockInfo(
                locked=True,
                raw_content=content,
            )
            if len(parts) >= 1:
                try:
                    info.pid = int(parts[0])
                except ValueError:
                    pass
            if len(parts) >= 2:
                info.user = parts[1]
            if len(parts) >= 3:
                info.host = parts[2]
            if len(parts) >= 4:
                info.timestamp = parts[3]
            return info
        except OSError:
            return ProjectLockInfo(locked=False)

    def can_force_lock(self) -> bool:
        """Check if we can force-acquire the lock (i.e., lock file exists)."""
        return self.lock_path.exists()


# ---------------------------------------------------------------------------
# PropertyFile / SaveState parser (translated from PropertyFile.java)
# ---------------------------------------------------------------------------


@dataclass
class PropertyState:
    """A single property state entry."""
    name: str
    type: str | None
    raw_value: str | None
    value: Any


class PropertyFile:
    """Parser for Ghidra .prp XML property files.

    Java source: Various SaveState / PropertyFile implementations.

    XML format:
        <?xml version="1.0" encoding="UTF-8"?>
        <FILE_INFO>
            <BASIC_INFO>
                <STATE NAME="..." TYPE="..." VALUE="..." />
            </BASIC_INFO>
        </FILE_INFO>
    """

    def __init__(self, path: Path):
        self.path = path
        self.states: list[PropertyState] = []
        self.state_map: dict[str, Any] = {}
        self._parse()

    def _parse(self) -> None:
        root = ET.parse(self.path).getroot()
        if root.tag != "FILE_INFO":
            raise ValueError(f"Unexpected property root tag: {root.tag}")

        basic_info = root.find("BASIC_INFO")
        if basic_info is None:
            raise ValueError(f"Missing BASIC_INFO in {self.path}")

        for state_elem in basic_info.findall("STATE"):
            name = state_elem.attrib.get("NAME", "")
            value_type = state_elem.attrib.get("TYPE")
            raw_value = state_elem.attrib.get("VALUE")
            coerced = _coerce_property_value(value_type, raw_value)
            item = PropertyState(
                name=name, type=value_type, raw_value=raw_value, value=coerced
            )
            self.states.append(item)
            self.state_map[name] = coerced

    def get_string(self, key: str, default: str | None = None) -> str | None:
        val = self.state_map.get(key, default)
        return str(val) if val is not None else default

    def get_int(self, key: str, default: int | None = None) -> int | None:
        val = self.state_map.get(key, default)
        if val is None:
            return default
        try:
            return int(val)
        except (ValueError, TypeError):
            return default

    def __repr__(self) -> str:
        return f"PropertyFile({self.path}, {len(self.states)} states)"


# ---------------------------------------------------------------------------
# LocalBufferFile reader (translated from LocalBufferFile.java)
# ---------------------------------------------------------------------------


@dataclass
class BufferHeader:
    """Header of a .gbf/.grf LocalBufferFile."""
    magic: str
    file_id: int
    header_format_version: int
    block_size: int
    buffer_size: int
    first_free_buffer_index: int
    parameters: dict[str, int]
    file_size: int
    buffer_count: int
    free_indexes: list[int]
    inferred_kind: str  # 'buffer-file', 'recovery-file', 'version-file'


@dataclass
class BlockPrefix:
    """Prefix of a single data block within a buffer file."""
    buffer_index: int
    flags: int
    empty: bool
    stored_id: int


def _buffer_offset(block_size: int, buffer_index: int) -> int:
    return (buffer_index + 1) * block_size


def parse_buffer_file(path: Path, sample_blocks: int = 0) -> dict[str, Any]:
    """Parse a .gbf or .grf LocalBufferFile.

    Java source: Framework/FileSystem/.../local/LocalBufferFile.java
    """
    file_size = path.stat().st_size
    with path.open("rb") as f:
        magic = _read_be_i64(f)
        if magic != LOCALBUFFER_MAGIC:
            raise ValueError(f"Bad LocalBufferFile magic: 0x{magic:016x}")

        file_id = _read_be_i64(f)
        header_format_version = _read_be_i32(f)
        if header_format_version != LOCALBUFFER_HEADER_FORMAT_VERSION:
            raise ValueError(
                f"Unsupported LocalBufferFile version: {header_format_version}"
            )

        block_size = _read_be_i32(f)
        buffer_size = block_size - LOCALBUFFER_PREFIX_SIZE
        first_free = _read_be_i32(f)
        param_count = _read_be_i32(f)

        parameters: dict[str, int] = {}
        for _ in range(param_count):
            name_len = _read_be_i32(f)
            name = _read_exact(f, name_len).decode("utf-8")
            value = _read_be_i32(f)
            parameters[name] = value

        if block_size <= 0 or buffer_size <= 0:
            raise ValueError(f"Invalid block size: {block_size}")
        if file_size % block_size != 0:
            raise ValueError(
                f"File size {file_size} not aligned to block size {block_size}"
            )

        buffer_count = file_size // block_size - 1

        # Walk the free list
        free_indexes: list[int] = []
        seen: set[int] = set()
        next_idx = first_free
        while next_idx >= 0:
            if next_idx in seen:
                raise ValueError(f"Free-list cycle at index {next_idx}")
            if next_idx > buffer_count:
                raise ValueError(
                    f"Free-list index {next_idx} exceeds buffer count {buffer_count}"
                )
            seen.add(next_idx)
            free_indexes.append(next_idx)
            f.seek(_buffer_offset(block_size, next_idx))
            flags = ord(_read_exact(f, 1))
            if (flags & EMPTY_BUFFER_FLAG) == 0:
                raise ValueError(f"Free buffer {next_idx} not marked empty")
            next_idx = _read_be_i32(f)

        # Infer file kind from parameter names
        if any(n.startswith("~RF.") for n in parameters):
            kind = "recovery-file"
        elif any(n.startswith("~VF.") for n in parameters):
            kind = "version-file"
        else:
            kind = "buffer-file"

        header = BufferHeader(
            magic=f"0x{magic:016x}",
            file_id=file_id,
            header_format_version=header_format_version,
            block_size=block_size,
            buffer_size=buffer_size,
            first_free_buffer_index=first_free,
            parameters=parameters,
            file_size=file_size,
            buffer_count=buffer_count,
            free_indexes=free_indexes,
            inferred_kind=kind,
        )

        # Optionally sample block prefixes
        prefixes: list[BlockPrefix] = []
        if sample_blocks > 0:
            for bi in range(min(buffer_count, sample_blocks)):
                f.seek(_buffer_offset(block_size, bi))
                flags = ord(_read_exact(f, 1))
                stored_id = _read_be_i32(f)
                prefixes.append(BlockPrefix(
                    buffer_index=bi,
                    flags=flags,
                    empty=(flags & EMPTY_BUFFER_FLAG) != 0,
                    stored_id=stored_id,
                ))

    return {
        "header": header,
        "sample_prefixes": prefixes,
    }


# ---------------------------------------------------------------------------
# DomainFileIndex (translated from DomainFileIndex.java)
# ---------------------------------------------------------------------------


@dataclass
class IndexFolder:
    """A folder entry from the index file."""
    path: str  # absolute path within the project, e.g. "/", "/subfolder"


@dataclass
class IndexItem:
    """A file/folder item entry from the index file."""
    folder: str | None       # parent folder path
    storage_name: str | None  # hex storage ID (e.g. "00000001")
    name: str | None          # display name
    file_id: str | None = None  # numeric file ID (index version >= 1)


class DomainFileIndex:
    """Parser for the ~index.dat file.

    Java source: Framework/Project/.../data/DomainFileIndex.java

    Format:
        VERSION=<n>
        MD5:<hash>
        /folder/path
          storageName:displayName:fileId
        NEXT-ID:<hex>
    """

    def __init__(self, path: Path):
        self.path = path
        self.version: int = 0
        self.md5_in_file: str | None = None
        self.md5_computed: str | None = None
        self.next_id: int | None = None
        self.folders: list[IndexFolder] = []
        self.items: list[IndexItem] = []
        self._parse()

    def _parse(self) -> None:
        lines = self.path.read_text(encoding="utf-8").splitlines()
        if not lines:
            raise ValueError("Empty index file")

        cursor = 0
        if lines[0].startswith(INDEX_VERSION_PREFIX):
            self.version = int(lines[0][len(INDEX_VERSION_PREFIX):])
            cursor = 1

        current_folder: str | None = None
        last_digested_line: str | None = None

        while cursor < len(lines):
            line = lines[cursor]
            cursor += 1

            if line.startswith(INDEX_MD5_PREFIX):
                self.md5_in_file = line[len(INDEX_MD5_PREFIX):]
                continue

            if line.startswith(INDEX_NEXT_ID_PREFIX):
                hex_id = line[len(INDEX_NEXT_ID_PREFIX):]
                self.next_id = int(hex_id, 16)
                last_digested_line = line
                continue

            if line.startswith("/"):
                current_folder = line
                self.folders.append(IndexFolder(path=line))
                last_digested_line = line
                continue

            if line.startswith("  "):
                entry = line[2:]
                parts = entry.split(":")
                item = IndexItem(
                    folder=current_folder,
                    storage_name=parts[0] if parts else None,
                    name=parts[1] if len(parts) > 1 else None,
                )
                if self.version >= 1 and len(parts) > 2:
                    item.file_id = parts[2]
                self.items.append(item)
                last_digested_line = entry
                continue

            raise ValueError(f"Unrecognized index line: {line!r}")

        # Compute MD5 for integrity check (Ghidra uses last digested line)
        if last_digested_line is not None:
            self.md5_computed = hashlib.md5(
                last_digested_line.encode()
            ).hexdigest().upper()

    @property
    def md5_matches(self) -> bool | None:
        if self.md5_in_file is None or self.md5_computed is None:
            return None
        return self.md5_in_file.upper() == self.md5_computed.upper()

    def __repr__(self) -> str:
        return (
            f"DomainFileIndex({len(self.folders)} folders, "
            f"{len(self.items)} items, version={self.version})"
        )


# ---------------------------------------------------------------------------
# GhidraFileSystem (translated from LocalFileSystem.java)
# ---------------------------------------------------------------------------


@dataclass
class FSItem:
    """An item (file or folder) in the Ghidra indexed filesystem."""
    storage_name: str     # hex ID used in filesystem
    display_name: str     # human-readable name
    is_folder: bool
    parent_path: str      # parent folder path
    properties: dict[str, Any] = field(default_factory=dict)
    data_dir: Path | None = None  # path to ~storage_name.db directory


@dataclass
class FSFolder:
    """A folder in the Ghidra indexed filesystem."""
    path: str
    items: list[FSItem] = field(default_factory=list)
    properties: dict[str, Any] = field(default_factory=dict)


class GhidraFileSystem:
    """Reads the indexed filesystem from .prp files and buffer directories.

    Java source: Framework/FileSystem/.../local/LocalFileSystem.java

    The indexed data folder (idata/) contains:
      - <XX>/NNNNNNNN.prp  - property files for each item
      - <XX>/~NNNNNNNN.db/ - buffer directories with .gbf/.grf files
    """

    def __init__(self, idata_dir: Path):
        self.idata_dir = idata_dir
        self.items: dict[str, FSItem] = {}   # keyed by storage_name
        self.folders: dict[str, FSFolder] = {}  # keyed by path
        self._scan()

    def _scan(self) -> None:
        """Scan all .prp files in the idata directory."""
        if not self.idata_dir.is_dir():
            return

        for prp_path in sorted(self.idata_dir.rglob("*.prp")):
            try:
                props = PropertyFile(prp_path)
            except Exception:
                continue

            storage_name = prp_path.stem
            display_name = props.get_string("NAME", storage_name)
            parent = props.get_string("PARENT", "/")
            content_type = props.get_string("CONTENT_TYPE")
            file_id = props.get_string("FILE_ID")
            file_type = props.get_string("FILE_TYPE")
            read_only = props.state_map.get("READ_ONLY", False)

            is_folder = content_type == "FOLDER"

            item = FSItem(
                storage_name=storage_name,
                display_name=display_name,
                is_folder=is_folder,
                parent_path=parent,
                properties={
                    "NAME": display_name,
                    "PARENT": parent,
                    "CONTENT_TYPE": content_type,
                    "FILE_ID": file_id,
                    "FILE_TYPE": file_type,
                    "READ_ONLY": read_only,
                },
            )

            # Check for associated data directory
            data_dir = prp_path.parent / f"~{storage_name}.db"
            if data_dir.is_dir():
                item.data_dir = data_dir

            self.items[storage_name] = item

            # Register folder
            if is_folder:
                if parent not in self.folders:
                    self.folders[parent] = FSFolder(path=parent)
                self.folders[parent].items.append(item)
                self.folders[display_name] = FSFolder(
                    path=display_name,
                    properties=dict(props.state_map),
                )
            else:
                if parent not in self.folders:
                    self.folders[parent] = FSFolder(path=parent)
                self.folders[parent].items.append(item)

    def get_root_items(self) -> list[FSItem]:
        """Get items at the root level (parent is '/')."""
        return [
            item for item in self.items.values()
            if item.parent_path == "/"
        ]

    def get_children(self, folder_path: str) -> list[FSItem]:
        """Get items in a specific folder."""
        return [
            item for item in self.items.values()
            if item.parent_path == folder_path
        ]

    def get_item_by_name(self, storage_name: str) -> FSItem | None:
        return self.items.get(storage_name)

    def __repr__(self) -> str:
        return (
            f"GhidraFileSystem({len(self.items)} items, "
            f"{len(self.folders)} folders)"
        )


# ---------------------------------------------------------------------------
# ProjectState (translated from DefaultProject.restore())
# ---------------------------------------------------------------------------


@dataclass
class ProjectState:
    """Parsed projectState XML file.

    Java source: DefaultProject.restore()
    """
    active_workspace: str | None = None
    workspaces: list[dict[str, str]] = field(default_factory=list)
    display_data: dict[str, Any] = field(default_factory=dict)
    raw_xml: dict[str, Any] | None = None

    @classmethod
    def from_file(cls, path: Path) -> ProjectState:
        if not path.exists():
            return cls()

        root = ET.parse(path).getroot()
        if root.tag != "PROJECT":
            raise ValueError(f"Unexpected projectState root tag: {root.tag}")

        state = cls(raw_xml=_element_to_dict(root))

        # Parse display data
        display_elem = root.find("PROJECT_DATA_XML_NAME")
        if display_elem is not None:
            state.display_data = dict(display_elem.attrib)

        # Parse tool manager / workspaces
        tool_mgr = root.find("TOOL_MANAGER")
        if tool_mgr is not None:
            state.active_workspace = tool_mgr.attrib.get("ACTIVE_WORKSPACE")
            for ws in tool_mgr.findall("WORKSPACE"):
                state.workspaces.append(dict(ws.attrib))

        return state


# ---------------------------------------------------------------------------
# GhidraProject (translated from DefaultProject + DefaultProjectManager)
# ---------------------------------------------------------------------------


@dataclass
class GhidraProjectInfo:
    """Summary information about a Ghidra project."""
    name: str
    location: str
    owner: str | None = None
    active_workspace: str | None = None
    is_locked: bool = False
    lock_info: ProjectLockInfo | None = None
    marker_file: str | None = None
    project_dir: str | None = None
    url: str | None = None
    file_count: int = 0
    folder_count: int = 0
    buffer_file_count: int = 0
    recovery_file_count: int = 0
    index_version: int | None = None
    index_md5_matches: bool | None = None


class GhidraProject:
    """High-level interface to a Ghidra project.

    Translates the combined logic of:
      - DefaultProjectManager.openProject()
      - DefaultProject constructor + restore()
      - DefaultProjectData constructor

    Usage:
        project = GhidraProject.open("/path/to", "projectname")
        print(project.info)
        for item in project.root_folder_items:
            print(item.display_name, item.is_folder)
        project.close()
    """

    def __init__(
        self,
        locator: ProjectLocator,
        read_only: bool = True,
        reset_owner: bool = False,
    ):
        self.locator = locator
        self.read_only = read_only
        self._closed = False

        # Core paths
        self.project_dir = locator.project_dir
        self.marker_file = locator.marker_file
        self.lock_file = locator.lock_file

        # Subdirectories
        self.idata_dir = self.project_dir / INDEXED_DATA_FOLDER_NAME
        self.user_dir = self.project_dir / USER_FOLDER_NAME
        self.versioned_dir = self.project_dir / VERSIONED_FOLDER_NAME

        # Parsed components
        self.project_properties: PropertyFile | None = None
        self.project_state: ProjectState | None = None
        self.file_index: DomainFileIndex | None = None
        self.file_system: GhidraFileSystem | None = None
        self.lock: ProjectLock | None = None

        # Load everything
        self._load()

    def _load(self) -> None:
        """Load all project components (mirrors DefaultProject + DefaultProjectData)."""
        # 1. Verify existence (ProjectLocator.checkProjectExistence)
        self.locator.check_existence()

        # 2. Check lock status
        self.lock = ProjectLock(self.locator)

        # 3. Parse project.prp (owner info, etc.)
        prp_path = self.project_dir / "project.prp"
        if prp_path.exists():
            self.project_properties = PropertyFile(prp_path)

        # 4. Parse projectState (workspace, tool config)
        state_path = self.project_dir / "projectState"
        if state_path.exists():
            self.project_state = ProjectState.from_file(state_path)

        # 5. Parse index file
        index_path = self.project_dir / "~index.dat"
        if index_path.exists():
            self.file_index = DomainFileIndex(index_path)

        # 6. Build filesystem from idata
        if self.idata_dir.exists():
            self.file_system = GhidraFileSystem(self.idata_dir)

    @property
    def name(self) -> str:
        return self.locator.name

    @property
    def owner(self) -> str | None:
        if self.project_properties:
            return self.project_properties.get_string("OWNER")
        return None

    @property
    def workspace(self) -> str | None:
        if self.project_state:
            return self.project_state.active_workspace
        return None

    @property
    def root_folder_items(self) -> list[FSItem]:
        """Get items at the root of the project filesystem."""
        if self.file_system:
            return self.file_system.get_root_items()
        return []

    @property
    def is_locked(self) -> bool:
        if self.lock:
            return self.lock.is_locked()
        return False

    def get_lock_info(self) -> ProjectLockInfo | None:
        if self.lock:
            return self.lock.get_lock_info()
        return None

    def get_info(self) -> GhidraProjectInfo:
        """Get a summary of the project."""
        info = GhidraProjectInfo(
            name=self.name,
            location=self.locator.location,
            owner=self.owner,
            active_workspace=self.workspace,
            is_locked=self.is_locked,
            lock_info=self.get_lock_info(),
            marker_file=str(self.marker_file),
            project_dir=str(self.project_dir),
            url=self.locator.url,
        )

        if self.file_system:
            info.file_count = sum(
                1 for item in self.file_system.items.values()
                if not item.is_folder
            )
            info.folder_count = sum(
                1 for item in self.file_system.items.values()
                if item.is_folder
            )
            info.buffer_file_count = sum(
                len(list(item.data_dir.glob("*.gbf")))
                for item in self.file_system.items.values()
                if item.data_dir and item.data_dir.is_dir()
            )
            info.recovery_file_count = sum(
                len(list(item.data_dir.glob("*.grf")))
                for item in self.file_system.items.values()
                if item.data_dir and item.data_dir.is_dir()
            )

        if self.file_index:
            info.index_version = self.file_index.version
            info.index_md5_matches = self.file_index.md5_matches

        return info

    def walk(self, folder_path: str = "/") -> Iterator[tuple[str, list[FSItem]]]:
        """Walk the project filesystem tree (like os.walk).

        Yields (folder_path, children) tuples.
        """
        if not self.file_system:
            return

        visited: set[str] = set()
        queue = [folder_path]

        while queue:
            current = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)

            children = self.file_system.get_children(current)
            yield (current, children)

            for child in children:
                if child.is_folder:
                    queue.append(child.display_name)

    def get_folder(self, path: str) -> list[FSItem]:
        """Get all items in a specific folder."""
        if self.file_system:
            return self.file_system.get_children(path)
        return []

    def get_item(self, storage_name: str) -> FSItem | None:
        """Get a specific item by its storage name."""
        if self.file_system:
            return self.file_system.get_item_by_name(storage_name)
        return None

    def list_data_dirs(self) -> list[tuple[str, Path]]:
        """List all storage names and their associated data directories."""
        result = []
        if self.file_system:
            for name, item in self.file_system.items.items():
                if item.data_dir:
                    result.append((name, item.data_dir))
        return result

    def extract_all_symbols(self) -> dict[Path, list[dict[str, Any]]]:
        """Extract symbols from all database files in the project.
        
        Returns a dict mapping database file paths to lists of symbol dicts.
        Only includes databases that actually contain symbols.
        """
        result = {}
        for item in self.root_folder_items:
            if not item.data_dir or not item.data_dir.exists():
                continue
            
            main_db = item.data_dir / "db.1.gbf"
            if not main_db.exists():
                continue
            
            try:
                db = GhidraDatabase(main_db)
                symbols = db.get_symbols()
                if symbols:
                    result[main_db] = symbols
            except Exception:
                # Skip databases that can't be parsed
                pass
        
        return result

    def extract_all_memory_blocks(self) -> dict[Path, list[dict[str, Any]]]:
        """Extract memory blocks from all database files in the project.
        
        Returns a dict mapping database file paths to lists of memory block dicts.
        Only includes databases that actually contain memory blocks.
        """
        result = {}
        for item in self.root_folder_items:
            if not item.data_dir or not item.data_dir.exists():
                continue
            
            main_db = item.data_dir / "db.1.gbf"
            if not main_db.exists():
                continue
            
            try:
                db = GhidraDatabase(main_db)
                blocks = db.get_memory_blocks()
                if blocks:
                    result[main_db] = blocks
            except Exception:
                pass
        
        return result

    def close(self) -> None:
        """Release resources (no-op for read-only Python implementation)."""
        self._closed = True

    def __repr__(self) -> str:
        return f"GhidraProject(name={self.name!r}, location={self.locator.location!r})"

    # ------------------------------------------------------------------
    # Static factory methods (mirroring DefaultProjectManager)
    # ------------------------------------------------------------------

    @classmethod
    def open(
        cls,
        location: str,
        name: str,
        read_only: bool = True,
    ) -> GhidraProject:
        """Open an existing Ghidra project.

        Mirrors DefaultProjectManager.openProject().

        Args:
            location: Absolute path to the directory containing the project.
            name: Project name (without .gpr suffix).
            read_only: If True, no lock acquisition is attempted.
        """
        locator = ProjectLocator(location=location, name=name)
        return cls(locator=locator, read_only=read_only)

    @classmethod
    def open_from_path(cls, project_path: str, read_only: bool = True) -> GhidraProject:
        """Open a project from a filesystem path (with or without suffixes)."""
        locator = ProjectLocator.from_path(project_path)
        return cls(locator=locator, read_only=read_only)

    @classmethod
    def open_from_url(cls, url_str: str, read_only: bool = True) -> GhidraProject:
        """Open a project from a ghidra: URL."""
        locator = ProjectLocator.from_url(url_str)
        return cls(locator=locator, read_only=read_only)


# ---------------------------------------------------------------------------
# Convenience: scan a directory for Ghidra projects
# ---------------------------------------------------------------------------


def find_projects(directory: str | Path) -> list[ProjectLocator]:
    """Find all Ghidra projects in a directory.

    Looks for .gpr marker files with corresponding .rep directories.
    """
    directory = Path(directory)
    projects = []

    # Find .gpr files
    for gpr_file in directory.glob(f"*{PROJECT_FILE_SUFFIX}"):
        name = gpr_file.stem
        locator = ProjectLocator(location=str(directory), name=name)
        if locator.exists():
            projects.append(locator)

    # Also find .rep directories (in case .gpr is missing)
    for rep_dir in directory.glob(f"*{PROJECT_DIR_SUFFIX}"):
        name = rep_dir.stem
        locator = ProjectLocator(location=str(directory), name=name)
        # Only add if not already found via .gpr
        if locator.project_dir.exists() and locator not in projects:
            projects.append(locator)

    return projects


# ---------------------------------------------------------------------------
# Ghidra Database Reader (translated from DB/*.java)
# ---------------------------------------------------------------------------

# Node type constants (from NodeMgr.java)
NODE_INTERIOR = 0        # LongKeyInteriorNode
NODE_VAR_REC = 1         # LongKeyVarRecNode
NODE_FIXED_REC = 2       # LongKeyFixedRecNode
NODE_VARKEY_INTERIOR = 3  # VarKeyInteriorNode
NODE_VARKEY_REC = 4      # VarKeyRecordNode
NODE_FIXEDKEY_INTERIOR = 5  # FixedKeyInteriorNode
NODE_FIXEDKEY_VAR_REC = 6   # FixedKeyVarRecNode
NODE_FIXEDKEY_FIXED_REC = 7 # FixedKeyFixedRecNode
NODE_CHAINED_BUF_INDEX = 8  # ChainedBufferIndexNode
NODE_CHAINED_BUF_DATA = 9   # ChainedBufferDataNode

# DBParms parameter indices
PARM_MASTER_TABLE_ROOT = 0
PARM_FREE_LIST_BUFFER = 1
PARM_NODE_COUNT = 2
PARM_BUFFER_COUNT = 3
PARM_RECORD_COUNT = 4
PARM_DB_VERSION = 5
PARM_NODE_SIZE = 6
PARM_UNUSED_BUFFER_COUNT = 7

# Field type constants (from Field.java)
FIELD_BYTE = 0
FIELD_SHORT = 1
FIELD_INT = 2
FIELD_LONG = 3
FIELD_STRING = 4
FIELD_BINARY = 5
FIELD_BOOLEAN = 6
FIELD_FLOAT = 7
FIELD_LONG_ARRAY = 8
FIELD_INT_ARRAY = 9
FIELD_VARIABLE_LENGTH = 255

# Address encoding types (from AddressMapDB.java)
ADDR_TYPE_SHIFT = 60
ADDR_TYPE_MASK = 0xF
ADDR_OFFSET_MASK = 0xFFFFFFFF  # 32-bit offset
ADDR_BASE_MASK = ~ADDR_OFFSET_MASK

ADDR_OLD_TYPE = 0x0
ADDR_ABSOLUTE_TYPE = 0x1
ADDR_RELOCATABLE_TYPE = 0x2
ADDR_REGISTER_TYPE = 0x3
ADDR_STACK_TYPE = 0x4
ADDR_EXTERNAL_TYPE = 0x5
ADDR_VARIABLE_TYPE = 0x6
ADDR_HASH_TYPE = 0x7
ADDR_NO_ADDR_TYPE = 0xF


@dataclass
class DBRecord:
    """A single database record."""
    key: int
    fields: dict[int, Any]  # column_index -> value
    raw_data: bytes = b""


@dataclass
class DBTable:
    """A database table with its schema."""
    name: str
    version: int
    root_buffer_id: int
    key_type: int
    field_types: list[int]  # Raw encoded field types (includes extension indicators)
    field_names: list[str]
    record_count: int
    index_col: int
    max_key: int
    records: list[DBRecord] = field(default_factory=list)
    
    # Parsed schema info
    parsed_field_types: list[int] = field(default_factory=list)  # Actual field types (excluding extensions)
    sparse_columns: set[int] = field(default_factory=set)  # Column indexes that are sparse


@dataclass
class AddressMapEntry:
    """An entry in the address map (base address)."""
    index: int
    name: str
    segment: int
    base_address: str | None = None  # Decoded address string


class GhidraDatabase:
    """Read-only parser for Ghidra .gbf database files.
    
    Translates the combined logic of:
      - BufferMgr (simplified for read-only)
      - DBHandle
      - MasterTable
      - Table + VarRecNode/FixedRecNode
      - AddressMapDB (simplified)
    
    Usage:
        db = GhidraDatabase(Path("db.1.gbf"))
        tables = db.list_tables()
        symbols = db.get_table("Symbols")
    """
    
    def __init__(self, path: str | Path):
        self.path = Path(path) if isinstance(path, str) else path
        self.file_size = self.path.stat().st_size
        self.block_size = 0
        self.buffer_size = 0
        self.db_parms: dict[int, int] = {}
        self.tables: dict[str, DBTable] = {}
        self.address_map: list[AddressMapEntry] = []
        self.image_base: int = 0
        self._file_data: bytes = b""
        self._load()
    
    def _load(self) -> None:
        """Load the database file and parse its structure."""
        with self.path.open("rb") as f:
            self._file_data = f.read()
        
        # Parse file header (32 bytes)
        # magic(8) + file_id(8) + version(4) + block_size(4) + first_free(4) + param_count(4)
        magic = struct.unpack(">q", self._file_data[0:8])[0]
        if magic != LOCALBUFFER_MAGIC:
            raise ValueError(f"Not a valid Ghidra database file: bad magic 0x{magic:016x}")
        
        self.block_size = struct.unpack(">i", self._file_data[20:24])[0]
        self.buffer_size = self.block_size - 5
        
        # Parse DBParms from buffer 0
        self._parse_db_parms()
        
        # Parse master table
        master_root = self.db_parms.get(PARM_MASTER_TABLE_ROOT, -1)
        if master_root >= 0:
            self._parse_master_table(master_root)
        
        # Parse address map if present
        if "ADDRESS MAP" in self.tables:
            self._parse_address_map()
    
    def _get_buffer_data(self, buffer_id: int) -> bytes:
        """Get the data for a specific buffer.
        
        Buffer layout:
        - File header: 32 bytes at offset 0
        - Buffer 0: starts at offset block_size, with 5-byte prefix + data
        - Buffer N: starts at offset (N+1) * block_size, with 5-byte prefix + data
        """
        offset = (buffer_id + 1) * self.block_size
        if offset + 5 > len(self._file_data):
            raise ValueError(f"Buffer {buffer_id} out of range")
        
        # Skip buffer prefix (flags + stored_id)
        data = self._file_data[offset + 5:offset + 5 + self.buffer_size]
        return data
    
    def _parse_db_parms(self) -> None:
        """Parse DBParms from buffer 0."""
        data = self._get_buffer_data(0)
        node_type = data[0]
        
        if node_type != NODE_CHAINED_BUF_DATA:
            raise ValueError(f"Buffer 0 is not CHAINED_BUFFER_DATA_NODE (type={node_type})")
        
        data_len = struct.unpack(">i", data[1:5])[0]
        db_version = data[5]
        
        # DBParms are stored as 4-byte integers starting at offset 6
        num_parms = (data_len - 1) // 4
        for i in range(num_parms):
            offset = 6 + i * 4
            value = struct.unpack(">i", data[offset:offset + 4])[0]
            self.db_parms[i] = value
    
    def _parse_master_table(self, root_buffer_id: int) -> None:
        """Parse the master table to get all table definitions."""
        data = self._get_buffer_data(root_buffer_id)
        node_type = data[0]
        
        if node_type not in (NODE_INTERIOR, NODE_VAR_REC, NODE_FIXED_REC):
            raise ValueError(f"Master table root has unexpected node type: {node_type}")
        
        if node_type == NODE_VAR_REC:
            self._parse_var_rec_node(data, self._parse_master_record)
        elif node_type == NODE_FIXED_REC:
            self._parse_fixed_rec_node(data, self._parse_master_record)
    
    def _parse_master_record(self, key: int, rec_data: bytes) -> None:
        """Parse a single master table record into a DBTable."""
        pos = 0
        
        # Table name
        name_len = struct.unpack(">i", rec_data[pos:pos + 4])[0]
        pos += 4
        name = rec_data[pos:pos + name_len].decode("utf-8")
        pos += name_len
        
        # Version
        version = struct.unpack(">i", rec_data[pos:pos + 4])[0]
        pos += 4
        
        # Root buffer ID
        root_buf = struct.unpack(">i", rec_data[pos:pos + 4])[0]
        pos += 4
        
        # Key type
        key_type = struct.unpack(">b", rec_data[pos:pos + 1])[0]
        pos += 1
        
        # Field types
        ft_len = struct.unpack(">i", rec_data[pos:pos + 4])[0]
        pos += 4
        field_types = list(rec_data[pos:pos + ft_len])
        pos += ft_len
        
        # Field names (semicolon-separated)
        fn_len = struct.unpack(">i", rec_data[pos:pos + 4])[0]
        pos += 4
        field_names_str = rec_data[pos:pos + fn_len].decode("utf-8")
        field_names = [f for f in field_names_str.split(";") if f]
        pos += fn_len
        
        # Index column
        idx_col = struct.unpack(">i", rec_data[pos:pos + 4])[0]
        pos += 4
        
        # Max key
        max_key = struct.unpack(">q", rec_data[pos:pos + 8])[0]
        pos += 8
        
        # Record count
        rec_count = struct.unpack(">i", rec_data[pos:pos + 4])[0]
        
        # Parse the field_types to extract actual field types and sparse column info
        # From Schema.java: field types are encoded as bytes, with extension indicators
        # FIELD_EXTENSION_INDICATOR = -1 (0xff), followed by SPARSE_FIELD_LIST_EXTENSION = 1
        # then sparse column indexes
        parsed_field_types = []
        sparse_columns = set()
        idx = 0
        while idx < len(field_types):
            b = field_types[idx]
            idx += 1
            if b == 0xFF:  # FIELD_EXTENSION_INDICATOR
                # Next byte is extension type
                if idx < len(field_types):
                    ext_type = field_types[idx]
                    idx += 1
                    if ext_type == 1:  # SPARSE_FIELD_LIST_EXTENSION
                        # Following bytes are sparse column indexes until end or another 0xff
                        while idx < len(field_types) and field_types[idx] != 0xFF:
                            sparse_columns.add(field_types[idx])
                            idx += 1
                break
            else:
                parsed_field_types.append(b)
        
        table = DBTable(
            name=name,
            version=version,
            root_buffer_id=root_buf,
            key_type=key_type,
            field_types=field_types,
            parsed_field_types=parsed_field_types,
            field_names=field_names,
            record_count=rec_count,
            index_col=idx_col,
            max_key=max_key,
            sparse_columns=sparse_columns,
        )
        # Handle duplicate table names - prefer tables with more fields (main data tables over index tables)
        existing = self.tables.get(name)
        if existing is None or len(field_names) > len(existing.field_names):
            self.tables[name] = table
    
    def _parse_var_rec_node(self, data: bytes, callback) -> None:
        """Parse a VarRecNode and call callback for each record.
        
        VarRecNode layout (from VarRecNode.java):
          - Header: type(1) + key_count(4) + prev_leaf(4) + next_leaf(4) = 13 bytes
          - Key entries: Key(8) + RecOffset(4) + IndFlag(1) = 13 bytes each
          - Records stored from end of buffer backwards
        """
        key_count = struct.unpack(">i", data[1:5])[0]
        ENTRY_SIZE = 13  # Key(8) + RecOffset(4) + IndFlag(1)
        
        # Parse key entries
        entries = []
        for i in range(key_count):
            offset = 13 + i * ENTRY_SIZE
            key = struct.unpack(">q", data[offset:offset + 8])[0]
            rec_offset = struct.unpack(">i", data[offset + 8:offset + 12])[0]
            ind_flag = data[offset + 12]
            entries.append((key, rec_offset, ind_flag))
        
        # Parse records
        for idx, (key, rec_offset, ind_flag) in enumerate(entries):
            if ind_flag:
                # Indirect record (chained buffer) - skip for now
                continue
            
            # Record length: for last entry (index 0), it's buffer_size - offset
            # For others, it's previous entry's offset - current offset
            if idx == 0:
                rec_len = len(data) - rec_offset
            else:
                prev_rec_offset = entries[idx - 1][1]
                rec_len = prev_rec_offset - rec_offset
            
            rec_data = data[rec_offset:rec_offset + rec_len]
            callback(key, rec_data)
    
    def _parse_fixed_rec_node(self, data: bytes, callback) -> None:
        """Parse a FixedRecNode and call callback for each record."""
        key_count = struct.unpack(">i", data[1:5])[0]
        rec_size = struct.unpack(">i", data[5:9])[0]
        ENTRY_SIZE = 12  # Key(8) + RecOffset(4)
        
        # Parse key entries
        entries = []
        for i in range(key_count):
            offset = 9 + i * ENTRY_SIZE
            key = struct.unpack(">q", data[offset:offset + 8])[0]
            rec_offset = struct.unpack(">i", data[offset + 8:offset + 12])[0]
            entries.append((key, rec_offset))
        
        # Parse records
        for key, rec_offset in entries:
            rec_data = data[rec_offset:rec_offset + rec_size]
            callback(key, rec_data)
    
    def _parse_address_map(self) -> None:
        """Parse the ADDRESS MAP table to get base addresses."""
        addr_map_table = self.tables.get("ADDRESS MAP")
        if not addr_map_table:
            return
        
        # Read records from the address map table
        records = self._read_table_records(addr_map_table)
        
        # ADDRESS MAP V1 schema (from AddressMapDBAdapterV1.java):
        #   Key (table key, long): the space index
        #   Field 0: Space Name (STRING)
        #   Field 1: Segment (INT)
        #   Field 2: Deleted (BOOLEAN)
        for rec in records:
            # The table key IS the index
            index = rec.key
            name = rec.fields.get(0, "")  # Space Name (STRING)
            segment = rec.fields.get(1, 0)  # Segment (INT)
            deleted = rec.fields.get(2, 0) != 0  # Deleted (BOOLEAN)
            entry = AddressMapEntry(index=index, name=name, segment=segment)
            self.address_map.append(entry)
        
        # Sort by index
        self.address_map.sort(key=lambda e: e.index)
    
    def _read_table_records(self, table: DBTable) -> list[DBRecord]:
        """Read all records from a table."""
        if table.record_count == 0:
            return []
        
        data = self._get_buffer_data(table.root_buffer_id)
        node_type = data[0]
        records = []
        
        if node_type == NODE_VAR_REC:
            def callback(key, rec_data):
                record = self._parse_record(table, key, rec_data)
                records.append(record)
            self._parse_var_rec_node(data, callback)
        elif node_type == NODE_FIXED_REC:
            def callback(key, rec_data):
                record = self._parse_record(table, key, rec_data)
                records.append(record)
            self._parse_fixed_rec_node(data, callback)
        elif node_type == NODE_INTERIOR:
            # Interior node - need to traverse to leaf nodes
            records = self._traverse_interior_node(table, table.root_buffer_id)
        
        table.records = records
        return records
    
    def _traverse_interior_node(self, table: DBTable, buffer_id: int) -> list[DBRecord]:
        """Traverse an interior B-tree node to find leaf records."""
        data = self._get_buffer_data(buffer_id)
        node_type = data[0]
        records = []
        
        if node_type == NODE_INTERIOR:
            key_count = struct.unpack(">i", data[1:5])[0]
            # Interior node: Key(8) + ChildBufferID(4) = 12 bytes per entry
            for i in range(key_count):
                offset = 5 + i * 12
                key = struct.unpack(">q", data[offset:offset + 8])[0]
                child_buf = struct.unpack(">i", data[offset + 8:offset + 12])[0]
                records.extend(self._traverse_interior_node(table, child_buf))
        elif node_type == NODE_VAR_REC:
            def callback(key, rec_data):
                record = self._parse_record(table, key, rec_data)
                records.append(record)
            self._parse_var_rec_node(data, callback)
        elif node_type == NODE_FIXED_REC:
            def callback(key, rec_data):
                record = self._parse_record(table, key, rec_data)
                records.append(record)
            self._parse_fixed_rec_node(data, callback)
        
        return records
    
    def _parse_record(self, table: DBTable, key: int, rec_data: bytes) -> DBRecord:
        """Parse a single record based on the table schema.
        
        Handles both regular and sparse columns.
        Sparse columns are only stored when non-null, prefixed by a column index byte.
        """
        fields = {}
        pos = 0
        field_types = table.parsed_field_types
        sparse_columns = table.sparse_columns
        
        # First pass: read non-sparse fields in order
        for col_idx, field_type in enumerate(field_types):
            if pos >= len(rec_data):
                break
            
            if col_idx in sparse_columns:
                # Skip sparse columns in the first pass - they're read later
                continue
            
            value, consumed = self._read_field_value(field_type, rec_data, pos)
            if consumed > 0:
                fields[col_idx] = value
                pos += consumed
            else:
                # Read failed, stop
                break
        
        # Second pass: read sparse columns
        # Format: sparse_count(1 byte) + (col_idx(1 byte) + field_data) * count
        if pos < len(rec_data):
            sparse_count = rec_data[pos]
            pos += 1
            
            for _ in range(sparse_count):
                if pos >= len(rec_data):
                    break
                col_idx = rec_data[pos]
                pos += 1
                
                # Find the field type for this column
                if col_idx < len(field_types):
                    field_type = field_types[col_idx]
                    value, consumed = self._read_field_value(field_type, rec_data, pos)
                    if consumed > 0:
                        fields[col_idx] = value
                        pos += consumed
        
        return DBRecord(key=key, fields=fields, raw_data=rec_data)
    
    def _read_field_value(self, field_type: int, data: bytes, pos: int) -> tuple[Any, int]:
        """Read a single field value from the data at the given position.
        
        Returns (value, bytes_consumed) or (None, 0) on failure.
        """
        if pos >= len(data):
            return None, 0
        
        if field_type == FIELD_STRING:
            if pos + 4 > len(data):
                return None, 0
            str_len = struct.unpack(">i", data[pos:pos + 4])[0]
            pos += 4
            if str_len < 0:
                # Negative length means null
                return None, 0
            if str_len == 0:
                return "", 4
            if pos + str_len > len(data):
                return None, 0
            value = data[pos:pos + str_len].decode("utf-8", errors="replace")
            return value, 4 + str_len
        
        elif field_type == FIELD_LONG:
            if pos + 8 > len(data):
                return None, 0
            value = struct.unpack(">q", data[pos:pos + 8])[0]
            return value, 8
        
        elif field_type == FIELD_INT:
            if pos + 4 > len(data):
                return None, 0
            value = struct.unpack(">i", data[pos:pos + 4])[0]
            return value, 4
        
        elif field_type == FIELD_SHORT:
            if pos + 2 > len(data):
                return None, 0
            value = struct.unpack(">h", data[pos:pos + 2])[0]
            return value, 2
        
        elif field_type == FIELD_BYTE:
            value = data[pos]
            return value, 1
        
        elif field_type == FIELD_BOOLEAN:
            value = data[pos] != 0
            return value, 1
        
        elif field_type == FIELD_VARIABLE_LENGTH:
            if pos + 4 > len(data):
                return None, 0
            var_len = struct.unpack(">i", data[pos:pos + 4])[0]
            pos += 4
            if var_len < 0:
                return None, 0
            if var_len == 0:
                return b"", 4
            if pos + var_len > len(data):
                return None, 0
            value = data[pos:pos + var_len]
            return value, 4 + var_len
        
        elif field_type == FIELD_BINARY:
            if pos + 4 > len(data):
                return None, 0
            bin_len = struct.unpack(">i", data[pos:pos + 4])[0]
            pos += 4
            if bin_len < 0:
                return None, 0
            if bin_len == 0:
                return b"", 4
            if pos + bin_len > len(data):
                return None, 0
            value = data[pos:pos + bin_len]
            return value, 4 + bin_len
        
        else:
            return None, 0
    
    def decode_address(self, address_key: int) -> str:
        """Decode an address key to a human-readable address string.
        
        Based on AddressMapDB.decode().
        """
        if address_key < 0:
            return "NO_ADDRESS"
        
        addr_type = (address_key >> ADDR_TYPE_SHIFT) & ADDR_TYPE_MASK
        offset = address_key & ADDR_OFFSET_MASK
        
        if addr_type == ADDR_NO_ADDR_TYPE:
            return "NO_ADDRESS"
        
        if addr_type == ADDR_VARIABLE_TYPE:
            return f"var:0x{offset:x}"
        
        if addr_type == ADDR_REGISTER_TYPE:
            return f"reg:0x{offset:x}"
        
        if addr_type == ADDR_STACK_TYPE:
            return f"stack:0x{offset:x}"
        
        if addr_type == ADDR_EXTERNAL_TYPE:
            return f"ext:0x{offset:x}"
        
        if addr_type == ADDR_HASH_TYPE:
            return f"hash:0x{offset:x}"
        
        # ABSOLUTE or RELOCATABLE types use base address index
        if addr_type in (ADDR_ABSOLUTE_TYPE, ADDR_RELOCATABLE_TYPE):
            base_index = (address_key >> 32) & 0xFFF
            if base_index < len(self.address_map):
                base_entry = self.address_map[base_index]
                base_name = base_entry.name
                # For relocatable, add image base offset
                if addr_type == ADDR_RELOCATABLE_TYPE:
                    # The offset is relative to image base
                    actual_offset = offset + self.image_base
                    return f"{base_name}:0x{actual_offset:x}"
                else:
                    return f"{base_name}:0x{offset:x}"
            else:
                return f"unknown:0x{offset:x}"
        
        # OLD type - use original encoding
        if addr_type == ADDR_OLD_TYPE:
            return f"0x{address_key & 0xFFFFFFFFFFFFFFFF:x}"
        
        return f"type{addr_type}:0x{offset:x}"
    
    def get_symbols(self) -> list[dict[str, Any]]:
        """Extract all symbols with their addresses.
        
        Returns list of dicts with keys:
          - key: database record key
          - name: symbol name
          - address: decoded address string
          - address_key: raw address key
          - namespace: namespace ID
          - symbol_type: symbol type ID
          - flags: flags byte
        """
        symbols_table = self.tables.get("Symbols")
        if not symbols_table:
            return []
        
        records = self._read_table_records(symbols_table)
        symbols = []
        
        for rec in records:
            # V4 Schema:
            # 0: Name (String)
            # 1: Address (Long)
            # 2: Namespace (Long)
            # 3: Symbol Type (Byte)
            # 4: Flags (Byte)
            # 5+: Sparse fields (may not be present)
            
            name = rec.fields.get(0, "")
            address_key = rec.fields.get(1, 0)
            namespace = rec.fields.get(2, 0)
            symbol_type = rec.fields.get(3, 0)
            flags = rec.fields.get(4, 0)
            
            address_str = self.decode_address(address_key)
            
            symbols.append({
                "key": rec.key,
                "name": name,
                "address": address_str,
                "address_key": address_key,
                "namespace": namespace,
                "symbol_type": symbol_type,
                "flags": flags,
            })
        
        return symbols
        return symbols

    def get_memory_blocks(self) -> list[dict[str, Any]]:
        """Extract memory block definitions with permissions.

        Returns list of dicts with keys:
          - key: database record key
          - name: block name (e.g. '.text', '.data')
          - permissions: dict with 'read', 'write', 'execute' booleans
          - permissions_raw: raw flags byte
          - start_address: decoded address string
          - start_address_key: raw address key
          - length: block size in bytes
          - segment: segment number
          - source: source name (e.g. 'Elf Loader')
          - comments: optional comments
        """
        mem_table = self.tables.get("Memory Blocks")
        if not mem_table:
            return []

        records = self._read_table_records(mem_table)
        blocks = []

        for rec in records:
            # V3 Schema (from MemoryMapDBAdapterV3.java):
            # 0: Name (String)
            # 1: Comments (String)
            # 2: Source Name (String)
            # 3: Flags (Byte)  <- permissions: R=1, W=2, X=4
            # 4: Start Address (Long)
            # 5: Length (Long)
            # 6: Segment (Int)

            name = rec.fields.get(0, "")
            comments = rec.fields.get(1, "")
            source_name = rec.fields.get(2, "")
            flags = rec.fields.get(3, 0)
            start_addr_key = rec.fields.get(4, 0)
            length = rec.fields.get(5, 0)
            segment = rec.fields.get(6, 0)

            # Decode permissions
            perms = {
                "read": bool(flags & 1),
                "write": bool(flags & 2),
                "execute": bool(flags & 4),
            }

            # Decode start address
            addr_type = (start_addr_key >> 60) & 0xF
            addr_offset = start_addr_key & 0xFFFFFFFF
            start_str = self.decode_address(start_addr_key)

            blocks.append({
                "key": rec.key,
                "name": name,
                "permissions": perms,
                "permissions_raw": flags,
                "start_address": start_str,
                "start_address_key": start_addr_key,
                "length": length,
                "end_address": f"0x{addr_offset + length:x}" if length > 0 else "N/A",
                "segment": segment,
                "source": source_name,
                "comments": comments,
            })

        return blocks

    def list_tables(self) -> list[str]:
        return list(self.tables.keys())
    
    def get_table(self, name: str) -> DBTable | None:
        """Get a table by name."""
        return self.tables.get(name)
    
    def get_info(self) -> dict[str, Any]:
        """Get database information."""
        return {
            "path": str(self.path),
            "file_size": self.file_size,
            "block_size": self.block_size,
            "buffer_count": self.file_size // self.block_size - 1,
            "db_parms": {
                "master_table_root": self.db_parms.get(PARM_MASTER_TABLE_ROOT, -1),
                "node_count": self.db_parms.get(PARM_NODE_COUNT, 0),
                "buffer_count": self.db_parms.get(PARM_BUFFER_COUNT, 0),
                "record_count": self.db_parms.get(PARM_RECORD_COUNT, 0),
                "db_version": self.db_parms.get(PARM_DB_VERSION, 0),
            },
            "tables": {
                name: {
                    "version": table.version,
                    "root_buffer": table.root_buffer_id,
                    "record_count": table.record_count,
                    "fields": table.field_names,
                }
                for name, table in self.tables.items()
            },
            "address_map_entries": len(self.address_map),
        }


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(
        description="Load and inspect Ghidra projects from Python."
    )
    parser.add_argument(
        "path",
        nargs="?",
        help="Path to a Ghidra project directory, .gpr file, or parent directory to scan",
    )
    parser.add_argument(
        "--name",
        help="Project name (if path is a directory containing the project)",
    )
    parser.add_argument(
        "--scan",
        action="store_true",
        help="Scan directory for all Ghidra projects",
    )
    parser.add_argument(
        "--tree",
        action="store_true",
        help="Print the project folder/file tree",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output as JSON",
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        help="Also parse .gbf/.grf buffer file headers",
    )
    parser.add_argument(
        "--symbols",
        action="store_true",
        help="Extract symbols from database files",
    )
    parser.add_argument(
        "--memory",
        action="store_true",
        help="Extract memory blocks with permissions from database files",
    )
    parser.add_argument(
        "--db",
        help="Path to a specific .gbf database file to inspect",
    )
    args = parser.parse_args(argv)

    # Handle direct database file inspection
    if args.db:
        db_path = Path(args.db)
        if not db_path.exists():
            print(f"Database file not found: {db_path}")
            return 1
        
        db = GhidraDatabase(db_path)
        
        if args.json:
            info = db.get_info()
            if args.symbols:
                info["symbols"] = db.get_symbols()
            if args.memory:
                info["memory_blocks"] = db.get_memory_blocks()
            print(json.dumps(info, indent=2))
        else:
            print(f"Database: {db.path}")
            print(f"File size: {db.file_size}")
            print(f"Block size: {db.block_size}")
            print(f"Tables: {', '.join(db.list_tables())}")
            print()
            
            if args.symbols:
                symbols = db.get_symbols()
                print(f"Symbols ({len(symbols)}):")
                for sym in symbols:
                    print(f"  {sym['address']:20s} {sym['name']} (type={sym['symbol_type']})")
            
            if args.memory:
                blocks = db.get_memory_blocks()
                print(f"Memory Blocks ({len(blocks)}):")
                print(f"  {'Name':<20s} {'Perms':<6s} {'Start':<16s} {'Length':>10s} {'End':<16s}")
                print(f"  {'-'*70}")
                for b in blocks:
                    p = ''
                    if b['permissions']['read']: p += 'R'
                    if b['permissions']['write']: p += 'W'
                    if b['permissions']['execute']: p += 'X'
                    if not p: p = '---'
                    print(f"  {b['name']:<20s} {p:<6s} {b['start_address']:<16s} {b['length']:>10d} {b['end_address']:<16s}")
            
            if not args.symbols and not args.memory:
                for table_name in db.list_tables():
                    table = db.get_table(table_name)
                    if table:
                        print(f"  {table_name}: {table.record_count} records, "
                              f"fields={table.field_names}")
        
        return 0

    if not args.path:
        parser.error("the following arguments are required: path (unless --db is used)")
    
    target = Path(args.path)

    if args.scan or target.is_dir() and not args.name:
        # Scan for projects
        projects = find_projects(target)
        if args.json:
            result = {
                "directory": str(target),
                "project_count": len(projects),
                "projects": [
                    {
                        "name": p.name,
                        "location": p.location,
                        "exists": p.exists(),
                        "url": p.url,
                    }
                    for p in projects
                ],
            }
            print(json.dumps(result, indent=2))
        else:
            if not projects:
                print(f"No Ghidra projects found in {target}")
                return 1
            print(f"Found {len(projects)} project(s) in {target}:")
            for p in projects:
                print(f"  - {p.name} ({p.url})")
                project = GhidraProject.open_from_path(str(p.project_dir))
                info = project.get_info()
                print(f"    Owner: {info.owner}")
                print(f"    Workspace: {info.active_workspace}")
                print(f"    Files: {info.file_count}, Folders: {info.folder_count}")
                print(f"    Buffer files: {info.buffer_file_count}, "
                      f"Recovery files: {info.recovery_file_count}")
                if info.index_version is not None:
                    print(f"    Index version: {info.index_version}, "
                          f"MD5 valid: {info.index_md5_matches}")
                project.close()
        return 0

    # Open a specific project
    if args.name:
        project = GhidraProject.open(str(target), args.name)
    elif target.name.endswith(PROJECT_FILE_SUFFIX):
        project = GhidraProject.open_from_path(str(target))
    elif target.name.endswith(PROJECT_DIR_SUFFIX):
        project = GhidraProject.open_from_path(str(target))
    else:
        # Try as a project path
        project = GhidraProject.open_from_path(str(target))

    if args.json:
        info = project.get_info()
        result = {
            "project": {
                "name": info.name,
                "location": info.location,
                "owner": info.owner,
                "workspace": info.active_workspace,
                "locked": info.is_locked,
                "file_count": info.file_count,
                "folder_count": info.folder_count,
                "buffer_file_count": info.buffer_file_count,
                "recovery_file_count": info.recovery_file_count,
                "index_version": info.index_version,
                "index_md5_matches": info.index_md5_matches,
                "url": info.url,
            },
            "items": [],
        }

        for item in project.root_folder_items:
            item_data = {
                "name": item.display_name,
                "is_folder": item.is_folder,
                "storage_name": item.storage_name,
                "properties": item.properties,
            }
            if item.data_dir:
                item_data["data_dir"] = str(item.data_dir)
                gbf_files = sorted(item.data_dir.glob("*.gbf"))
                grf_files = sorted(item.data_dir.glob("*.grf"))
                item_data["gbf_count"] = len(gbf_files)
                item_data["grf_count"] = len(grf_files)

                if args.deep:
                    item_data["buffers"] = []
                    for bf in gbf_files + grf_files:
                        try:
                            buf_info = parse_buffer_file(bf, sample_blocks=3)
                            item_data["buffers"].append({
                                "file": str(bf),
                                "header": {
                                    "kind": buf_info["header"].inferred_kind,
                                    "block_size": buf_info["header"].block_size,
                                    "buffer_count": buf_info["header"].buffer_count,
                                    "parameters": buf_info["header"].parameters,
                                },
                            })
                        except Exception as e:
                            item_data["buffers"].append({
                                "file": str(bf),
                                "error": str(e),
                            })
                
                if args.symbols:
                    # Look for the main database file (db.1.gbf)
                    main_db = item.data_dir / "db.1.gbf"
                    if main_db.exists():
                        try:
                            db = GhidraDatabase(main_db)
                            item_data["symbols"] = db.get_symbols()
                            item_data["tables"] = db.list_tables()
                        except Exception as e:
                            item_data["db_error"] = str(e)
                
                if args.memory:
                    main_db = item.data_dir / "db.1.gbf"
                    if main_db.exists():
                        try:
                            db = GhidraDatabase(main_db)
                            item_data["memory_blocks"] = db.get_memory_blocks()
                        except Exception as e:
                            item_data["db_error"] = str(e)

            result["items"].append(item_data)

        print(json.dumps(result, indent=2))
    else:
        info = project.get_info()
        print(f"Project: {info.name}")
        print(f"Location: {info.location}")
        print(f"Owner: {info.owner}")
        print(f"Workspace: {info.active_workspace}")
        print(f"Locked: {info.is_locked}")
        print(f"URL: {info.url}")
        print(f"Files: {info.file_count}, Folders: {info.folder_count}")
        print(f"Buffer files: {info.buffer_file_count}")
        print(f"Recovery files: {info.recovery_file_count}")
        if info.index_version is not None:
            print(f"Index version: {info.index_version}, MD5 valid: {info.index_md5_matches}")

        if args.tree:
            print("\nProject tree:")
            for folder_path, children in project.walk():
                indent = "  " * folder_path.count("/")
                print(f"{indent}{folder_path}/")
                for child in children:
                    marker = "/" if child.is_folder else ""
                    print(f"{indent}  {child.display_name}{marker}")
        
        if args.symbols:
            print("\nExtracting symbols from database files...")
            for item in project.root_folder_items:
                if item.data_dir:
                    main_db = item.data_dir / "db.1.gbf"
                    if main_db.exists():
                        print(f"\n{item.display_name}:")
                        try:
                            db = GhidraDatabase(main_db)
                            symbols = db.get_symbols()
                            print(f"  Tables: {', '.join(db.list_tables())}")
                            print(f"  Symbols ({len(symbols)}):")
                            for sym in symbols:
                                print(f"    {sym['address']:20s} {sym['name']} "
                                      f"(type={sym['symbol_type']}, ns={sym['namespace']})")
                        except Exception as e:
                            print(f"  Error: {e}")

        if args.memory:
            print("\nExtracting memory blocks from database files...")
            for item in project.root_folder_items:
                if item.data_dir:
                    main_db = item.data_dir / "db.1.gbf"
                    if main_db.exists():
                        print(f"\n{item.display_name}:")
                        try:
                            db = GhidraDatabase(main_db)
                            blocks = db.get_memory_blocks()
                            print(f"  {'Name':<20s} {'Perms':<6s} {'Start':<16s} {'Length':>10s} {'End':<16s}")
                            print(f"  {'-'*70}")
                            for b in blocks:
                                p = ''
                                if b['permissions']['read']: p += 'R'
                                if b['permissions']['write']: p += 'W'
                                if b['permissions']['execute']: p += 'X'
                                if not p: p = '---'
                                print(f"  {b['name']:<20s} {p:<6s} {b['start_address']:<16s} {b['length']:>10d} {b['end_address']:<16s}")
                        except Exception as e:
                            print(f"  Error: {e}")

        project.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
