"""
Ghidra Database Reader
======================

Read-only parser for Ghidra .gbf database files. Extracts symbols, memory blocks,
and other program data directly from the binary database format without requiring
the Ghidra runtime.

Translated from the Ghidra Java source:
  - BufferMgr / LocalBufferFile  (file I/O)
  - DBHandle / MasterTable        (database structure)
  - Table / VarRecNode / FixedRecNode  (B-tree records)
  - AddressMapDB                  (address decoding)
  - Schema / Field                (field type encoding)

Usage:
    from ghidra_db import GhidraDatabase

    db = GhidraDatabase("path/to/db.1.gbf")
    symbols = db.get_symbols()
    blocks = db.get_memory_blocks()
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants (translated from Ghidra Java source)
# ---------------------------------------------------------------------------

LOCALBUFFER_MAGIC = 0x2F30312C34292C2A  # "/01,4),*"

# Node types (from NodeMgr.java)
NODE_INTERIOR = 0          # LongKeyInteriorNode
NODE_VAR_REC = 1           # LongKeyVarRecNode
NODE_FIXED_REC = 2         # LongKeyFixedRecNode
NODE_VARKEY_INTERIOR = 3   # VarKeyInteriorNode
NODE_VARKEY_REC = 4        # VarKeyRecordNode
NODE_FIXEDKEY_INTERIOR = 5 # FixedKeyInteriorNode
NODE_FIXEDKEY_VAR_REC = 6  # FixedKeyVarRecNode
NODE_FIXEDKEY_FIXED_REC = 7  # FixedKeyFixedRecNode
NODE_CHAINED_BUF_INDEX = 8   # ChainedBufferIndexNode
NODE_CHAINED_BUF_DATA = 9    # ChainedBufferDataNode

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
ADDR_OFFSET_MASK = 0xFFFFFFFF
ADDR_ABSOLUTE_TYPE = 0x1
ADDR_RELOCATABLE_TYPE = 0x2
ADDR_REGISTER_TYPE = 0x3
ADDR_STACK_TYPE = 0x4
ADDR_EXTERNAL_TYPE = 0x5
ADDR_VARIABLE_TYPE = 0x6
ADDR_HASH_TYPE = 0x7
ADDR_OLD_TYPE = 0x0
ADDR_NO_ADDR_TYPE = 0xF

# Symbol type mapping (from Ghidra's SymbolType enum)
SYMBOL_TYPE_NAMES = {
    0: "Label",
    1: "Function",
    2: "Parameter",
    3: "Switch",
    4: "Field",
    5: "Function",
    6: "Namespace",
    7: "LocalVar",
    8: "Class",
    9: "Enum",
    10: "Constant",
}


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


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
    parsed_field_types: list[int] = field(default_factory=list)
    sparse_columns: set[int] = field(default_factory=set)


@dataclass
class AddressMapEntry:
    """An entry in the address map (base address)."""
    index: int
    name: str
    segment: int


# ---------------------------------------------------------------------------
# GhidraDatabase - main parser class
# ---------------------------------------------------------------------------


class GhidraDatabase:
    """Read-only parser for Ghidra .gbf database files.

    Args:
        path: Path to the .gbf file (can be str or Path).

    Raises:
        ValueError: If the file is not a valid Ghidra database.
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

    # ---- Loading ----------------------------------------------------------

    def _load(self) -> None:
        """Load the database file and parse its structure."""
        with self.path.open("rb") as f:
            self._file_data = f.read()

        # File header: magic(8) + file_id(8) + version(4) + block_size(4)
        #              + first_free(4) + param_count(4) = 32 bytes
        magic = struct.unpack(">q", self._file_data[0:8])[0]
        if magic != LOCALBUFFER_MAGIC:
            raise ValueError(
                f"Not a valid Ghidra database file: bad magic 0x{magic:016x}"
            )

        self.block_size = struct.unpack(">i", self._file_data[20:24])[0]
        self.buffer_size = self.block_size - 5

        self._parse_db_parms()

        master_root = self.db_parms.get(PARM_MASTER_TABLE_ROOT, -1)
        if master_root >= 0:
            self._parse_master_table(master_root)

        if "ADDRESS MAP" in self.tables:
            self._parse_address_map()

    def _get_buffer_data(self, buffer_id: int) -> bytes:
        """Get the data for a specific buffer.

        Buffer N starts at offset (N+1) * block_size,
        with a 5-byte prefix (flags + stored_id) followed by data.
        """
        offset = (buffer_id + 1) * self.block_size
        if offset + 5 > len(self._file_data):
            raise ValueError(f"Buffer {buffer_id} out of range")
        return self._file_data[offset + 5: offset + 5 + self.buffer_size]

    # ---- DBParms ----------------------------------------------------------

    def _parse_db_parms(self) -> None:
        """Parse DBParms from buffer 0 (CHAINED_BUFFER_DATA_NODE)."""
        data = self._get_buffer_data(0)
        node_type = data[0]

        if node_type != NODE_CHAINED_BUF_DATA:
            raise ValueError(
                f"Buffer 0 is not CHAINED_BUFFER_DATA_NODE (type={node_type})"
            )

        data_len = struct.unpack(">i", data[1:5])[0]
        num_parms = (data_len - 1) // 4
        for i in range(num_parms):
            offset = 6 + i * 4
            value = struct.unpack(">i", data[offset: offset + 4])[0]
            self.db_parms[i] = value

    # ---- Master Table -----------------------------------------------------

    def _parse_master_table(self, root_buffer_id: int) -> None:
        """Parse the master table to get all table definitions."""
        data = self._get_buffer_data(root_buffer_id)
        node_type = data[0]

        if node_type not in (NODE_INTERIOR, NODE_VAR_REC, NODE_FIXED_REC):
            raise ValueError(
                f"Master table root has unexpected node type: {node_type}"
            )

        if node_type == NODE_VAR_REC:
            self._parse_var_rec_node(data, self._parse_master_record)
        elif node_type == NODE_FIXED_REC:
            self._parse_fixed_rec_node(data, self._parse_master_record)

    def _parse_master_record(self, key: int, rec_data: bytes) -> None:
        """Parse a single master table record into a DBTable."""
        pos = 0

        name_len = struct.unpack(">i", rec_data[pos: pos + 4])[0]
        pos += 4
        name = rec_data[pos: pos + name_len].decode("utf-8")
        pos += name_len

        version = struct.unpack(">i", rec_data[pos: pos + 4])[0]
        pos += 4

        root_buf = struct.unpack(">i", rec_data[pos: pos + 4])[0]
        pos += 4

        key_type = struct.unpack(">b", rec_data[pos: pos + 1])[0]
        pos += 1

        ft_len = struct.unpack(">i", rec_data[pos: pos + 4])[0]
        pos += 4
        field_types = list(rec_data[pos: pos + ft_len])
        pos += ft_len

        fn_len = struct.unpack(">i", rec_data[pos: pos + 4])[0]
        pos += 4
        field_names_str = rec_data[pos: pos + fn_len].decode("utf-8")
        field_names = [f for f in field_names_str.split(";") if f]
        pos += fn_len

        idx_col = struct.unpack(">i", rec_data[pos: pos + 4])[0]
        pos += 4

        max_key = struct.unpack(">q", rec_data[pos: pos + 8])[0]
        pos += 8

        rec_count = struct.unpack(">i", rec_data[pos: pos + 4])[0]

        # Decode field type extension (sparse columns)
        parsed_field_types = []
        sparse_columns: set[int] = set()
        idx = 0
        while idx < len(field_types):
            b = field_types[idx]
            idx += 1
            if b == 0xFF:  # FIELD_EXTENSION_INDICATOR
                if idx < len(field_types):
                    ext_type = field_types[idx]
                    idx += 1
                    if ext_type == 1:  # SPARSE_FIELD_LIST_EXTENSION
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

        # Handle duplicate names - prefer tables with more fields
        existing = self.tables.get(name)
        if existing is None or len(field_names) > len(existing.field_names):
            self.tables[name] = table

    # ---- B-tree node parsers ----------------------------------------------

    def _parse_var_rec_node(self, data: bytes, callback) -> None:
        """Parse a VarRecNode and call callback(key, rec_data) for each record.

        Layout:
          Header: type(1) + key_count(4) + prev_leaf(4) + next_leaf(4) = 13 bytes
          Entries: Key(8) + RecOffset(4) + IndFlag(1) = 13 bytes each
          Records stored from end of buffer backwards.
        """
        key_count = struct.unpack(">i", data[1:5])[0]
        ENTRY_SIZE = 13

        entries = []
        for i in range(key_count):
            offset = 13 + i * ENTRY_SIZE
            key = struct.unpack(">q", data[offset: offset + 8])[0]
            rec_offset = struct.unpack(">i", data[offset + 8: offset + 12])[0]
            ind_flag = data[offset + 12]
            entries.append((key, rec_offset, ind_flag))

        for idx, (key, rec_offset, ind_flag) in enumerate(entries):
            if ind_flag:
                continue
            if idx == 0:
                rec_len = len(data) - rec_offset
            else:
                prev_rec_offset = entries[idx - 1][1]
                rec_len = prev_rec_offset - rec_offset

            rec_data = data[rec_offset: rec_offset + rec_len]
            callback(key, rec_data)

    def _parse_fixed_rec_node(self, data: bytes, callback) -> None:
        """Parse a FixedRecNode and call callback(key, rec_data) for each record."""
        key_count = struct.unpack(">i", data[1:5])[0]
        rec_size = struct.unpack(">i", data[5:9])[0]
        ENTRY_SIZE = 12

        entries = []
        for i in range(key_count):
            offset = 9 + i * ENTRY_SIZE
            key = struct.unpack(">q", data[offset: offset + 8])[0]
            rec_offset = struct.unpack(">i", data[offset + 8: offset + 12])[0]
            entries.append((key, rec_offset))

        for key, rec_offset in entries:
            rec_data = data[rec_offset: rec_offset + rec_size]
            callback(key, rec_data)

    # ---- Address Map ------------------------------------------------------

    def _parse_address_map(self) -> None:
        """Parse the ADDRESS MAP table to get base addresses."""
        addr_map_table = self.tables.get("ADDRESS MAP")
        if not addr_map_table:
            return

        records = self._read_table_records(addr_map_table)

        for rec in records:
            index = rec.key
            name = rec.fields.get(0, "")
            segment = rec.fields.get(1, 0)
            entry = AddressMapEntry(index=index, name=name, segment=segment)
            self.address_map.append(entry)

        self.address_map.sort(key=lambda e: e.index)

    # ---- Record reading ---------------------------------------------------

    def _read_table_records(self, table: DBTable) -> list[DBRecord]:
        """Read all records from a table, traversing interior nodes if needed."""
        if table.record_count == 0:
            return []

        data = self._get_buffer_data(table.root_buffer_id)
        node_type = data[0]
        records: list[DBRecord] = []

        if node_type == NODE_VAR_REC:
            def callback(key, rec_data):
                records.append(self._parse_record(table, key, rec_data))
            self._parse_var_rec_node(data, callback)
        elif node_type == NODE_FIXED_REC:
            def callback(key, rec_data):
                records.append(self._parse_record(table, key, rec_data))
            self._parse_fixed_rec_node(data, callback)
        elif node_type == NODE_INTERIOR:
            records = self._traverse_interior_node(table, table.root_buffer_id)

        table.records = records
        return records

    def _traverse_interior_node(self, table: DBTable, buffer_id: int) -> list[DBRecord]:
        """Recursively traverse a B-tree to find leaf records."""
        data = self._get_buffer_data(buffer_id)
        node_type = data[0]
        records: list[DBRecord] = []

        if node_type == NODE_INTERIOR:
            key_count = struct.unpack(">i", data[1:5])[0]
            for i in range(key_count):
                offset = 5 + i * 12
                child_buf = struct.unpack(">i", data[offset + 8: offset + 12])[0]
                records.extend(self._traverse_interior_node(table, child_buf))
        elif node_type == NODE_VAR_REC:
            def callback(key, rec_data):
                records.append(self._parse_record(table, key, rec_data))
            self._parse_var_rec_node(data, callback)
        elif node_type == NODE_FIXED_REC:
            def callback(key, rec_data):
                records.append(self._parse_record(table, key, rec_data))
            self._parse_fixed_rec_node(data, callback)

        return records

    def _parse_record(self, table: DBTable, key: int, rec_data: bytes) -> DBRecord:
        """Parse a record handling both regular and sparse columns."""
        fields: dict[int, Any] = {}
        pos = 0
        field_types = table.parsed_field_types
        sparse_columns = table.sparse_columns

        # Non-sparse fields
        for col_idx, field_type in enumerate(field_types):
            if pos >= len(rec_data):
                break
            if col_idx in sparse_columns:
                continue
            value, consumed = self._read_field_value(field_type, rec_data, pos)
            if consumed > 0:
                fields[col_idx] = value
                pos += consumed
            else:
                break

        # Sparse fields: count(1) + (col_idx(1) + data) * count
        if pos < len(rec_data):
            sparse_count = rec_data[pos]
            pos += 1
            for _ in range(sparse_count):
                if pos >= len(rec_data):
                    break
                col_idx = rec_data[pos]
                pos += 1
                if col_idx < len(field_types):
                    field_type = field_types[col_idx]
                    value, consumed = self._read_field_value(field_type, rec_data, pos)
                    if consumed > 0:
                        fields[col_idx] = value
                        pos += consumed

        return DBRecord(key=key, fields=fields, raw_data=rec_data)

    def _read_field_value(
        self, field_type: int, data: bytes, pos: int
    ) -> tuple[Any, int]:
        """Read a single field value. Returns (value, bytes_consumed)."""
        if pos >= len(data):
            return None, 0

        if field_type == FIELD_STRING:
            if pos + 4 > len(data):
                return None, 0
            str_len = struct.unpack(">i", data[pos: pos + 4])[0]
            pos += 4
            if str_len < 0:
                return None, 0
            if str_len == 0:
                return "", 4
            if pos + str_len > len(data):
                return None, 0
            return data[pos: pos + str_len].decode("utf-8", errors="replace"), 4 + str_len

        elif field_type == FIELD_LONG:
            if pos + 8 > len(data):
                return None, 0
            return struct.unpack(">q", data[pos: pos + 8])[0], 8

        elif field_type == FIELD_INT:
            if pos + 4 > len(data):
                return None, 0
            return struct.unpack(">i", data[pos: pos + 4])[0], 4

        elif field_type == FIELD_SHORT:
            if pos + 2 > len(data):
                return None, 0
            return struct.unpack(">h", data[pos: pos + 2])[0], 2

        elif field_type == FIELD_BYTE:
            return data[pos], 1

        elif field_type == FIELD_BOOLEAN:
            return data[pos] != 0, 1

        elif field_type == FIELD_VARIABLE_LENGTH:
            if pos + 4 > len(data):
                return None, 0
            var_len = struct.unpack(">i", data[pos: pos + 4])[0]
            pos += 4
            if var_len < 0:
                return None, 0
            if var_len == 0:
                return b"", 4
            if pos + var_len > len(data):
                return None, 0
            return data[pos: pos + var_len], 4 + var_len

        elif field_type == FIELD_BINARY:
            if pos + 4 > len(data):
                return None, 0
            bin_len = struct.unpack(">i", data[pos: pos + 4])[0]
            pos += 4
            if bin_len < 0:
                return None, 0
            if bin_len == 0:
                return b"", 4
            if pos + bin_len > len(data):
                return None, 0
            return data[pos: pos + bin_len], 4 + bin_len

        return None, 0

    # ---- Public API -------------------------------------------------------

    def decode_address(self, address_key: int) -> str:
        """Decode an address key to a human-readable address string."""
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

        if addr_type in (ADDR_ABSOLUTE_TYPE, ADDR_RELOCATABLE_TYPE):
            base_index = (address_key >> 32) & 0xFFF
            if base_index < len(self.address_map):
                base_name = self.address_map[base_index].name
                if addr_type == ADDR_RELOCATABLE_TYPE:
                    actual_offset = offset + self.image_base
                    return f"{base_name}:0x{actual_offset:x}"
                return f"{base_name}:0x{offset:x}"
            return f"unknown:0x{offset:x}"

        if addr_type == ADDR_OLD_TYPE:
            return f"0x{address_key & 0xFFFFFFFFFFFFFFFF:x}"

        return f"type{addr_type}:0x{offset:x}"

    def get_symbols(self) -> list[dict[str, Any]]:
        """Extract all symbols with their addresses.

        Returns list of dicts with keys:
            key, name, address, address_key, namespace,
            symbol_type, symbol_type_name, flags
        """
        symbols_table = self.tables.get("Symbols")
        if not symbols_table:
            return []

        records = self._read_table_records(symbols_table)
        symbols = []

        for rec in records:
            name = rec.fields.get(0, "")
            address_key = rec.fields.get(1, 0)
            namespace = rec.fields.get(2, 0)
            symbol_type = rec.fields.get(3, 0)
            flags = rec.fields.get(4, 0)

            address_str = self.decode_address(address_key)
            type_name = SYMBOL_TYPE_NAMES.get(symbol_type, f"Unknown({symbol_type})")

            symbols.append({
                "key": rec.key,
                "name": name,
                "address": address_str,
                "address_key": address_key,
                "namespace": namespace,
                "symbol_type": symbol_type,
                "symbol_type_name": type_name,
                "flags": flags,
            })

        return symbols

    def get_memory_blocks(self) -> list[dict[str, Any]]:
        """Extract memory block definitions with permissions.

        Returns list of dicts with keys:
            key, name, permissions, permissions_raw, start_address,
            start_address_key, length, end_address, segment, source, comments
        """
        mem_table = self.tables.get("Memory Blocks")
        if not mem_table:
            return []

        records = self._read_table_records(mem_table)
        blocks = []

        for rec in records:
            name = rec.fields.get(0, "")
            comments = rec.fields.get(1, "")
            source_name = rec.fields.get(2, "")
            flags = rec.fields.get(3, 0)
            start_addr_key = rec.fields.get(4, 0)
            length = rec.fields.get(5, 0)
            segment = rec.fields.get(6, 0)

            perms = {
                "read": bool(flags & 1),
                "write": bool(flags & 2),
                "execute": bool(flags & 4),
            }

            addr_offset = start_addr_key & ADDR_OFFSET_MASK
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
        """Return list of all table names in the database."""
        return list(self.tables.keys())

    def get_table(self, name: str) -> DBTable | None:
        """Get a table by name."""
        return self.tables.get(name)

    def get_info(self) -> dict[str, Any]:
        """Get database metadata."""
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
