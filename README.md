# ghidra-db-reader

A pure Python library for reading Ghidra project databases (`.gbf` files) without requiring Ghidra to be installed. Extract symbols, memory blocks, and other program data directly from Ghidra's binary database format.

## Features

- **Pure Python** — No Java, no Ghidra installation required
- **Symbol extraction** — Extract all symbols with addresses, types, and names
- **Memory block parsing** — Read memory layouts with R/W/X permissions
- **B-tree database reader** — Full implementation of Ghidra's database format
- **Sparse column support** — Handles Ghidra's variable-length record encoding
- **Address map resolution** — Decodes address keys to human-readable addresses
- **CLI and library API** — Use as a command-line tool or import as a module

## Installation

No dependencies required — just Python 3.7+.

```bash
git clone https://github.com/yourusername/ghidra-db-reader.git
cd ghidra-db-reader
```

## Quick Start

### Extract symbols to CSV

```bash
python3 extract_symbols.py /path/to/project.rep/idata/00/~00000000.db/db.1.gbf
```

Output: `symbols.csv` with columns: `address`, `name`, `type`, `type_id`, `string_data`, `flags`

### Extract memory blocks

```bash
python3 -c "
from ghidra_db import GhidraDatabase

db = GhidraDatabase('/path/to/db.1.gbf')
blocks = db.get_memory_blocks()
for b in blocks:
    perms = ''
    if b['permissions']['read']: perms += 'R'
    if b['permissions']['write']: perms += 'W'
    if b['permissions']['execute']: perms += 'X'
    print(f\"{b['name']:<20s} [{perms:<3s}] {b['start_address']}  {b['length']} bytes\")
db.close()
"
```

## Library API

### GhidraDatabase

The core class for reading a single `.gbf` database file.

```python
from ghidra_db import GhidraDatabase

db = GhidraDatabase('/path/to/db.1.gbf')

# List all tables in the database
tables = db.list_tables()
print(f"Tables: {tables}")

# Extract all symbols
symbols = db.get_symbols()
for sym in symbols:
    print(f"{sym['address']:20s} {sym['name']}")

# Extract memory blocks
blocks = db.get_memory_blocks()
for b in blocks:
    print(f"{b['name']}: R={b['permissions']['read']} W={b['permissions']['write']} X={b['permissions']['execute']}")

db.close()
```

### GhidraProject

High-level API for reading entire Ghidra projects.

```python
from ghidra_project import GhidraProject, find_projects

# Find all projects in a directory
projects = find_projects('/path/to/projects')
for p in projects:
    print(f"Project: {p.name} at {p.location}")

# Open a project
project = GhidraProject.open('/path/to/location', 'projectname')

# Extract symbols from all binaries
all_symbols = project.extract_all_symbols()
for db_path, symbols in all_symbols.items():
    print(f"{db_path.name}: {len(symbols)} symbols")

# Extract memory blocks from all binaries
all_blocks = project.extract_all_memory_blocks()
for db_path, blocks in all_blocks.items():
    print(f"{db_path.name}: {len(blocks)} memory blocks")

project.close()
```

## CLI Usage

```bash
# Scan for projects
python3 ghidra_project.py /path/to/directory --scan

# Show project tree
python3 ghidra_project.py /path/to/project --tree

# Extract symbols (project-level)
python3 ghidra_project.py /path/to/project --symbols

# Extract symbols (direct database)
python3 ghidra_project.py --db /path/to/db.1.gbf --symbols

# Extract memory blocks
python3 ghidra_project.py /path/to/project --memory
python3 ghidra_project.py --db /path/to/db.1.gbf --memory

# JSON output
python3 ghidra_project.py /path/to/project --symbols --json
python3 ghidra_project.py --db /path/to/db.1.gbf --memory --json
```

## Understanding Ghidra's Database Format

### File Structure

A Ghidra project consists of:

```
project.gpr          # Empty marker file
project.rep/         # Repository directory
├── project.prp      # Project properties (XML)
├── projectState     # Lock file
├── idata/
│   ├── 00/          # Root folder data
│   │   ├── ~index.dat       # File index
│   │   ├── ~00000000.db/    # Database for first binary
│   │   │   └── db.1.gbf     # Main program database
│   │   ├── ~00000001.db/    # Database for second binary
│   │   │   └── db.1.gbf
│   │   └── *.prp            # File/folder properties
│   └── 01/          # Subfolder data
│       └── ...
```

### .gbf Database Format

Each `.gbf` file is a B-tree database containing:

| Table | Description |
|---|---|
| **Symbols** | All symbols (functions, labels, variables) with addresses |
| **Memory Blocks** | Memory regions with R/W/X permissions |
| **Functions** | Function definitions |
| **Instructions** | Disassembled instructions |
| **Data** | Defined data items |
| **AddressMap** | Address space mappings (ram, rom, etc.) |
| **ProgramInfo** | Program metadata |

### Symbol Types

| Type ID | Name | Description |
|---|---|---|
| 0 | Label | Code labels |
| 1 | Function | Function entry points |
| 3 | Switch | Switch table entries |
| 5 | Function | Functions (alternate encoding) |
| 6 | Namespace | Namespace/grouping symbols |
| 7 | LocalVar | Local variable names |

### Memory Block Permissions

| Bit | Permission |
|---|---|
| 0 | Read |
| 1 | Write |
| 2 | Execute |
| 3 | Initialized |
| 4 | Volatile |
| 5 | Bitmapped |
| 6 | Overlay |

## Examples

See the `examples/` directory for complete usage examples:

- `basic_usage.py` — Basic symbol and memory block extraction
- `export_csv.py` — Export symbols to CSV format
- `compare_projects.py` — Compare symbols across multiple binaries
- `find_addresses.py` — Search for symbols near specific addresses

## Architecture

```
ghidra_db.py          # Core database reader (standalone)
ghidra_project.py     # Project-level API (uses ghidra_db.py)
extract_symbols.py    # Standalone CLI for symbol extraction
```

### Key Components

| Component | Description |
|---|---|
| `GhidraDatabase` | Reads `.gbf` files, parses B-tree nodes, extracts records |
| `DBTable` | Table metadata with sparse column support |
| `DBRecord` | Individual record with field parsing |
| `AddressMapEntry` | Address space mapping entries |
| `GhidraProject` | High-level project API |
| `ProjectLocator` | Locates projects by `.gpr` marker + `.rep` directory |

## Limitations

- **Read-only** — Cannot modify databases
- **No Ghidra runtime** — Some data (like decompiler output) requires Ghidra's analysis engine
- **Schema-dependent** — Newer Ghidra versions may add fields not yet supported
- **No journal merging** — Change journals (`db.N.gbf` where N > 1) are read as-is

## License

MIT License — see LICENSE file.

## Acknowledgments

This project reverse-engineered Ghidra's database format by studying the Java source code:
- `LocalBufferFile.java` — Buffer file format
- `BufferMgr.java` — Buffer management
- `BTreeNode.java` — B-tree node implementations
- `MasterTable.java` — Table metadata storage
- `Table.java` — Table record iteration
- `SymbolDatabaseAdapter.java` — Symbol table schema
- `MemoryMapDBAdapter.java` — Memory block schema
