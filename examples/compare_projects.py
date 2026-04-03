"""
Compare symbols across multiple Ghidra databases.

Useful for finding common functions, renamed symbols, and differences
between firmware versions or build variants.

Usage:
    python3 compare_projects.py /path/to/db1.gbf /path/to/db2.gbf [...]
"""

import sys
from pathlib import Path
from collections import Counter

sys.path.insert(0, str(Path(__file__).parent.parent))

from ghidra_db import GhidraDatabase


def load_symbols(db_path: str):
    db = GhidraDatabase(db_path)
    symbols = db.get_symbols()
    db.close()
    return symbols


def main(db_paths: list):
    all_symbols = {}
    for path in db_paths:
        name = Path(path).stem
        symbols = load_symbols(path)
        all_symbols[name] = symbols
        print(f"Loaded {len(symbols)} symbols from {name}")

    print()

    # Compare symbol counts by type
    print("Symbol counts by type:")
    print(f"  {'Type':<15s}", end="")
    for name in all_symbols:
        print(f" {name:>15s}", end="")
    print()
    print(f"  {'-'*13}", end="")
    for _ in all_symbols:
        print(f" {'-'*13}", end="")
    print()

    all_types = set()
    for symbols in all_symbols.values():
        all_types.update(s["type"] for s in symbols)

    for sym_type in sorted(all_types):
        print(f"  {sym_type:<15s}", end="")
        for name, symbols in all_symbols.items():
            count = sum(1 for s in symbols if s["type"] == sym_type)
            print(f" {count:>15d}", end="")
        print()

    print()

    # Find common function names
    func_sets = {}
    for name, symbols in all_symbols.items():
        func_sets[name] = set(
            s["name"]
            for s in symbols
            if s["type"] in ("Function", "Label") and s["name"]
        )

    if len(func_sets) >= 2:
        names = list(func_sets.keys())
        common = func_sets[names[0]]
        for name in names[1:]:
            common = common & func_sets[name]

        print(f"Common function/label names across all binaries: {len(common)}")
        if common:
            for name in sorted(common)[:20]:
                print(f"  {name}")
            if len(common) > 20:
                print(f"  ... and {len(common) - 20} more")

        print()

        # Find unique symbols per binary
        for name in names:
            others = set()
            for other_name, other_set in func_sets.items():
                if other_name != name:
                    others |= other_set
            unique = func_sets[name] - others
            print(f"Unique to {name}: {len(unique)} symbols")
            for sym in sorted(unique)[:10]:
                print(f"  {sym}")
            if len(unique) > 10:
                print(f"  ... and {len(unique) - 10} more")
            print()

    # Address overlap analysis
    if len(all_symbols) >= 2:
        print("Address overlap analysis:")
        addr_sets = {}
        for name, symbols in all_symbols.items():
            addr_sets[name] = set(
                s["address"] for s in symbols if s["address"].startswith("ram:")
            )

        names = list(addr_sets.keys())
        for i in range(len(names)):
            for j in range(i + 1, len(names)):
                overlap = addr_sets[names[i]] & addr_sets[names[j]]
                print(
                    f"  {names[i]} vs {names[j]}: {len(overlap)} shared addresses"
                )


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} /path/to/db1.gbf /path/to/db2.gbf [...]")
        sys.exit(1)

    main(sys.argv[1:])
