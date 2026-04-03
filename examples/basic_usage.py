"""
Basic usage example for ghidra-db-reader.

Demonstrates how to:
1. Open a Ghidra database file
2. List all tables
3. Extract symbols
4. Extract memory blocks
5. Decode addresses

Usage:
    python3 basic_usage.py /path/to/db.1.gbf
"""

import sys
from pathlib import Path

# Add parent directory to path for local development
sys.path.insert(0, str(Path(__file__).parent.parent))

from ghidra_db import GhidraDatabase


def main(db_path: str):
    db = GhidraDatabase(db_path)

    print("=" * 60)
    print(f"Database: {db_path}")
    print("=" * 60)

    # List all tables
    tables = db.list_tables()
    print(f"\nTables ({len(tables)}):")
    for name in sorted(tables):
        tbl = db.tables.get(name)
        if tbl:
            print(f"  {name}: {tbl.record_count} records")

    # Extract symbols
    print("\n" + "-" * 60)
    print("Symbols")
    print("-" * 60)
    symbols = db.get_symbols()
    if symbols:
        # Show breakdown by type
        from collections import Counter
        type_counts = Counter(s["type"] for s in symbols)
        print(f"Total: {len(symbols)} symbols")
        print("By type:")
        for t, c in type_counts.most_common():
            print(f"  {t}: {c}")

        print("\nFirst 20 symbols:")
        print(f"  {'Address':<20s} {'Type':<12s} {'Name'}")
        print(f"  {'-'*18}  {'-'*10}  {'-'*30}")
        for sym in symbols[:20]:
            print(f"  {sym['address']:<20s} {sym['type']:<12s} {sym['name']}")

        if len(symbols) > 20:
            print(f"  ... and {len(symbols) - 20} more")
    else:
        print("  No symbols found (binary may not be analyzed)")

    # Extract memory blocks
    print("\n" + "-" * 60)
    print("Memory Blocks")
    print("-" * 60)
    blocks = db.get_memory_blocks()
    if blocks:
        print(f"  {'Name':<20s} {'Perms':<6s} {'Start':<16s} {'Length':>10s}")
        print(f"  {'-'*18}  {'-'*4}  {'-'*14}  {'-'*10}")
        for b in blocks:
            perms = ""
            if b["permissions"]["read"]:
                perms += "R"
            if b["permissions"]["write"]:
                perms += "W"
            if b["permissions"]["execute"]:
                perms += "X"
            if not perms:
                perms = "---"
            print(
                f"  {b['name']:<20s} {perms:<6s} {b['start_address']:<16s} {b['length']:>10d}"
            )

        total = sum(b["length"] for b in blocks)
        print(f"\n  Total mapped: {total} bytes ({total / 1024:.1f} KB)")
    else:
        print("  No memory blocks found")

    # Show address map
    print("\n" + "-" * 60)
    print("Address Spaces")
    print("-" * 60)
    if db.address_map:
        for entry in db.address_map:
            print(f"  [{entry.index}] {entry.name} (segment={entry.segment})")
    else:
        print("  No address map entries found")

    db.close()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} /path/to/db.1.gbf")
        sys.exit(1)

    main(sys.argv[1])
