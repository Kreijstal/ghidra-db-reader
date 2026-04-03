"""
Export symbols from a Ghidra database to CSV format.

Usage:
    python3 export_csv.py /path/to/db.1.gbf [output.csv]

If output.csv is not specified, defaults to 'symbols.csv' in the current directory.
"""

import sys
import csv
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from ghidra_db import GhidraDatabase


def export_symbols(db_path: str, output_path: str):
    db = GhidraDatabase(db_path)
    symbols = db.get_symbols()

    if not symbols:
        print("No symbols found.")
        db.close()
        return

    # Sort by address
    def sort_key(s):
        try:
            if s["address"].startswith("ram:"):
                return int(s["address"].split(":")[1], 16)
            elif s["address"].startswith("0x"):
                return int(s["address"], 16)
            else:
                return 0
        except:
            return 0

    symbols.sort(key=sort_key)

    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "address",
                "name",
                "type",
                "type_id",
                "string_data",
                "flags",
            ],
        )
        writer.writeheader()
        writer.writerows(symbols)

    from collections import Counter

    type_counts = Counter(s["type"] for s in symbols)

    print(f"Exported {len(symbols)} symbols to {output_path}")
    print(f"\nBreakdown by type:")
    for t, c in type_counts.most_common():
        print(f"  {t}: {c}")

    db.close()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} /path/to/db.1.gbf [output.csv]")
        sys.exit(1)

    db_path = sys.argv[1]
    output_path = sys.argv[2] if len(sys.argv) > 2 else "symbols.csv"

    export_symbols(db_path, output_path)
