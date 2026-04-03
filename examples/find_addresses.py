"""
Search for symbols near specific addresses in a Ghidra database.

Useful for finding what code/data lives at or near a known address.

Usage:
    python3 find_addresses.py /path/to/db.1.gbf 0x20000074 0x8000000 [...]
    python3 find_addresses.py /path/to/db.1.gbf --range 0x20000000 0x20010000
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from ghidra_db import GhidraDatabase


def parse_address(addr_str: str) -> int:
    """Parse hex address string to integer."""
    return int(addr_str, 16)


def find_near_symbols(symbols: list, target: int, radius: int = 0x1000):
    """Find symbols within radius bytes of target address."""
    results = []
    for sym in symbols:
        addr = sym.get("address", "")
        if addr.startswith("ram:"):
            addr_val = int(addr.split(":")[1], 16)
        elif addr.startswith("0x"):
            addr_val = int(addr, 16)
        else:
            continue

        if abs(addr_val - target) <= radius:
            results.append((addr_val, sym))

    results.sort(key=lambda x: x[0])
    return results


def find_in_range(symbols: list, start: int, end: int):
    """Find symbols within address range [start, end)."""
    results = []
    for sym in symbols:
        addr = sym.get("address", "")
        if addr.startswith("ram:"):
            addr_val = int(addr.split(":")[1], 16)
        elif addr.startswith("0x"):
            addr_val = int(addr, 16)
        else:
            continue

        if start <= addr_val < end:
            results.append((addr_val, sym))

    results.sort(key=lambda x: x[0])
    return results


def main(db_path: str, addresses: list = None, addr_range: tuple = None):
    db = GhidraDatabase(db_path)
    symbols = db.get_symbols()

    if not symbols:
        print("No symbols found.")
        db.close()
        return

    if addresses:
        print(f"Searching near {len(addresses)} address(es) in {db_path}")
        print(f"Radius: 0x1000 (4 KB)")
        print()

        for addr_str in addresses:
            target = parse_address(addr_str)
            print(f"=== Near 0x{target:08x} ===")
            results = find_near_symbols(symbols, target)

            if results:
                print(
                    f"  {'Address':<16s} {'Offset':>8s} {'Type':<12s} {'Name'}"
                )
                print(f"  {'-'*14}  {'-'*6}  {'-'*10}  {'-'*30}")
                for addr_val, sym in results:
                    offset = addr_val - target
                    offset_str = (
                        f"+0x{offset:x}" if offset >= 0 else f"-0x{-offset:x}"
                    )
                    print(
                        f"  {sym['address']:<16s} {offset_str:>8s} {sym['type']:<12s} {sym['name']}"
                    )
            else:
                print("  No symbols found nearby")
            print()

    if addr_range:
        start, end = addr_range
        print(f"Symbols in range 0x{start:08x} - 0x{end:08x}")
        print()

        results = find_in_range(symbols, start, end)
        if results:
            print(
                f"  {'Address':<16s} {'Type':<12s} {'Name'}"
            )
            print(f"  {'-'*14}  {'-'*10}  {'-'*30}")
            for addr_val, sym in results:
                print(
                    f"  {sym['address']:<16s} {sym['type']:<12s} {sym['name']}"
                )
            print(f"\n  Total: {len(results)} symbols in range")
        else:
            print("  No symbols found in range")

    db.close()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage:")
        print(f"  {sys.argv[0]} /path/to/db.1.gbf 0xADDR [0xADDR ...]")
        print(f"  {sys.argv[0]} /path/to/db.1.gbf --range 0xSTART 0xEND")
        sys.exit(1)

    db_path = sys.argv[1]
    args = sys.argv[2:]

    if args and args[0] == "--range":
        if len(args) < 3:
            print("Error: --range requires START and END addresses")
            sys.exit(1)
        start = parse_address(args[1])
        end = parse_address(args[2])
        main(db_path, addr_range=(start, end))
    else:
        main(db_path, addresses=args)
