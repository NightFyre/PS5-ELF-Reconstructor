# ============================================================================
# NightFyre Frameworks
# PS5 ELF Reconstructor - IDA Import Symbol Resolver
# Version: 0.1.4
#
# Reference implementation: flatz / Aleksei Kulaev
# Upstream contributors: SiSTR0, buzzer-re
# https://github.com/flatz/ida_ps5_elf_plugin
# Adaptation: NightFyre / xCENTx
# Additional attribution: CREDITS.md
# ============================================================================

import base64
import hashlib
from pathlib import Path

import ida_name
import ida_nalt
import ida_kernwin
import ida_netnode

import ida_diskio

NID_SUFFIX = bytes.fromhex(
    "518D64A635DED8C1E6B039B1C3E55230"
)


def EncodeNid(Name):
    Digest = hashlib.sha1(
        Name.encode("utf-8") + NID_SUFFIX
    ).digest()

    return base64.b64encode(
        Digest[:8][::-1]
    ).decode("ascii").rstrip("=").replace("/", "-")


def LoadSymbols(SymbolPath):
    Symbols = {}

    with Path(SymbolPath).open("r", encoding="utf-8") as File:
        for Line in File:
            Name = Line.strip().split(":", 1)[0]

            if not Name:
                continue

            Nid = EncodeNid(Name)
            Symbols.setdefault(Nid, set()).add(Name)

            # Include the alternate underscore-prefixed spelling without duplicating names.
            Alternate = "_" + Name.lstrip("_")
            Nid = EncodeNid(Alternate)
            Symbols.setdefault(Nid, set()).add(Alternate)

    return Symbols


def Main():
    SymbolPath = Path(
        ida_diskio.idadir("cfg")
    ) / "ps5_symbols.txt"

    if not SymbolPath.is_file():
        ida_kernwin.warning(
            "PS5 symbol database not found:\n{}".format(SymbolPath)
        )
        return

    print("[NightFyre] Loading symbol database...")
    print("[NightFyre] Database: {}".format(SymbolPath))

    Symbols = LoadSymbols(SymbolPath)

    Stats = {
        "Total": 0,
        "Resolved": 0,
        "Unresolved": 0,
        "Ambiguous": 0,
        "Failed": 0,
        "Skipped": 0
    }

    # IDA stores import names separately from the address-name database.
    ImportNode = ida_netnode.netnode(
        "$ IDALDR node for ids loading $"
    )

    def ResolveImport(Address, Name, Ordinal):
        # Returning True tells IDA to continue enumerating imports.
        Stats["Total"] += 1

        if not Name:
            Stats["Skipped"] += 1
            return True

        Parts = Name.split("#")

        if len(Parts) != 3:
            Stats["Skipped"] += 1
            return True

        Nid = Parts[0]
        Matches = Symbols.get(Nid)

        if not Matches:
            Stats["Unresolved"] += 1
            return True

        if len(Matches) != 1:
            Stats["Ambiguous"] += 1
            return True

        ResolvedName = next(iter(Matches))

        if not ida_name.set_name(
            Address,
            ResolvedName,
            ida_name.SN_CHECK | ida_name.SN_NOWARN
        ):
            Stats["Failed"] += 1
            return True

        # Keep the import-name metadata in sync after a successful address rename.
        if ImportNode:
            ImportNode.supset_ea(
                Address,
                ResolvedName,
                ida_netnode.stag
            )

        Stats["Resolved"] += 1

        print(
            "[+] 0x{:X}: {} -> {}".format(
                Address, Name, ResolvedName
            )
        )

        return True

    ModuleCount = ida_nalt.get_import_module_qty()

    for Index in range(ModuleCount):
        ida_nalt.enum_import_names(
            Index,
            ResolveImport
        )

    Total = Stats["Total"] - Stats["Skipped"]

    Coverage = (
        Stats["Resolved"] / Total * 100.0
        if Total else 0.0
    )

    print("\n========== NightFyre ==========")
    print("PS5 Import Symbol Resolver v0.1.3")
    print("--------------------------------")
    print("Known NIDs:  {:,}".format(len(Symbols)))
    print("Modules:     {:,}".format(ModuleCount))

    for Key, Value in Stats.items():
        print("{:<12} {:,}".format(Key + ":", Value))

    print("Coverage:    {:.2f}%".format(Coverage))
    print("===============================")


if __name__ == "__main__":
    Main()
