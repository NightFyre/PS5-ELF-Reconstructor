# ============================================================================
# NightFyre Frameworks
# PS5 ELF Reconstructor - IDA Function Importer
# Version: 0.1.4
#
# Research references: See CREDITS.md
# Adaptation: NightFyre / xCENTx
# Additional attribution: CREDITS.md
# ============================================================================

import csv
import time
from pathlib import Path

import ida_auto
import ida_bytes
import ida_funcs
import ida_kernwin
import ida_nalt
import ida_segment
import ida_ua



# Zero imports all recovered ranges; a positive value limits the import.
IMPORT_LIMIT = 0

PROGRESS_INTERVAL = 5000


def ImportFunction(Start, End):
    Segment = ida_segment.getseg(Start)

    if not Segment:
        return "UNMAPPED"

    if not Segment.perm & ida_segment.SEGPERM_EXEC:
        return "NOT_EXECUTABLE"

    if End <= Start or End > Segment.end_ea:
        return "INVALID_RANGE"

    # Preserve existing functions.
    Function = ida_funcs.get_func(Start)

    if Function:
        if Function.start_ea != Start:
            return "OVERLAP"

        if Function.end_ea != End:
            return "BOUNDARY_MISMATCH"

        return "EXISTING"

    # Ensure the entry point is an instruction.
    Flags = ida_bytes.get_full_flags(Start)

    if not ida_bytes.is_code(Flags) and not ida_ua.create_insn(Start):
        return "INSTRUCTION_FAILED"

    # Register the recovered unwind range.
    if not ida_funcs.add_func(Start, End):
        return "FUNCTION_FAILED"

    Function = ida_funcs.get_func(Start)

    if not Function:
        return "VERIFICATION_FAILED"

    if Function.start_ea != Start or \
       Function.end_ea != End:
        return "BOUNDARY_MISMATCH"

    return "CREATED"


def Main():
    # Select the recovered function range table.
    CsvPath = ida_kernwin.ask_file(
        False,
        "*.csv",
        "Select recovered function ranges"
    )

    if not CsvPath:
        print("[NightFyre] Import cancelled")
        return

    CsvPath = Path(CsvPath)

    if not CsvPath.is_file():
        print("[NightFyre] Invalid CSV path")
        return

    LogPath = CsvPath.parent / "function_import.log"

    ImageBase = ida_nalt.get_imagebase()

    with open(CsvPath, newline="") as File:
        Ranges = list(csv.DictReader(File))

    if IMPORT_LIMIT:
        Ranges = Ranges[:IMPORT_LIMIT]

    Total = len(Ranges)

    Statistics = {
        "CREATED": 0,
        "EXISTING": 0,
        "OVERLAP": 0,
        "BOUNDARY_MISMATCH": 0,
        "UNMAPPED": 0,
        "NOT_EXECUTABLE": 0,
        "INVALID_RANGE": 0,
        "INSTRUCTION_FAILED": 0,
        "FUNCTION_FAILED": 0,
        "VERIFICATION_FAILED": 0
    }

    print("\n[NightFyre] PS5 Function Importer")
    print(f"Image base: 0x{ImageBase:X}")
    print(f"Import count: {Total:,}")

    StartTime = time.time()
    Processed = 0

    # Preserve the previous autoanalysis setting.
    PreviousAnalysis = ida_auto.is_auto_enabled()

    ida_auto.enable_auto(False)

    WaitBoxShown = False
    try:
        ida_kernwin.show_wait_box("Importing recovered PS5 functions...")
        WaitBoxShown = True

        with open(LogPath, "w") as Log:
            Log.write("Start,End,Result\n")

            for Range in Ranges:
                if ida_kernwin.user_cancelled():
                    print("\nImport cancelled.")
                    break

                Start = ImageBase + int(
                    Range["StartRva"], 16
                )

                End = ImageBase + int(
                    Range["EndRva"], 16
                )

                Result = ImportFunction(Start, End)

                Statistics[Result] += 1
                Processed += 1

                if Result not in ("CREATED", "EXISTING"):
                    Log.write(
                        f"0x{Start:X},"
                        f"0x{End:X},"
                        f"{Result}\n"
                    )

                if Processed % PROGRESS_INTERVAL == 0:
                    Elapsed = time.time() - StartTime

                    Rate = Processed / max(Elapsed, 0.001)

                    Message = (
                        f"Processed: {Processed:,}/{Total:,}\n"
                        f"Created: {Statistics['CREATED']:,}\n"
                        f"Rate: {Rate:.1f}/sec"
                    )

                    ida_kernwin.replace_wait_box(Message)

                    print(Message.replace("\n", " | "))

    finally:
        try:
            if WaitBoxShown:
                ida_kernwin.hide_wait_box()
        finally:
            ida_auto.enable_auto(PreviousAnalysis)

    Elapsed = time.time() - StartTime

    print("\n[NightFyre] Import results")
    print("-" * 48)

    for Name, Count in Statistics.items():
        print(f"{Name:24s}: {Count:,}")

    print("-" * 48)
    print(f"Processed: {Processed:,}")
    print(f"Elapsed: {Elapsed:.2f} seconds")
    print(f"Log: {LogPath}")


if __name__ == "__main__":
    Main()
