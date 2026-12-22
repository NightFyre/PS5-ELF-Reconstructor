#!/usr/bin/env python3
# ============================================================================
# NightFyre Frameworks
# PS5 ELF Reconstructor - ELF Header Repair
# Version: 0.1.4
#
# Reference implementation: Julien Legay (julienlgy)
# https://github.com/julienlgy/PS5-SELF-TO-ELF
# Adaptation: NightFyre / xCENTx
# Additional attribution: CREDITS.md
# ============================================================================

import argparse
import struct
from pathlib import Path


ELF_HEADER = '<16sHHIQQQIHHHHHH'
PROGRAM_HEADER = '<IIQQQQQQ'


def Main():
    Parser = argparse.ArgumentParser(
        description='Remove invalid ELF64 section-table references from a copy')
    Parser.add_argument('Input', type=Path)
    Parser.add_argument('Output', type=Path)
    Args = Parser.parse_args()

    Data = bytearray(Args.Input.read_bytes())
    if len(Data) < 64 or Data[:6] != b'\x7fELF\x02\x01':
        raise ValueError('Expected extracted little-endian ELF64, not SELF')
    Header = list(struct.unpack_from(ELF_HEADER, Data))
    ProgramOffset, ProgramEntrySize, ProgramCount = Header[5], Header[9], Header[10]
    if (Header[2] != 62 or Header[8] != 64 or ProgramEntrySize != 56
            or ProgramOffset + ProgramCount * ProgramEntrySize > len(Data)):
        raise ValueError('Invalid or unsupported ELF/program header')

    # Reject truncated runtime segments before changing the ELF header.
    for Index in range(ProgramCount):
        Program = struct.unpack_from(PROGRAM_HEADER, Data,
                                     ProgramOffset + Index * ProgramEntrySize)
        if (Program[0] in (1, 2) and Program[5]
                and Program[2] + Program[5] > len(Data)):
            raise ValueError('Truncated runtime segment')

    SectionOffset, EntrySize, SectionCount, NameIndex = (
        Header[6], Header[11], Header[12], Header[13])
    if SectionOffset and SectionOffset + 64 <= len(Data) and SectionCount == 0:
        raise ValueError('Extended section numbering not supported')

    # Clear only invalid section-table fields; retain the original runtime image.
    if SectionOffset and (EntrySize != 64
                          or SectionOffset + max(SectionCount, 1) * 64 > len(Data)
                          or NameIndex >= SectionCount):
        Header[6] = Header[11] = Header[12] = Header[13] = 0
        struct.pack_into(ELF_HEADER, Data, 0, *Header)
        print('Removed invalid section table reference')
    else:
        print('No section table repair required')

    with Args.Output.open('xb') as File:
        File.write(Data)


if __name__ == '__main__':
    Main()
