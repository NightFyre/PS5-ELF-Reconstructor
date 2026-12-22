#!/usr/bin/env python3
# ============================================================================
# NightFyre Frameworks
# PS5 ELF Reconstructor - Unwind Function Extraction
# Version: 0.1.4
#
# Research references: See CREDITS.md
# Adaptation: NightFyre / xCENTx
# Additional attribution: CREDITS.md
# ============================================================================

import argparse
import csv
import struct
from pathlib import Path

def ReadLEB128(Data, Cursor, Limit, Signed=False):
    Value = 0
    Shift = 0

    while Cursor < Limit:
        Byte = Data[Cursor]
        Cursor += 1

        Value |= (Byte & 0x7F) << Shift
        Shift += 7

        if Shift > 70:
            raise ValueError('Invalid LEB128 value')

        if Byte & 0x80:
            continue

        if Signed and Byte & 0x40:
            Value -= 1 << Shift

        return Value, Cursor

    raise ValueError('Truncated LEB128 value')


def SkipEncodedPointer(Data, Cursor, Limit, Encoding):
    if Encoding == 0xFF:
        return Cursor

    Format = Encoding & 0x0F
    Application = Encoding & 0x70

    # Aligned pointers require separate address-aware handling.
    if Application not in (0, 0x10, 0x20, 0x30, 0x40):
        raise ValueError(
            f'Unsupported pointer application: 0x{Encoding:02X}'
        )

    if Format in (0x01, 0x09):
        _, Cursor = ReadLEB128(
            Data, Cursor, Limit, Format == 0x09
        )
        return Cursor

    Sizes = {
        0x00: 8,
        0x02: 2,
        0x03: 4,
        0x04: 8,
        0x0A: 2,
        0x0B: 4,
        0x0C: 8,
    }

    if Format not in Sizes:
        raise ValueError(
            f'Unsupported pointer format: 0x{Encoding:02X}'
        )

    Cursor += Sizes[Format]

    if Cursor > Limit:
        raise ValueError('Truncated encoded pointer')

    return Cursor


def ParseCie(Data, Offset, Length):
    Limit = Offset + Length + 4
    Cursor = Offset + 8

    if Limit > len(Data) or Cursor >= Limit:
        raise ValueError('Truncated CIE')

    Version = Data[Cursor]
    Cursor += 1

    if Version != 1:
        raise ValueError(f'Unsupported CIE version: {Version}')

    # Read the null-terminated augmentation string.
    End = Data.find(b'\x00', Cursor, Limit)

    if End == -1:
        raise ValueError('Invalid CIE augmentation string')

    Augmentation = Data[Cursor:End].decode('ascii')
    Cursor = End + 1

    CodeAlignment, Cursor = ReadLEB128(
        Data, Cursor, Limit
    )

    DataAlignment, Cursor = ReadLEB128(
        Data, Cursor, Limit, True
    )

    if Cursor >= Limit:
        raise ValueError('Missing return register')

    ReturnRegister = Data[Cursor]
    Cursor += 1

    if (
        CodeAlignment != 1
        or DataAlignment != -8
        or ReturnRegister != 16
    ):
        raise ValueError('Unsupported CIE alignment or register')

    if not Augmentation.startswith('z'):
        raise ValueError(
            f'Unsupported CIE augmentation: {Augmentation}'
        )

    AugmentationLength, Cursor = ReadLEB128(
        Data, Cursor, Limit
    )

    AugmentationEnd = Cursor + AugmentationLength

    if AugmentationEnd > Limit:
        raise ValueError('Invalid augmentation length')

    FdeEncoding = None
    LsdaEncoding = None
    PersonalityEncoding = None

    for Character in Augmentation[1:]:
        if Character == 'S':
            continue

        if Cursor >= AugmentationEnd:
            raise ValueError('Truncated augmentation data')

        Encoding = Data[Cursor]
        Cursor += 1

        if Character == 'R':
            FdeEncoding = Encoding

        elif Character == 'L':
            LsdaEncoding = Encoding

        elif Character == 'P':
            PersonalityEncoding = Encoding

            Cursor = SkipEncodedPointer(
                Data,
                Cursor,
                AugmentationEnd,
                Encoding
            )

        else:
            raise ValueError(
                f'Unsupported augmentation: {Character}'
            )

    if Cursor != AugmentationEnd:
        raise ValueError('Augmentation length mismatch')

    # The existing FDE decoder requires pcrel/sdata4.
    if FdeEncoding != 0x1B:
        raise ValueError(
            f'Unsupported FDE encoding: {FdeEncoding}'
        )

    return {
        'Augmentation': Augmentation,
        'FdeEncoding': FdeEncoding,
        'LsdaEncoding': LsdaEncoding,
        'PersonalityEncoding': PersonalityEncoding,
    }

def Extract(Data):
    if len(Data) < 64 or Data[:6] != b'\x7fELF\x02\x01':
        raise ValueError('Expected little-endian ELF64')

    Header = struct.unpack_from('<16sHHIQQQIHHHHHH', Data)
    ProgramOffset, ProgramEntrySize, ProgramCount = Header[5], Header[9], Header[10]
    if (Header[2] != 62 or Header[8] != 64 or ProgramEntrySize != 56
            or ProgramOffset + ProgramCount * ProgramEntrySize > len(Data)):
        raise ValueError('Invalid program headers')

    Programs = [
        struct.unpack_from('<IIQQQQQQ', Data, ProgramOffset + Index * ProgramEntrySize)
        for Index in range(ProgramCount)
    ]
    Loads = [Program for Program in Programs if Program[0] == 1]

    # Unwind addresses are RVAs, not file offsets; only file-backed ranges are valid.
    def RvaToOffset(Address, Size):
        for Program in Loads:
            if Program[3] <= Address and Address + Size <= Program[3] + Program[5]:
                Offset = Program[2] + Address - Program[3]
                if Offset + Size <= len(Data):
                    return Offset
        raise ValueError(f'Unmapped range at 0x{Address:X}')

    Headers = [Program for Program in Programs if Program[0] == 0x6474E550]
    if len(Headers) != 1:
        raise ValueError('Expected one GNU EH frame header')

    EhHeader = Headers[0]
    Base, Size = EhHeader[3], EhHeader[5]
    HeaderOffset = RvaToOffset(Base, Size)
    if Size < 12 or Data[HeaderOffset:HeaderOffset + 4] != bytes((1, 0x1B, 3, 0x3B)):
        raise ValueError('Unsupported unwind header encoding')

    Relative, Count = struct.unpack_from('<iI', Data, HeaderOffset + 4)
    EhStart = Base + 4 + Relative
    if not Count or 12 + Count * 8 > Size:
        raise ValueError('Invalid unwind table size')

    Rows = []
    Cies = {}
    PreviousEnd = -1

    for Index in range(Count):
        TableOffset = HeaderOffset + 12 + Index * 8
        StartRelative, FdeRelative = struct.unpack_from('<ii', Data, TableOffset)
        Start, Fde = Base + StartRelative, Base + FdeRelative
        FdeOffset = RvaToOffset(Fde, 16)
        Length, Back, Initial, Span = struct.unpack_from('<IIii', Data, FdeOffset)

        if Length < 12 or Length == 0xFFFFFFFF or not Back:
            raise ValueError(f'Unsupported FDE at 0x{Fde:X}')

        RvaToOffset(Fde, Length + 4)

        # FDEs contain a backward reference relative to the CIE pointer field.
        Cie = Fde + 4 - Back
        if Cie < EhStart or Cie >= Fde:
            raise ValueError('Invalid CIE reference')

        if Cie not in Cies:
            CieOffset = RvaToOffset(Cie, 8)
            CieLength, CieId = struct.unpack_from('<II', Data, CieOffset)

            if CieId or CieLength < 9 or CieLength == 0xFFFFFFFF:
                raise ValueError(f'Invalid CIE at 0x{Cie:X}')

            RvaToOffset(Cie, CieLength + 4)
            try:
                Metadata = ParseCie(Data, CieOffset, CieLength)
            except ValueError as Error:
                raise ValueError(f'CIE at 0x{Cie:X}: {Error}') from Error

            Cies[Cie] = Metadata
            print(f'CIE 0x{Cie:08X}: {Metadata["Augmentation"]}, '
                  f'FDE encoding 0x{Metadata["FdeEncoding"]:02X}')

        # Cross-check the header table against the FDE and executable segment.
        End = Start + Span
        if Fde + 8 + Initial != Start or Span <= 0 or Start < PreviousEnd:
            raise ValueError(f'Invalid or overlapping FDE at 0x{Fde:X}')

        if not any(Program[1] & 1 and Program[3] <= Start < End <= Program[3] + Program[5]
                   for Program in Loads):
            raise ValueError('FDE outside executable file-backed segment')

        RvaToOffset(Start, Span)
        Rows.append((f'0x{Start:08X}', f'0x{End:08X}', Span,
                     f'0x{Fde:08X}', f'0x{Cie:08X}'))
        PreviousEnd = End

    print(f'Unique CIE records: {len(Cies):,}')
    return Rows


def Main():
    Parser = argparse.ArgumentParser(description='Recover validated unwind ranges from extracted PS5 ELF')
    Parser.add_argument('Input', type=Path)
    Parser.add_argument('Output', type=Path)
    Args = Parser.parse_args()
    Rows = Extract(Args.Input.read_bytes())
    with Args.Output.open('x', newline='') as File:
        Writer = csv.writer(File, lineterminator='\n')
        Writer.writerow(('StartRva','EndRva','Size','FdeRva','CieRva'))
        Writer.writerows(Rows)
    print(f'Recovered ranges: {len(Rows):,}')
    print(f'Exported: {Args.Output}')

if __name__ == '__main__':
    Main()
