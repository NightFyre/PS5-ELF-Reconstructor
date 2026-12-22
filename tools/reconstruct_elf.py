#!/usr/bin/env python3
# ============================================================================
# NightFyre Frameworks
# PS5 ELF Reconstructor - ELF Reconstruction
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
from extract_functions import ParseCie, ReadLEB128

PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_RELRO = 0x6474E552

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_HASH = 5
SHT_DYNAMIC = 6
SHT_NOBITS = 8
SHT_DYNSYM = 11

SHF_WRITE = 1
SHF_ALLOC = 2
SHF_EXECINSTR = 4

# ELF dynamic tags used to reconstruct linking metadata.
DT_PLTRELSZ = 0x02
DT_HASH = 0x04
DT_STRTAB = 0x05
DT_SYMTAB = 0x06
DT_RELA = 0x07
DT_RELASZ = 0x08
DT_RELAENT = 0x09
DT_STRSZ = 0x0A
DT_SYMENT = 0x0B
DT_JMPREL = 0x17
DT_SCE_HASHSZ = 0x6100003D
DT_SCE_SYMTABSZ = 0x6100003F

ELF_HEADER = "<16sHHIQQQIHHHHHH"
PROGRAM_HEADER = "<IIQQQQQQ"
SECTION_HEADER = "<IIQQQQIIQQ"
SYMBOL_ENTRY = "<IBBHQQ"


class ElfReconstructor:
    def __init__(self, Input):
        self.m_Data = bytearray(Path(Input).read_bytes())
        self.m_InputSize = len(self.m_Data)

        if self.m_InputSize < 64 or self.m_Data[:6] != b"\x7fELF\x02\x01":
            raise ValueError("Expected little-endian ELF64")

        self.m_Header = list(struct.unpack_from(ELF_HEADER, self.m_Data))

        if self.m_Header[2] != 62:
            raise ValueError("Expected x86-64 executable")

        ProgramOffset, EntrySize, Count = self.m_Header[5], self.m_Header[9], self.m_Header[10]
        if (self.m_Header[8] != 64 or EntrySize != 56
                or ProgramOffset + Count * EntrySize > self.m_InputSize):
            raise ValueError("Invalid program headers")

        self.m_Programs = []
        self.m_Sections = []
        self.m_Dynamic = {}
        self.m_SectionNames = bytearray(b"\x00")

        for Index in range(Count):
            Offset = ProgramOffset + Index * EntrySize
            Program = struct.unpack_from(PROGRAM_HEADER, self.m_Data, Offset)

            if (Program[0] in (PT_LOAD, PT_DYNAMIC, PT_GNU_EH_FRAME)
                    and Program[5] and Program[2] + Program[5] > self.m_InputSize):
                raise ValueError("Truncated file-backed program segment")

            self.m_Programs.append(Program)

        self.AddSection("", SHT_NULL)

        Dynamic = self.GetProgram(PT_DYNAMIC)
        if not Dynamic[5] or Dynamic[5] % 16:
            raise ValueError("Invalid dynamic table size")

        for Tag, Value in struct.iter_unpack(
            "<qQ",
            self.m_Data[
                Dynamic[2]:Dynamic[2] + Dynamic[5]
            ]
        ):
            if Tag == 0:
                break

            self.m_Dynamic[Tag] = Value

    def GetProgram(self, Type):
        for Program in self.m_Programs:
            if Program[0] == Type:
                return Program

        raise ValueError(f"Missing program type 0x{Type:X}")

    def RvaToOffset(self, Rva, Size=1):
        if Size < 0:
            raise ValueError("Negative mapped range size")

        for Program in self.m_Programs:
            if Program[0] != PT_LOAD:
                continue

            Offset = Program[2]
            Address = Program[3]
            FileSize = Program[5]

            if Address <= Rva and Rva + Size <= Address + FileSize:
                Result = Offset + Rva - Address
                # Appended synthetic sections must never satisfy original RVA lookups.
                if Result + Size <= self.m_InputSize:
                    return Result

        raise ValueError(f"Unmapped RVA 0x{Rva:X}")

    def AppendData(self, Data, Alignment=1):
        Padding = (-len(self.m_Data)) % Alignment

        self.m_Data.extend(b"\x00" * Padding)

        Offset = len(self.m_Data)

        self.m_Data.extend(Data)

        return Offset

    def AddSection(
        self,
        Name,
        Type,
        Flags=0,
        Address=0,
        Offset=0,
        Size=0,
        Link=0,
        Info=0,
        Alignment=0,
        EntrySize=0
    ):
        NameOffset = 0

        if Name:
            NameOffset = len(self.m_SectionNames)

            self.m_SectionNames.extend(
                Name.encode() + b"\x00"
            )

        Index = len(self.m_Sections)

        self.m_Sections.append((
            NameOffset,
            Type,
            Flags,
            Address,
            Offset,
            Size,
            Link,
            Info,
            Alignment,
            EntrySize
        ))

        return Index

    def AddMappedSection(
        self,
        Name,
        Type,
        Flags,
        Address,
        Size,
        **Options
    ):
        return self.AddSection(
            Name,
            Type,
            Flags,
            Address,
            self.RvaToOffset(Address, Size),
            Size,
            **Options
        )

    def DiscoverExceptionTable(self, Ranges, GapStart, GapEnd):
        if GapEnd <= GapStart:
            return None

        GapSize = GapEnd - GapStart

        Offset = self.RvaToOffset(GapStart, GapSize)
        Region = self.m_Data[Offset:Offset + GapSize]

        # Ignore empty alignment padding.
        if not any(Region):
            return None

        Cies = {}
        References = set()
        Outside = set()

        for Range in Ranges:
            Cie = int(Range["CieRva"], 16)
            Fde = int(Range["FdeRva"], 16)

            # Parse each unique CIE only once.
            if Cie not in Cies:
                CieOffset = self.RvaToOffset(Cie, 8)

                Length, Id = struct.unpack_from(
                    "<II",
                    self.m_Data,
                    CieOffset
                )

                if Id or Length == 0xFFFFFFFF:
                    raise ValueError(
                        f"Invalid CIE at 0x{Cie:X}"
                    )

                self.RvaToOffset(Cie, Length + 4)

                Cies[Cie] = ParseCie(
                    self.m_Data,
                    CieOffset,
                    Length
                )

            Metadata = Cies[Cie]

            Encoding = Metadata["LsdaEncoding"]

            if Encoding is None or Encoding == 0xFF:
                continue

            # Currently support PC-relative signed 32-bit
            # LSDA pointers.
            if Encoding != 0x1B:
                print(
                    f"Unsupported LSDA encoding: "
                    f"0x{Encoding:02X}"
                )
                return None

            FdeOffset = self.RvaToOffset(Fde, 16)

            Length = struct.unpack_from(
                "<I",
                self.m_Data,
                FdeOffset
            )[0]

            if Length < 12 or Length == 0xFFFFFFFF:
                raise ValueError(
                    f"Invalid FDE at 0x{Fde:X}"
                )

            self.RvaToOffset(Fde, Length + 4)

            Limit = FdeOffset + Length + 4

            # Skip the fixed FDE fields and decode
            # the variable-length augmentation size.
            Cursor = FdeOffset + 0x10

            AugLength, Cursor = ReadLEB128(
                self.m_Data,
                Cursor,
                Limit
            )

            if AugLength == 0:
                continue

            if AugLength != 4 or Cursor + 4 > Limit:
                print(
                    f"Unsupported FDE augmentation "
                    f"at 0x{Fde:X}"
                )
                return None

            Relative = struct.unpack_from(
                "<i",
                self.m_Data,
                Cursor
            )[0]

            if not Relative:
                continue

            PointerRva = Fde + Cursor - FdeOffset
            Lsda = PointerRva + Relative

            if GapStart <= Lsda < GapEnd:
                References.add(Lsda)
            else:
                Outside.add(Lsda)

        if not References:
            return None

        if Outside:
            print(
                f"LSDA references outside candidate "
                f"region: {len(Outside):,}"
            )
            return None

        # Require evidence that the candidate region
        # begins at an actual LSDA record.
        if min(References) != GapStart:
            return None

        print(
            f"Exception table:   "
            f"0x{GapStart:08X} - 0x{GapEnd:08X}"
        )

        print(
            f"Unique LSDAs:      "
            f"{len(References):,}"
        )

        return GapStart, GapSize

    def Reconstruct(self, CsvPath):
        Loads = [
            Program for Program in self.m_Programs
            if Program[0] == PT_LOAD
        ]

        Text = next((Program for Program in Loads if Program[1] & 1), None)
        if Text is None:
            raise ValueError("Missing executable load segment")

        TextIndex = self.AddSection(
            ".text",
            SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
            Text[3],
            Text[2],
            Text[5],
            Alignment=16
        )

        # Recover unwind section boundaries.
        EhHeader = self.GetProgram(PT_GNU_EH_FRAME)
        if EhHeader[5] < 12:
            raise ValueError("Truncated unwind header")

        Version, PtrEnc, CountEnc, TableEnc, \
            EhOffset, Count = struct.unpack_from(
                "<BBBBiI",
                self.m_Data,
                EhHeader[2]
            )

        if (Version, PtrEnc, CountEnc, TableEnc) != \
           (1, 0x1B, 0x03, 0x3B):
            raise ValueError("Unsupported unwind encoding")

        EhStart = EhHeader[3] + 4 + EhOffset

        with open(CsvPath, newline="") as File:
            Ranges = list(csv.DictReader(File))

        if not Count or len(Ranges) != Count:
            raise ValueError("Incomplete FDE range table")

        LastFde = max(
            int(R["FdeRva"], 16)
            for R in Ranges
        )

        LastLength = struct.unpack_from(
            "<I",
            self.m_Data,
            self.RvaToOffset(LastFde, 4)
        )[0]

        EhEnd = LastFde + 4 + LastLength

        Terminator = self.RvaToOffset(EhEnd, 4)

        if self.m_Data[Terminator:Terminator + 4] == \
           b"\x00" * 4:
            EhEnd += 4

        self.AddMappedSection(
            ".eh_frame_hdr",
            SHT_PROGBITS,
            SHF_ALLOC,
            EhHeader[3],
            EhHeader[5],
            Alignment=4
        )

        # Discover exception-handling metadata between
        # the unwind header and frame sections.
        GapStart = EhHeader[3] + EhHeader[5]
        GapEnd = EhStart

        ExceptionTable = self.DiscoverExceptionTable(
            Ranges,
            GapStart,
            GapEnd
        )

        if ExceptionTable is not None:
            Address, Size = ExceptionTable

            self.AddMappedSection(
                ".gcc_except_table",
                SHT_PROGBITS,
                SHF_ALLOC,
                Address,
                Size,
                Alignment=4
            )

        self.AddMappedSection(
            ".eh_frame",
            SHT_PROGBITS,
            SHF_ALLOC,
            EhStart,
            EhEnd - EhStart,
            Alignment=4
        )

        # Remaining read-only data.
        ReadOnly = next((Program for Program in Loads
                         if Program[3] <= EhStart < Program[3] + Program[5]), None)
        if ReadOnly is None:
            raise ValueError("Missing unwind load segment")

        ReadOnlyEnd = ReadOnly[3] + ReadOnly[5]

        if ReadOnlyEnd > EhEnd:
            self.AddMappedSection(
                ".rodata",
                SHT_PROGBITS,
                SHF_ALLOC,
                EhEnd,
                ReadOnlyEnd - EhEnd,
                Alignment=4
            )

        # Writable and RELRO load segments.
        Relro = self.GetProgram(PT_GNU_RELRO)

        for Program in Loads:
            if not Program[1] & 2:
                continue

            Address = Program[3]
            Offset = Program[2]
            FileSize = Program[5]
            MemSize = Program[6]

            Name = ".data"

            if Address == Relro[3]:
                Name = ".data.rel.ro"

            if FileSize:
                self.AddSection(
                    Name,
                    SHT_PROGBITS,
                    SHF_ALLOC | SHF_WRITE,
                    Address,
                    Offset,
                    FileSize,
                    Alignment=8
                )

            if MemSize > FileSize:
                self.AddSection(
                    ".bss" if Name == ".data"
                    else ".relro.bss",
                    SHT_NOBITS,
                    SHF_ALLOC | SHF_WRITE,
                    Address + FileSize,
                    Offset + FileSize,
                    MemSize - FileSize,
                    Alignment=1
                )

        # Original dynamic linking metadata.
        DynamicTags = self.m_Dynamic
        RequiredTags = (DT_PLTRELSZ, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_RELA,
                        DT_RELASZ, DT_RELAENT, DT_STRSZ, DT_SYMENT, DT_JMPREL)
        for Tag in RequiredTags:
            if Tag not in DynamicTags:
                raise ValueError(f"Missing dynamic tag 0x{Tag:X}")

        if DynamicTags[DT_SYMENT] != 24 or DynamicTags[DT_RELAENT] != 24:
            raise ValueError("Unsupported dynamic entry size")

        DynStr = self.AddMappedSection(
            ".dynstr",
            SHT_STRTAB,
            SHF_ALLOC,
            DynamicTags[DT_STRTAB],
            DynamicTags[DT_STRSZ],
            Alignment=1
        )

        HashOffset = self.RvaToOffset(DynamicTags[DT_HASH], 8)

        Buckets, Chains = struct.unpack_from(
            "<II",
            self.m_Data,
            HashOffset
        )

        DynSymSize = Chains * DynamicTags[DT_SYMENT]
        HashSize = 8 + 4 * (Buckets + Chains)

        if DynamicTags.get(DT_SCE_SYMTABSZ, DynSymSize) != DynSymSize:
            raise ValueError("Dynamic symbol size mismatch")

        if DynamicTags.get(DT_SCE_HASHSZ, HashSize) != HashSize:
            raise ValueError("Hash table size mismatch")

        DynSymOffset = self.RvaToOffset(
            DynamicTags[DT_SYMTAB],
            DynSymSize
        )

        FirstGlobal = Chains

        for Index in range(Chains):
            Info = self.m_Data[
                DynSymOffset + Index * DynamicTags[DT_SYMENT] + 4
            ]

            if Info >> 4:
                FirstGlobal = Index
                break

        DynSym = self.AddMappedSection(
            ".dynsym",
            SHT_DYNSYM,
            SHF_ALLOC,
            DynamicTags[DT_SYMTAB],
            DynSymSize,
            Link=DynStr,
            Info=FirstGlobal,
            Alignment=8,
            EntrySize=DynamicTags[DT_SYMENT]
        )

        self.AddMappedSection(
            ".rela.plt",
            SHT_RELA,
            SHF_ALLOC,
            DynamicTags[DT_JMPREL],
            DynamicTags[DT_PLTRELSZ],
            Link=DynSym,
            Alignment=8,
            EntrySize=DynamicTags[DT_RELAENT]
        )

        self.AddMappedSection(
            ".rela.dyn",
            SHT_RELA,
            SHF_ALLOC,
            DynamicTags[DT_RELA],
            DynamicTags[DT_RELASZ],
            Link=DynSym,
            Alignment=8,
            EntrySize=DynamicTags[DT_RELAENT]
        )

        self.AddMappedSection(
            ".hash",
            SHT_HASH,
            SHF_ALLOC,
            DynamicTags[DT_HASH],
            HashSize,
            Link=DynSym,
            Alignment=4,
            EntrySize=4
        )

        Dynamic = self.GetProgram(PT_DYNAMIC)

        self.AddSection(
            ".dynamic",
            SHT_DYNAMIC,
            SHF_ALLOC | SHF_WRITE,
            Dynamic[3],
            Dynamic[2],
            Dynamic[5],
            Link=DynStr,
            Alignment=8,
            EntrySize=16
        )

        # Generate synthetic function symbols.
        Strings = bytearray(b"\x00")
        Symbols = bytearray(24)

        PreviousEnd = Text[3]

        for Range in Ranges:
            Start = int(Range["StartRva"], 16)
            End = int(Range["EndRva"], 16)
            Size = int(Range["Size"])

            if not (
                PreviousEnd <= Start < End
                <= Text[3] + Text[5]
            ):
                raise ValueError("Invalid function range")

            if End - Start != Size:
                raise ValueError("Function size mismatch")

            PreviousEnd = End

            NameOffset = len(Strings)

            Strings.extend(
                f"sub_{Start:08X}".encode() + b"\x00"
            )

            Symbols.extend(
                struct.pack(
                    SYMBOL_ENTRY,
                    NameOffset,
                    0x02,  # STB_LOCAL | STT_FUNC
                    0,
                    TextIndex,
                    Start,
                    Size
                )
            )

        StringOffset = self.AppendData(Strings)

        StrTab = self.AddSection(
            ".strtab",
            SHT_STRTAB,
            Offset=StringOffset,
            Size=len(Strings),
            Alignment=1
        )

        SymbolOffset = self.AppendData(Symbols, 8)

        self.AddSection(
            ".symtab",
            SHT_SYMTAB,
            Offset=SymbolOffset,
            Size=len(Symbols),
            Link=StrTab,
            Info=len(Ranges) + 1,
            Alignment=8,
            EntrySize=24
        )

        print(f"Recovered symbols: {len(Ranges):,}")
        print(f"Dynamic symbols:   {Chains:,}")
        print(f"EH frame start:    0x{EhStart:08X}")
        print(f"EH frame end:      0x{EhEnd:08X}")

    def Save(self, Output, StandardElf=False):
        NameIndex = self.AddSection(
            ".shstrtab",
            SHT_STRTAB,
            Alignment=1
        )

        NameOffset = self.AppendData(
            self.m_SectionNames
        )

        Section = list(self.m_Sections[NameIndex])

        Section[4] = NameOffset
        Section[5] = len(self.m_SectionNames)

        self.m_Sections[NameIndex] = tuple(Section)

        Table = b"".join(
            struct.pack(SECTION_HEADER, *Section)
            for Section in self.m_Sections
        )

        TableOffset = self.AppendData(Table, 8)

        if StandardElf:
            self.m_Header[1] = 3  # ET_DYN

        self.m_Header[6] = TableOffset
        self.m_Header[11] = 64
        self.m_Header[12] = len(self.m_Sections)
        self.m_Header[13] = NameIndex

        struct.pack_into(
            ELF_HEADER,
            self.m_Data,
            0,
            *self.m_Header
        )

        Path(Output).write_bytes(self.m_Data)

        print(f"Section count:     {len(self.m_Sections)}")
        print(f"Section table:     0x{TableOffset:X}")
        print(f"ELF type:          0x{self.m_Header[1]:04X}")
        print(f"Output size:       {len(self.m_Data):,} bytes")
        print(f"Exported:          {Output}")


def Main():
    Parser = argparse.ArgumentParser()

    Parser.add_argument("Input")
    Parser.add_argument("Ranges")
    Parser.add_argument("Output")
    Parser.add_argument(
        "--standard-elf",
        action="store_true"
    )

    Args = Parser.parse_args()

    Output = Path(Args.Output)
    for Source in (Path(Args.Input), Path(Args.Ranges)):
        if (Source.resolve() == Output.resolve()
                or (Source.exists() and Output.exists() and Source.samefile(Output))):
            raise ValueError("Output must not overwrite input or range table")

    Elf = ElfReconstructor(Args.Input)

    Elf.Reconstruct(Args.Ranges)

    Elf.Save(
        Args.Output,
        Args.standard_elf
    )


if __name__ == "__main__":
    Main()
