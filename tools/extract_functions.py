#!/usr/bin/env python3
# NightFyre Frameworks | PS5 ELF Reconstructor | v0.1.1
import argparse
import csv
import struct
from pathlib import Path


def Extract(Data):
    if len(Data) < 64 or Data[:6] != b'\x7fELF\x02\x01':
        raise ValueError('Expected little-endian ELF64')
    H = struct.unpack_from('<16sHHIQQQIHHHHHH', Data)
    if H[2] != 62 or H[9] != 56 or H[5]+H[10]*56 > len(Data):
        raise ValueError('Invalid program headers')
    Programs = [struct.unpack_from('<IIQQQQQQ', Data, H[5]+I*56) for I in range(H[10])]
    Loads = [P for P in Programs if P[0] == 1]
    def Offset(Address, Size):
        for P in Loads:
            if P[3] <= Address and Address+Size <= P[3]+P[5]:
                Result = P[2]+Address-P[3]
                if Result+Size <= len(Data):
                    return Result
        raise ValueError(f'Unmapped range at 0x{Address:X}')
    Headers = [P for P in Programs if P[0] == 0x6474E550]
    if len(Headers) != 1:
        raise ValueError('Expected one GNU EH frame header')
    P = Headers[0]
    Base, Size = P[3], P[5]
    O = Offset(Base, Size)
    if Size < 12 or Data[O:O+4] != bytes((1,0x1B,3,0x3B)):
        raise ValueError('Unsupported unwind header encoding')
    Relative, Count = struct.unpack_from('<iI', Data, O+4)
    EhStart = Base+4+Relative
    if not Count or 12+Count*8 > Size:
        raise ValueError('Invalid unwind table size')
    Rows, Cies = [], set()
    PreviousEnd = -1
    for I in range(Count):
        StartRel, FdeRel = struct.unpack_from('<ii', Data, O+12+I*8)
        Start, Fde = Base+StartRel, Base+FdeRel
        F = Offset(Fde, 16)
        Length, Back, Initial, Span = struct.unpack_from('<IIii', Data, F)
        if Length < 12 or Length == 0xffffffff or not Back:
            raise ValueError(f'Unsupported FDE at 0x{Fde:X}')
        Offset(Fde, Length+4)
        Cie = Fde+4-Back
        if Cie < EhStart or Cie >= Fde:
            raise ValueError('Invalid CIE reference')
        if Cie not in Cies:
            C = Offset(Cie, 8)
            L, Id = struct.unpack_from('<II', Data, C)
            if Id or L < 9 or L == 0xffffffff:
                raise ValueError('Invalid CIE')
            Offset(Cie, L+4)
            # Exact validated CIE prefix: version 1, zR, align 1/-8,
            # RIP register 16, augmentation length 1, pcrel sdata4.
            if Data[C+8:C+17] != bytes((1,122,82,0,1,0x78,16,1,0x1b)):
                raise ValueError(f'Unsupported CIE encoding at 0x{Cie:X}')
            Cies.add(Cie)
        End = Start+Span
        if Fde+8+Initial != Start or Span <= 0 or Start < PreviousEnd:
            raise ValueError(f'Invalid or overlapping FDE at 0x{Fde:X}')
        if not any(Q[1]&1 and Q[3]<=Start<End<=Q[3]+Q[5] for Q in Loads):
            raise ValueError('FDE outside executable file-backed segment')
        Offset(Start, Span)
        Rows.append((f'0x{Start:08X}',f'0x{End:08X}',Span,f'0x{Fde:08X}',f'0x{Cie:08X}'))
        PreviousEnd = End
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
