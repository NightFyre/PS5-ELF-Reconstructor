#!/usr/bin/env python3
# NightFyre Frameworks | PS5 ELF Reconstructor | v0.1.1
import argparse
import struct
from pathlib import Path


def Main():
    Parser = argparse.ArgumentParser(description='Remove invalid ELF64 section-table references from a copy')
    Parser.add_argument('Input', type=Path)
    Parser.add_argument('Output', type=Path)
    Args = Parser.parse_args()
    Data = bytearray(Args.Input.read_bytes())
    if len(Data) < 64 or Data[:6] != b'\x7fELF\x02\x01':
        raise ValueError('Expected extracted little-endian ELF64, not SELF')
    Header = list(struct.unpack_from('<16sHHIQQQIHHHHHH', Data))
    if Header[2] != 62 or Header[8] != 64 or Header[9] != 56 or Header[5] + Header[10]*56 > len(Data):
        raise ValueError('Invalid or unsupported ELF/program header')
    for Index in range(Header[10]):
        P = struct.unpack_from('<IIQQQQQQ', Data, Header[5]+Index*56)
        if P[0] in (1, 2) and P[5] and P[2]+P[5] > len(Data):
            raise ValueError('Truncated runtime segment')
    Offset, Entry, Count, Names = Header[6], Header[11], Header[12], Header[13]
    if Offset and Offset+64 <= len(Data) and Count == 0:
        raise ValueError('Extended section numbering not supported')
    if Offset and (Entry != 64 or Offset+max(Count,1)*64 > len(Data) or Names >= Count):
        Header[6] = Header[11] = Header[12] = Header[13] = 0
        struct.pack_into('<16sHHIQQQIHHHHHH', Data, 0, *Header)
        print('Removed invalid section table reference')
    else:
        print('No section table repair required')
    with Args.Output.open('xb') as File:
        File.write(Data)

if __name__ == '__main__':
    Main()
