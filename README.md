# PS5 ELF Reconstructor

NightFyre Frameworks

A collection of utilities for reconstructing analysis-ready
ELF binaries from extracted PlayStation 5 executables.

## Features

- ELF header repair
- DWARF unwind metadata extraction
- Function boundary recovery
- ELF section reconstruction
- Synthetic function symbol generation
- IDAPython function registration

## Development Status

Experimental - v0.1.0

Initial validation performed against PPSA38500 v01.002.001.

## Requirements

- Python 3.8+
- GNU binutils
- IDA Pro with IDAPython for function registration
