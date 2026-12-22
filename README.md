# PS5 ELF Reconstructor

**NightFyre Frameworks | v0.1.3**

A standalone Python toolchain for reconstructing sectionless PlayStation 5 ELF executables for static analysis and reverse engineering.

## Features

- Repair invalid ELF section-header metadata.
- Recover function boundaries from DWARF unwind information.
- Reconstruct ELF sections, dynamic symbols and relocation tables.
- Recover GCC exception tables through LSDA references.
- Generate synthetic function symbols.
- Preserve original executable contents and program headers.
- Import recovered functions into IDA.
- Resolve Sony NIDs into original symbol names.
- Synchronize IDA import-table metadata.

## Requirements

- Python 3.8 or newer
- IDA Pro with IDAPython for database integration
- GNU binutils for optional validation
- `ps5_symbols.txt` in IDA's `cfg` directory for NID resolution

No third-party Python packages are required.

## Usage

### Repair ELF

```bash
python3 tools/repair_elf.py eboot.bin eboot.repaired.elf
```

### Extract function ranges

```bash
python3 tools/extract_functions.py eboot.repaired.elf function_ranges.csv
```

### Reconstruct ELF

```bash
python3 tools/reconstruct_elf.py eboot.repaired.elf function_ranges.csv eboot.ida.elf --standard-elf
```

Omit `--standard-elf` to preserve the original Sony ELF type.

### IDA integration

1. Load the reconstructed ELF into IDA.
2. Run `ida/import_functions.py` and select the recovered function CSV.
3. Allow IDA autoanalysis to complete.
4. Run `ida/import_symbols.py` to resolve imported symbol names.

The import resolver automatically locates the symbol database in IDA's configuration directory.

## Validation

| Title | Recovered functions |
|---|---:|
| Grand Theft Auto VI | 275,856 |
| Elden Ring | 230,453 |
| Demon's Souls | 132,353 |
| Grand Theft Auto V | 101,673 |
| **Total** | **740,335** |

Demon's Souls NID resolution achieved 97.95% coverage using a lookup table containing 196,471 unique NIDs.

## Limitations

- Function recovery depends on available and supported DWARF unwind information.
- Encrypted or compressed SELF conversion is outside the scope of this toolchain.
- Unknown NIDs remain unresolved.
- IDA import library grouping is not currently reconstructed.
- Reconstructed executables are intended for static analysis, not execution.

## Credits

Developed under NightFyre Frameworks.

The NID encoding and IDA import metadata handling reference the original `ps5_elf.py` implementation.

No proprietary game executables are distributed with this project.