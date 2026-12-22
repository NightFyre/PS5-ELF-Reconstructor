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

- Python 3.8 or newer for the standalone command-line tools
- IDA Pro with IDAPython for database integration (validated with IDA 7.6 / Python 3.8)
- GNU binutils for optional validation
- `ps5_symbols.txt` in IDA's `cfg` directory for NID resolution

No third-party Python packages are required. The input must already be an extracted,
little-endian x86-64 ELF; SELF extraction/decryption is not provided.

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

Repair and extraction require new output paths. Reconstruction can replace an
existing reconstructed output, but cannot overwrite the input ELF or range CSV.
Keep the original extracted executable and recovered range table.

### IDA integration

1. Load the reconstructed ELF into IDA.
2. Run `ida/import_functions.py` and select the recovered function CSV.
3. Allow IDA autoanalysis to complete.
4. Run `ida/import_symbols.py` to resolve imported symbol names.

The import resolver automatically locates `ps5_symbols.txt` in IDA's configuration
directory (`cfg`) without prompting for a location. The database is not distributed
with this repository. Import failures are logged to `function_import.log` beside
the selected CSV; the function importer preserves existing function boundaries.

## Regression testing

Run the standard-library test suite with:

```bash
python3 -m unittest discover -s tests -v
```

The suite uses synthetic ELF fixtures and mocked IDA APIs. For cross-title regression
testing against the original implementation, see [Validation](docs/VALIDATION.md)
and the [release audit](docs/RELEASE_AUDIT.md).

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

- Function recovery depends on available DWARF unwind information, currently the validated version-one CIE and PC-relative signed 32-bit FDE encodings.
- Encrypted or compressed SELF conversion is outside the scope of this toolchain.
- Unknown NIDs remain unresolved.
- IDA import library grouping is not currently reconstructed; the resolver uses IDA's internal import-name netnode as validated in IDA 7.6.
- Section boundaries are inferred from program headers, dynamic metadata, and unwind records; this is not a recovery of the original section table.
- Reconstructed executables are intended for static analysis, not execution.

## Credits

Developed under NightFyre Frameworks.

The NID encoding and IDA import metadata handling reference flatz's
[IDA PS5 ELF plugin](https://github.com/flatz/ida_ps5_elf_plugin) (`ps5_elf.py`).
The original development also used Julien Lgy's
[PS5-SELF-TO-ELF](https://github.com/julienlgy/PS5-SELF-TO-ELF) as a reference for
validating ELF header repair; it is not a runtime dependency.

Upstream author/license verification and the project distribution license remain
release approval items; see the [release audit](docs/RELEASE_AUDIT.md).

No proprietary game executables are distributed with this project.
