# PS5 ELF Reconstructor

**NightFyre Frameworks | v0.1.4**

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
testing against the original implementation, see [Validation](docs/VALIDATION.md).

## Validation

| Title | Recovered functions | Dynamic symbols | Sections |
|---|---:|---:|---:|
| Grand Theft Auto VI | 275,856 | 737 | 18 |
| Elden Ring | 230,453 | 1,580 | 17 |
| Demon's Souls | 132,353 | 1,175 | 17 |
| Grand Theft Auto V | 101,673 | 1,412 | 18 |
| **Total** | **740,335** | **4,904** | **70** |

All four titles passed cross-title regression testing against the
original v0.1.3 implementation, producing byte-identical repaired
ELFs, function CSVs and reconstructed ELF outputs.

The v0.1.4 standard-library regression suite passes all seven tests.

Demon's Souls NID resolution achieved 97.95% coverage using a lookup
table containing 196,471 unique NIDs.

See [Validation](docs/VALIDATION.md) for detailed results.

## Limitations

- Function recovery depends on available DWARF unwind information, currently the validated version-one CIE and PC-relative signed 32-bit FDE encodings.
- Encrypted or compressed SELF conversion is outside the scope of this toolchain.
- Unknown NIDs remain unresolved.
- IDA import library grouping is not currently reconstructed; the resolver uses IDA's internal import-name netnode as validated in IDA 7.6.
- Section boundaries are inferred from program headers, dynamic metadata, and unwind records; this is not a recovery of the original section table.
- Reconstructed executables are intended for static analysis, not execution.

## Credits

Adapted under NightFyre Frameworks.

Credit belongs to the original developers, researchers and contributors
whose work made this toolchain possible.

- **flatz / Aleksei Kulaev** - PS5 ELF research and IDA PS5 ELF plugin.
- **SiSTR0** - IDA PS5 ELF plugin contributor.
- **buzzer-re** - IDA PS5 ELF plugin contributor.
- **Igor Skochinsky** - GCC exception table and EH frame parser.
- **Julien Legay (julienlgy)** - PS5-SELF-TO-ELF.
- **NightFyre / xCENTx** - Adaptation.

See [CREDITS.md](CREDITS.md) for upstream references, reviewed
revisions and additional acknowledgments.

## Licensing

No project-wide license has been established.

Original developers retain their respective rights. Applicable
upstream copyright notices and licensing terms must be preserved.

See [CREDITS.md](CREDITS.md) for upstream licensing findings.

No proprietary game executables, Sony SDK assets, symbol databases
or IDA databases are distributed with this project.
