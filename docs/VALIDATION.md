# NightFyre Frameworks
## PS5 ELF Reconstructor
### Validation Baseline - v0.1.0

## Test Case 001

- Title: Grand Theft Auto VI
- Title ID: PPSA38500
- Version: 01.002.001
- Architecture: x86-64
- Original ELF Type: 0xFE10
- IDA Version: 7.6
- IDAPython Version: 3.8

### Reconstruction Results

| Metric | Result |
|---|---:|
| Original executable size | 195234072 |
| Reconstructed executable size | 205442080 |
| Program headers | 14 |
| Section headers | 18 |
| Recovered FDE records | 275856 |
| Synthetic function symbols | 275856 |
| Dynamic symbol entries | 737 |
| Dynamic relocations | 621619 |
| PLT relocations | 730 |
| Adjacent unwind range overlaps | 0 |
| Original binary body preserved | Yes |

### IDA Function Registration

| Metric | Result |
|---|---:|
| Initial function count | 730 |
| Imported symbol matches | 275856 |
| Missing symbols | 0 |
| Total recovered ranges | 275856 |
| Final registered functions | 276586 |
| Registration failures | 0 |
| Boundary conflicts | 0 |
| Full import duration (seconds) | 151.42 |

### Validation Status

- ELF reconstruction: PASS
- Binary body integrity: PASS
- GNU readelf compatibility: PASS
- Unwind record recovery: PASS
- IDA symbol recognition: PASS
- IDA function registration: PASS
- IDA autoanalysis: PENDING
- Decompilation accuracy: PARTIAL
- Sony NID resolution: PENDING
- Cross-title compatibility: UNTESTED

## v0.1.2 - Cross-title compatibility

### Validated executables

| Title | Function ranges | Dynamic symbols | Sections |
|---|---:|---:|---:|
| GTA VI | 275856 | 737 | 18 |
| Demon's Souls | 132353 | 1175 | 17 |
| Elden Ring | 230453 | 1580 | 17 |
| GTA V | 101673 | 1412 | 18 |
| Total | 740335 | 4904 | 70 |

### Improvements

- Structured CIE augmentation parsing.
- ULEB128 and SLEB128 decoding.
- Support for zR and zPLR augmentation formats.
- Personality and LSDA encoding discovery.
- Automatic exception-table section reconstruction.
- No hardcoded title-specific addresses.

### GTA V exception table

- Start RVA: 0x03486954
- End RVA: 0x03489DA0
- Size: 0x344C
- Unique LSDA records: 204
- References outside section: 0

### Regression results

GTA VI, Demon's Souls and Elden Ring:

- Identical recovered function ranges.
- Byte-identical reconstructed ELF outputs.

### Known limitations

- Supports validated version-one CIE formats.
- FDE decoding currently requires DW_EH_PE_pcrel/sdata4.
- Exception-table discovery currently targets regions
  between the unwind header and frame sections.
- Original section boundaries are inferred from metadata.
- Sony NID resolution is not implemented.
- Additional cross-title IDA testing remains pending.


### Portable IDA importer validation

- Native IDA CSV file selection dialog.
- Automatic log placement alongside selected CSV.
- Removed hardcoded environment-specific paths.

| Title | Imported ranges | Failures | Duration |
|---|---:|---:|---:|
| GTA VI | 275856 | 0 | 151.42s |
| Demon's Souls | 132353 | 0 | 30.69s |
| Total | 408209 | 0 | 182.11s |

Demon's Souls validated using the portable importer.

## v0.1.3 - NID resolution (historical validation)

Validated with IDA 7.6 on Demon's Souls, using the automatically discovered
`cfg/ps5_symbols.txt` database:

| Metric | Result |
|---|---:|
| Unique NIDs | 196471 |
| Imports eligible for resolution | 1172 |
| Resolved | 1148 |
| Unresolved | 24 |
| Ambiguous | 0 |
| Failed | 0 |
| Coverage | 97.95% |

- IDA import-name metadata synchronization: PASS.
- Existing IDB compatibility: PASS.

The v0.1.0 and v0.1.2 entries above are retained as historical milestones, not
claims that their pending features are still pending in v0.1.3.

## v0.1.3 - Refactor regression

Validated on Terminus on December 22, 2026.

- Baseline commit: `36535cf`
- Refactored commit: `f6b1274`
- Merge commit: `0d923b9`

### Cross-title regression

| Title | Function ranges | Dynamic symbols | Sections | Result |
|---|---:|---:|---:|---|
| GTA VI | 275856 | 737 | 18 | PASS |
| Demon's Souls | 132353 | 1175 | 17 | PASS |
| Elden Ring | 230453 | 1580 | 17 | PASS |
| GTA V | 101673 | 1412 | 18 | PASS |
| **Total** | **740335** | **4904** | **70** | **PASS** |

### Reconstructed executable sizes

| Title | Size (bytes) |
|---|---:|
| GTA VI | 205442080 |
| Demon's Souls | 51431856 |
| Elden Ring | 89638600 |
| GTA V | 74537248 |
| **Total** | **421049784** |

All four title fixtures produced identical SHA-256 hashes between
the original and refactored implementations for:

- Repaired ELF output.
- Recovered function range CSV.
- Reconstructed ELF output.

Cross-title testing used previously repaired executables.
Malformed ELF header repair was independently tested using
synthetic fixtures.

### Additional validation

- Standard and original Sony ELF types: PASS.
- Original executable body preservation: PASS.
- Program header preservation: PASS.
- Synthetic zR and zPLR unwind fixtures: PASS.
- LSDA exception table reconstruction: PASS.
- NID lookup equivalence (196471 entries): PASS.
- Live IDA 7.6 smoke test: PASS (maintainer-reported).
- Automated regression suite: 7/7 PASS.

## v0.1.4 - Attribution and documentation

Version 0.1.4 introduces developer attribution, standardized source
headers and updated project documentation.

No functional implementation changes are intended.

### Automated regression

Executed on Terminus on December 22, 2026.

| Test | Result |
|---|---|
| IDA autoanalysis restoration | PASS |
| IDA function registration | PASS |
| IDA import resolution | PASS |
| Invalid input handling | PASS |
| NID lookup | PASS |
| ELF reconstruction | PASS |
| Truncated program and protected range table | PASS |

- Tests executed: 7
- Tests passed: 7
- Failures: 0
- Duration: 1.020 seconds
- New production dependencies: None

The cross-title results above were obtained during the v0.1.3
refactor regression. The v0.1.4 automated regression was executed
after updating the source headers.

## Current implementation limitations

- Function recovery depends on available DWARF unwind information.
- Supported CIE and FDE encodings remain limited to validated formats.
- Original ELF section boundaries are inferred rather than recovered.
- Unknown NIDs remain unresolved.
- IDA import library grouping is not reconstructed.
- IDA netnode synchronization was validated with IDA 7.6.
- Failed netnode writes are not counted separately.
- Reconstructed executables are intended for static analysis only.

## Attribution

See [CREDITS.md](../CREDITS.md) for original developers,
upstream references and licensing considerations.

NightFyre / xCENTx - Adaptation.
