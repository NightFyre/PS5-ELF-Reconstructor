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

## Release-audit regression

See [RELEASE_AUDIT.md](RELEASE_AUDIT.md) for new test results, limitations and the
commands to repeat the cross-title comparison on the original local fixtures.
