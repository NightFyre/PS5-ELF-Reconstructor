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
