# NightFyre Frameworks — PS5 ELF Reconstructor

## v0.1.3 release audit

Branch: `refactor/v0.1.3-release-audit`

Baseline: `main` at `36535cfe5bd90d44763f07d9b6ee9cdf20a18b12` (merged v0.1.3).

All five original Python source modules were reviewed. The design remains a
standalone, standard-library pipeline with two separate IDA scripts. No new
production features, package scaffolding or third-party dependencies were added.

## Findings and changes

| File | Finding / change |
|---|---|
| All source files | Consistent project, module and v0.1.3 headers; PascalCase functions/locals, existing `m_` fields, simpler control flow; removed surplus blank lines and trailing whitespace. |
| `tools/repair_elf.py` | Replaced terse header/segment variable names; documented the narrow header-only repair. Existing repair decisions and exclusive output creation retained. |
| `tools/extract_functions.py` | Clarified RVA-to-file mapping, FDE and CIE reference handling; rejects incorrect ELF header size, consistent with repair. CSV schema/order/format and unwind encoding support retained. |
| `tools/reconstruct_elf.py` | Validates ELF/program headers before parsing, truncated file-backed segments, dynamic table sizing, missing required tags, fixed ELF64 dynamic entry sizes, empty range list, and missing executable/unwind load segments. Inferred sections and serialization retained. |
| `tools/reconstruct_elf.py` | Uses named dynamic-tag constants and checks RVA mappings against the original file size, not the appended synthetic data. Prevents output aliasing the source ELF or CSV, including hard links; existing separate output replacement is retained. |
| `ida/import_functions.py` | Removed duplicate import and unused enumeration counter. Ensures restoration of IDA autoanalysis even if the wait-box setup or cleanup fails. Function matching, registration, progress and logging remain unchanged. |
| `ida/import_symbols.py` | Clarified alternate NID lookup and import netnode synchronization. Retained encoding, collision behavior, names, statistics and automatic `cfg/ps5_symbols.txt` discovery. |
| Documentation | Clarified input scope, output policy, optional dependencies, known limitations, attribution and historical validation. Added explicit ignore rule for the symbol database. |

The stricter input validation is intentional: malformed files outside the
supported format should fail clearly rather than be read past file bounds or
produce incomplete output. Valid cross-title compatibility still requires the
actual title fixtures to be rerun before merging.

## Newly executed tests

| Check | Result |
|---|---|
| Original synthetic fixtures, normal `zR` and `zPLR` with LSDA | PASS — both CLI pipelines, repaired ELF, CSV and reconstructed ELF all SHA-256 identical to baseline |
| Standard and original Sony ELF type | PASS on synthetic fixtures |
| Original payload/program-header preservation | PASS on synthetic fixtures |
| Malformed input and protected CSV path | PASS |
| IDA function registration and rejection paths | PASS using mocked APIs |
| IDA import-name and metadata synchronization | PASS using mocked APIs |
| IDA autoanalysis restored after wait-box failure | PASS using mocked APIs |
| Installed `ps5_symbols.txt` lookup equivalence | PASS — entire original/refactor mapping identical, 196,471 unique NIDs; local file not copied into the repository |
| Python 3.8 syntax compatibility | PASS using the AST parser; execution was under Python 3.14.8, not Python 3.8 |
| Unit suite | PASS — 7 tests |

The two synthetic reconstructed ELF hashes are recorded in
`tests/test_regression.py`. `tests/compare_titles.py` was separately exercised
against the original bundled checkout using both fixtures.

## Required cross-title regression (Terminus)

The original title executables and IDBs are not present in the transferred Git
bundle. They have not been newly tested. Run the comparison locally on Terminus
after transferring the refactoring branch. From the refactoring checkout:

```bash
python3 -m unittest discover -s tests -v
git worktree add --detach /tmp/ps5-elf-v013-baseline 36535cf
find output -type f -name 'eboot.repaired.elf'
```

Supply the four actual fixture paths returned by `find`, or the original
extracted ELF paths, to the comparison script. For example, the recovered
Demon's Souls path was:

```bash
python3 tests/compare_titles.py --baseline /tmp/ps5-elf-v013-baseline \
  output/demons-souls/eboot.repaired.elf
```

Run with all four inputs in the same command once their paths are confirmed.
The comparison processes each input through both pipelines and checks exact
SHA-256 equality of the repaired binary, CSV and reconstructed standard ELF,
plus the function count. It uses temporary files, does not modify existing
analysis output, and requires sufficient scratch storage for both pipelines.
Pass `--work-dir` to select a scratch directory if required.

Expected historical counts:

| Title | Function ranges | Dynamic symbols | Section headers |
|---|---:|---:|---:|
| GTA VI | 275856 | 737 | 18 |
| Demon's Souls | 132353 | 1175 | 17 |
| Elden Ring | 230453 | 1580 | 17 |
| GTA V | 101673 | 1412 | 18 |

GTA V should still discover the 204 unique LSDAs in the exception-table region
0x03486954–0x03489DA0. Matching reconstructed bytes preserve the prior section
and symbol results. Repeat IDA 7.6 function registration and NID resolution on
a disposable copy of an original IDB, checking the prior results in
`VALIDATION.md`. Do not rerun the resolver on an already-resolved IDB as a
coverage benchmark, because previously renamed symbols are skipped.

## Items requiring maintainer approval before publishing

- **License and attribution:** No project license existed at baseline. The
  upstream `ps5_elf.py` reference is flatz's [IDA PS5 ELF plugin](https://github.com/flatz/ida_ps5_elf_plugin);
  the repair reference is [PS5-SELF-TO-ELF](https://github.com/julienlgy/PS5-SELF-TO-ELF)
  by Julien Lgy. The upstream repository listings reviewed did not show license
  files. Confirm exact source revisions, applicable reuse permissions and
  distribution terms for any derived code before selecting a project license.
  Do not distribute the IDA database, Sony SDK assets or game executables.
- **Retained implementation limits:** No additional unwind formats, title-specific
  assumptions, or dynamic import grouping were added. Boundaries are inferred
  and the output is intended only for static analysis. Unsupported metadata and
  unusual ELF layouts need independent validation before expanding support.
- **IDA metadata:** The resolver preserves the baseline internal netnode update
  mechanism; mocked tests verify the call, not compatibility with other IDA
  versions or the actual database. The original mechanism does not separately
  count failed netnode writes. Any reporting change should be a separately
  approved change after verifying API behavior under IDA 7.6.
- **Release version:** Keep v0.1.3 identifiers during the audit. No release tag,
  publication or merge has been made. Determine the next release version after
  the actual title regression and approval of the audit findings.

## Merge recommendation

Local regression tests pass, but merge/public release approval is withheld
until the four-title comparison and real IDA smoke test are complete. The
distribution/attribution approval is a separate release gate.
