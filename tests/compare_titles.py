#!/usr/bin/env python3
# ============================================================================
# NightFyre Frameworks
# PS5 ELF Reconstructor - Cross-title Regression Comparison
# Version: 0.1.4
#
# Adaptation: NightFyre / xCENTx
# Additional attribution: CREDITS.md
# ============================================================================

import argparse
import csv
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def FileHash(FilePath):
    Digest = hashlib.sha256()
    with FilePath.open('rb') as File:
        for Chunk in iter(lambda: File.read(1024 * 1024), b''):
            Digest.update(Chunk)
    return Digest.hexdigest()


def RunPipeline(Repository, Input, Directory):
    Directory.mkdir()
    Repaired = Directory / 'repaired.elf'
    Ranges = Directory / 'ranges.csv'
    Reconstructed = Directory / 'reconstructed.elf'
    Commands = [
        ('repair_elf.py', Input, Repaired),
        ('extract_functions.py', Repaired, Ranges),
        ('reconstruct_elf.py', Repaired, Ranges, Reconstructed, '--standard-elf'),
    ]

    for Tool, *Args in Commands:
        subprocess.run([sys.executable, str(Repository / 'tools' / Tool),
                        *map(str, Args)], check=True)

    with Ranges.open(newline='') as File:
        Count = sum(1 for _ in csv.DictReader(File))

    return {
        'Repaired SHA-256': FileHash(Repaired),
        'CSV SHA-256': FileHash(Ranges),
        'Reconstructed SHA-256': FileHash(Reconstructed),
        'Function ranges': Count,
    }


def Main():
    Parser = argparse.ArgumentParser(description='Compare baseline and current ELF outputs byte-for-byte')
    Parser.add_argument('--baseline', required=True, type=Path,
                        help='Path to a checkout of the original v0.1.3 source')
    Parser.add_argument('--work-dir', type=Path, help='Optional scratch directory with free disk space')
    Parser.add_argument('Inputs', nargs='+', type=Path, help='Local extracted or repaired ELF files')
    Args = Parser.parse_args()
    Baseline = Args.baseline.resolve()
    if Baseline == ROOT:
        Parser.error('Baseline must be a separate checkout')

    for Input in Args.Inputs:
        if not Input.is_file():
            Parser.error(f'Input does not exist: {Input}')

    for Input in Args.Inputs:
        print(f'\n=== {Input} ===', flush=True)
        # Use independent temporary directories; no existing analysis output is overwritten.
        with tempfile.TemporaryDirectory(dir=Args.work_dir) as Scratch:
            Directory = Path(Scratch)
            Before = RunPipeline(Baseline, Input.resolve(), Directory / 'baseline')
            After = RunPipeline(ROOT, Input.resolve(), Directory / 'refactor')

        for Name, Value in Before.items():
            print(f'{Name}: {Value}')
            if After[Name] != Value:
                raise SystemExit(f'FAIL: {Name}; refactor produced {After[Name]}')

        print('PASS: all output files and function counts match')

    print(f'\nPASS: {len(Args.Inputs)} input(s) matched the original pipeline')


if __name__ == '__main__':
    Main()
