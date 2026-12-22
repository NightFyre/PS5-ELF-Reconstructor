# ============================================================================
# NightFyre Frameworks
# PS5 ELF Reconstructor - Regression Tests
# Version: 0.1.4
#
# Adaptation: NightFyre / xCENTx
# Additional attribution: CREDITS.md
# ============================================================================

import csv
import hashlib
import importlib.util
import io
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
# SHA-256 from the original v0.1.3 pipeline, before the refactor.
BASELINE_HASHES = {
    False: 'bf2f4a5dd8039a362d8b59df7b8c82eaf1ba367b5cba1cb389e25163cc4b3d59',
    True: 'ba07e47683e49e2ba9084f33811dbf83772fae03ae33feac8ea0b06adb347533',
}


def BuildElf(WithLsda=False):
    """Create a small, original ELF fixture; no game data is required."""
    Data = bytearray(0xB00)
    Programs = [
        (1, 5, 0x400, 0x400, 0x400, 0x100, 0x100, 0x100),
        (1, 4, 0x600, 0x600, 0x600, 0x300, 0x300, 0x100),
        (1, 6, 0x900, 0x900, 0x900, 0x200, 0x230, 0x100),
        (2, 6, 0x900, 0x900, 0x900, 0xA0, 0xA0, 8),
        (0x6474E550, 4, 0x600, 0x600, 0x600, 20, 20, 4),
        (0x6474E552, 4, 0x900, 0x900, 0x900, 0x200, 0x200, 1),
    ]
    struct.pack_into('<16sHHIQQQIHHHHHH', Data, 0,
                     b'\x7fELF\x02\x01\x01', 0xFE10, 62, 1, 0x400, 64,
                     0xFFFF, 0, 64, 56, len(Programs), 64, 2, 1)
    for Index, Program in enumerate(Programs):
        struct.pack_into('<IIQQQQQQ', Data, 64 + Index * 56, *Program)

    Cie, Fde, Start = 0x630, 0x650, 0x410
    struct.pack_into('<BBBBiIii', Data, 0x600, 1, 0x1B, 3, 0x3B,
                     Cie - 0x604, 1, Start - 0x600, Fde - 0x600)
    if WithLsda:
        Data[0x614] = 0xFF
        CieData = b'\x01zPLR\0\x01\x78\x10\x07\x1b\0\0\0\0\x1b\x1b'
        FdeData = b'\x04' + struct.pack('<i', 0x614 - (Fde + 17))
    else:
        CieData = b'\x01zR\0\x01\x78\x10\x01\x1b'
        FdeData = b'\0'

    struct.pack_into('<II', Data, Cie, len(CieData) + 4, 0)
    Data[Cie + 8:Cie + 8 + len(CieData)] = CieData
    struct.pack_into('<IIii', Data, Fde, 12 + len(FdeData), Fde + 4 - Cie,
                     Start - (Fde + 8), 0x20)
    Data[Fde + 16:Fde + 16 + len(FdeData)] = FdeData

    Data[0x710:0x715] = b'\0foo\0'
    struct.pack_into('<IIIII', Data, 0x740, 1, 2, 1, 0, 0)
    struct.pack_into('<IBBHQQ', Data, 0x760 + 24, 1, 0x12, 0, 0, 0, 0)
    Tags = [(5, 0x710), (10, 5), (4, 0x740), (11, 24), (6, 0x760),
            (23, 0x790), (2, 24), (7, 0x7B0), (8, 24), (9, 24)]
    # The dynamic program holds exactly ten entries; add the terminator.
    struct.pack_into('<IIQQQQQQ', Data, 64 + 3 * 56, 2, 6, 0x900, 0x900,
                     0x900, 0xB0, 0xB0, 8)
    for Index, (Tag, Value) in enumerate(Tags):
        struct.pack_into('<qQ', Data, 0x900 + Index * 16, Tag, Value)
    return bytes(Data)


def LoadIdaScript(Name, Modules):
    Spec = importlib.util.spec_from_file_location(Name, ROOT / 'ida' / (Name + '.py'))
    Module = importlib.util.module_from_spec(Spec)
    with patch.dict(sys.modules, Modules):
        Spec.loader.exec_module(Module)
    return Module


class RegressionTests(unittest.TestCase):
    def RunTool(self, Name, *Args, Success=True):
        Result = subprocess.run([sys.executable, str(ROOT / 'tools' / Name),
                                 *map(str, Args)], capture_output=True, text=True)
        if Success:
            self.assertEqual(Result.returncode, 0, Result.stderr)
        else:
            self.assertNotEqual(Result.returncode, 0)
        return Result

    def test_reconstruction(self):
        for WithLsda in (False, True):
            with self.subTest(WithLsda=WithLsda), tempfile.TemporaryDirectory() as Directory:
                Input = Path(Directory) / 'input.elf'
                Repaired = Path(Directory) / 'repaired.elf'
                Ranges = Path(Directory) / 'ranges.csv'
                Output = Path(Directory) / 'output.elf'
                Input.write_bytes(BuildElf(WithLsda))
                self.RunTool('repair_elf.py', Input, Repaired)
                self.RunTool('extract_functions.py', Repaired, Ranges)
                with Ranges.open(newline='') as File:
                    self.assertEqual(list(csv.DictReader(File)), [{
                        'StartRva': '0x00000410', 'EndRva': '0x00000430',
                        'Size': '32', 'FdeRva': '0x00000650', 'CieRva': '0x00000630'}])
                self.RunTool('reconstruct_elf.py', Repaired, Ranges, Output, '--standard-elf')
                Data = Output.read_bytes()
                Header = struct.unpack_from('<16sHHIQQQIHHHHHH', Data)
                self.assertEqual(Header[1], 3)
                self.assertEqual(Data[64:len(Repaired.read_bytes())], Repaired.read_bytes()[64:])
                Sections = [struct.unpack_from('<IIQQQQIIQQ', Data, Header[6] + Index * 64)
                            for Index in range(Header[12])]
                Names = Sections[Header[13]]
                Table = Data[Names[4]:Names[4] + Names[5]]
                SectionNames = {Table[Section[0]:].split(b'\0', 1)[0] for Section in Sections}
                self.assertIn(b'.symtab', SectionNames)
                self.assertIn(b'.dynsym', SectionNames)
                self.assertEqual(b'.gcc_except_table' in SectionNames, WithLsda)
                self.assertEqual(hashlib.sha256(Data).hexdigest(), BASELINE_HASHES[WithLsda])
                SonyOutput = Path(Directory) / 'sony.elf'
                self.RunTool('reconstruct_elf.py', Repaired, Ranges, SonyOutput)
                self.assertEqual(struct.unpack_from('<H', SonyOutput.read_bytes(), 16)[0], 0xFE10)

    def test_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as Directory:
            Input = Path(Directory) / 'invalid.elf'
            Output = Path(Directory) / 'output.elf'
            Input.write_bytes(b'not an ELF')
            self.RunTool('repair_elf.py', Input, Output, Success=False)
            self.RunTool('extract_functions.py', Input, Output, Success=False)
            self.RunTool('reconstruct_elf.py', Input, Path(Directory) / 'ranges.csv', Output,
                         Success=False)
            self.assertFalse(Output.exists())

    def test_truncated_program_and_protected_range_table(self):
        with tempfile.TemporaryDirectory() as Directory:
            Input = Path(Directory) / 'input.elf'
            Ranges = Path(Directory) / 'ranges.csv'
            Output = Path(Directory) / 'output.elf'
            Input.write_bytes(BuildElf()[:-32])
            Result = self.RunTool('reconstruct_elf.py', Input, Ranges, Output, Success=False)
            self.assertIn('Truncated file-backed program segment', Result.stderr)
            self.assertFalse(Output.exists())

            Input.write_bytes(BuildElf())
            self.RunTool('extract_functions.py', Input, Ranges)
            Original = Ranges.read_bytes()
            self.RunTool('reconstruct_elf.py', Input, Ranges, Ranges, Success=False)
            self.assertEqual(Ranges.read_bytes(), Original)

    def test_nid_lookup(self):
        Modules = {Name: types.SimpleNamespace() for Name in
                   ('ida_name', 'ida_nalt', 'ida_kernwin', 'ida_netnode', 'ida_diskio')}
        Module = LoadIdaScript('import_symbols', Modules)
        with tempfile.TemporaryDirectory() as Directory:
            Database = Path(Directory) / 'ps5_symbols.txt'
            Database.write_text('foo:metadata\nfoo\n\n_bar\n', encoding='utf-8')
            Symbols = Module.LoadSymbols(Database)
            self.assertEqual(Symbols[Module.EncodeNid('foo')], {'foo'})
            self.assertEqual(Symbols[Module.EncodeNid('_foo')], {'_foo'})
            self.assertEqual(Symbols[Module.EncodeNid('_bar')], {'_bar'})

    def test_ida_import_resolution(self):
        Renames, Metadata = [], []
        Modules = {
            'ida_name': types.SimpleNamespace(SN_CHECK=1, SN_NOWARN=2,
                set_name=lambda Address, Name, Flags: Renames.append((Address, Name, Flags)) or Address != 5),
            'ida_nalt': types.SimpleNamespace(get_import_module_qty=lambda: 1),
            'ida_kernwin': types.SimpleNamespace(warning=lambda Message: self.fail(Message)),
            'ida_netnode': types.SimpleNamespace(stag=7, netnode=lambda Name:
                types.SimpleNamespace(supset_ea=lambda *Args: Metadata.append(Args))),
            'ida_diskio': types.SimpleNamespace(),
        }
        Module = LoadIdaScript('import_symbols', Modules)
        Nid = Module.EncodeNid('foo')

        def EnumImports(Index, Callback):
            for Address, Name in enumerate((None, 'already_named', Nid + '#a#b',
                                            'missing#a#b', 'collision#a#b', Nid + '#a#b')):
                self.assertTrue(Callback(Address, Name, 0))

        Modules['ida_nalt'].enum_import_names = EnumImports
        with tempfile.TemporaryDirectory() as Directory:
            (Path(Directory) / 'ps5_symbols.txt').write_text('foo\n', encoding='utf-8')
            Modules['ida_diskio'].idadir = lambda Name: Directory
            Module.LoadSymbols = lambda Path: {Nid: {'foo'}, 'collision': {'a', 'b'}}
            Output = io.StringIO()
            with redirect_stdout(Output):
                Module.Main()

        self.assertEqual(Renames, [(2, 'foo', 3), (5, 'foo', 3)])
        self.assertEqual(Metadata, [(2, 'foo', 7)])
        self.assertIn('25.00%', Output.getvalue())

    def test_ida_function_registration(self):
        State = types.SimpleNamespace(Segment=types.SimpleNamespace(perm=1, end_ea=0x500),
                                      Function=None, Code=True, Created=True, Added=True)
        def AddFunction(Start, End):
            if State.Added:
                State.Function = types.SimpleNamespace(start_ea=Start, end_ea=End)
            return State.Added

        Modules = {
            'ida_auto': types.SimpleNamespace(),
            'ida_kernwin': types.SimpleNamespace(),
            'ida_nalt': types.SimpleNamespace(),
            'ida_bytes': types.SimpleNamespace(get_full_flags=lambda Address: State.Code,
                                               is_code=bool),
            'ida_funcs': types.SimpleNamespace(get_func=lambda Address: State.Function,
                                               add_func=AddFunction),
            'ida_segment': types.SimpleNamespace(SEGPERM_EXEC=1, getseg=lambda Address: State.Segment),
            'ida_ua': types.SimpleNamespace(create_insn=lambda Address: State.Created),
        }
        Module = LoadIdaScript('import_functions', Modules)
        self.assertEqual(Module.ImportFunction(0x410, 0x430), 'CREATED')
        self.assertEqual(Module.ImportFunction(0x410, 0x430), 'EXISTING')
        self.assertEqual(Module.ImportFunction(0x410, 0x440), 'BOUNDARY_MISMATCH')
        self.assertEqual(Module.ImportFunction(0x411, 0x430), 'OVERLAP')
        self.assertEqual(Module.ImportFunction(0x410, 0x510), 'INVALID_RANGE')
        State.Function = None
        State.Code = State.Created = False
        self.assertEqual(Module.ImportFunction(0x410, 0x430), 'INSTRUCTION_FAILED')
        State.Code = True
        State.Added = False
        self.assertEqual(Module.ImportFunction(0x410, 0x430), 'FUNCTION_FAILED')
        State.Segment.perm = 0
        self.assertEqual(Module.ImportFunction(0x410, 0x430), 'NOT_EXECUTABLE')
        State.Segment = None
        self.assertEqual(Module.ImportFunction(0x410, 0x430), 'UNMAPPED')

    def test_ida_autoanalysis_restored_on_wait_box_failure(self):
        AnalysisStates = []
        Modules = {Name: types.SimpleNamespace() for Name in
                   ('ida_auto', 'ida_bytes', 'ida_funcs', 'ida_kernwin', 'ida_nalt',
                    'ida_segment', 'ida_ua')}
        Modules['ida_auto'].is_auto_enabled = lambda: True
        Modules['ida_auto'].enable_auto = AnalysisStates.append
        Modules['ida_nalt'].get_imagebase = lambda: 0x400000
        Module = LoadIdaScript('import_functions', Modules)

        def FailWaitBox(Message):
            raise RuntimeError('wait box unavailable')

        Modules['ida_kernwin'].show_wait_box = FailWaitBox
        with tempfile.TemporaryDirectory() as Directory:
            Ranges = Path(Directory) / 'ranges.csv'
            Ranges.write_text('StartRva,EndRva\n0x410,0x430\n', encoding='utf-8')
            Modules['ida_kernwin'].ask_file = lambda *Args: str(Ranges)
            with redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                Module.Main()

        self.assertEqual(AnalysisStates, [False, True])


if __name__ == '__main__':
    unittest.main()
