#!/usr/bin/env python3
"""Exercise the import gate with synthetic PE images, without Windows tools."""

from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest


CHECKER = Path(__file__).resolve().parents[1] / "check-windows-imports.py"
OPTIONAL = 0x98
DIRECTORIES = OPTIONAL + 112  # PE32+ by default
RAW = 0x200
RVA = 0x1000


def pe_image(regular=(), delay=(), *, pe32=False):
    data = bytearray(RAW + 0x400)

    def put(fmt, offset, *fields):
        struct.pack_into("<" + fmt, data, offset, *fields)

    machine, magic, directories = (0x14c, 0x10b, 96) if pe32 else (0x8664, 0x20b, 112)
    optional_size = directories + 16 * 8
    put("2s", 0, b"MZ")
    put("I", 0x3c, 0x80)
    put("4sHHIIIHH", 0x80, b"PE\0\0", machine, 1, 0, 0, 0, optional_size, 2)
    put("H", OPTIONAL, magic)
    image_base = 0x400000 if pe32 else 0x140000000
    put("I" if pe32 else "Q", OPTIONAL + (28 if pe32 else 24), image_base)
    put("II", OPTIONAL + 32, 0x1000, RAW)
    put("II", OPTIONAL + 56, 0x2000, RAW)
    put("I", OPTIONAL + directories - 4, 16)
    put("8sIIII", OPTIONAL + optional_size, b".rdata", 0x400, RVA, 0x400, RAW)

    name_offset = 0x200
    for index, offset, stride, names in ((1, 0, 20, regular), (13, 0x100, 32, delay)):
        if not names:
            continue
        put("II", OPTIONAL + directories + 8 * index, RVA + offset, (len(names) + 1) * stride)
        for name in names:
            encoded = name.encode("ascii") + b"\0"
            put(f"{len(encoded)}s", RAW + name_offset, encoded)
            if index == 1:
                put("I", RAW + offset + 12, RVA + name_offset)
            else:
                put("II", RAW + offset, int(not pe32), RVA + name_offset + (image_base if pe32 else 0))
            name_offset += len(encoded)
            offset += stride
    return data


class WindowsImportsTest(unittest.TestCase):
    def check(self, data):
        with tempfile.TemporaryDirectory() as scratch:
            binary = Path(scratch) / "fixture.exe"
            binary.write_bytes(data)
            return subprocess.run([sys.executable, str(CHECKER), str(binary)],
                                  capture_output=True, text=True, timeout=30)

    def test_allows_system_and_ucrt_imports(self):
        result = self.check(pe_image(regular=("KERNEL32.dll", "api-ms-win-crt-runtime-l1-1-0.dll"),
                                     delay=("ucrtbase.dll",)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("regular: KERNEL32.dll, api-ms-win-crt-runtime-l1-1-0.dll", result.stdout)
        self.assertIn("delay-load: ucrtbase.dll", result.stdout)

    def test_allows_no_import_directories(self):
        result = self.check(pe_image())
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_refuses_regular_vcruntime(self):
        result = self.check(pe_image(regular=("VCRUNTIME140.dll",)))
        self.assertEqual(result.returncode, 1)
        self.assertIn("forbidden VC runtime imports: VCRUNTIME140.dll", result.stderr)

    def test_refuses_delay_loaded_msvcp(self):
        result = self.check(pe_image(delay=("MSVCP140.dll",)))
        self.assertEqual(result.returncode, 1)
        self.assertIn("forbidden VC runtime imports: MSVCP140.dll", result.stderr)

    def test_refuses_legacy_va_delay_descriptors_and_other_runtime_families(self):
        banned = ("mSvCr120.dll", "concrt140.dll", "vcomp140.dll", "vccorlib140.dll", "ucrtbased.dll")
        result = self.check(pe_image(delay=banned, pe32=True))
        self.assertEqual(result.returncode, 1)
        for name in banned:
            self.assertIn(name, result.stderr)

    def test_refuses_non_pe(self):
        result = self.check(b"not a PE file")
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing PE DOS header", result.stderr)

    def test_refuses_truncated_descriptor_tables(self):
        for index, kind, stride in ((1, "regular", 20), (13, "delay-load", 32)):
            with self.subTest(directory=kind):
                dlls = ("KERNEL32.dll",)
                data = pe_image(regular=dlls) if index == 1 else pe_image(delay=dlls)
                struct.pack_into("<I", data, DIRECTORIES + 8 * index + 4, stride)
                result = self.check(data)
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"missing {kind} import directory terminator", result.stderr)

    def test_refuses_unbacked_directory(self):
        data = pe_image(delay=("USER32.dll",))
        struct.pack_into("<I", data, DIRECTORIES + 13 * 8, RVA + 0x3ff)
        result = self.check(data)
        self.assertEqual(result.returncode, 1)
        self.assertIn("truncated delay-load import directory", result.stderr)

    def test_refuses_unterminated_name(self):
        data = pe_image(regular=("KERNEL32.dll",))
        struct.pack_into("<I", data, RAW + 12, RVA + 0x3ff)
        data[-1] = ord("X")
        result = self.check(data)
        self.assertEqual(result.returncode, 1)
        self.assertIn("unterminated regular import name", result.stderr)


if __name__ == "__main__":
    unittest.main()
