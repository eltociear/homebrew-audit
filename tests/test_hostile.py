"""Files written to defeat the scanner instead of the reader. Same file in every *-audit repository.

* A file made of thousands of half-matches must not stall the scan.
* Edits that change nothing about what the code does must not change what is read.
"""
import glob
import importlib.util
import os
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = [p for p in glob.glob(os.path.join(ROOT, "*_audit.py"))][0]
spec = importlib.util.spec_from_file_location("hostile_target", SCRIPT)
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)

UNITS = ["curl ", "curl -", "wget -O- ", "sudo -a", "iex ", "iex" + " " * 300, "eval(", "eval" + " " * 300, "\n", " ", "a",
         "/*a", "<!-- ", "env|xxd ", "nc -", "base64 -", "rm -R -", "`", "socket.socket(connect(a", "def\tA(", "test_",
         "$(curl", ".ssh/id_a", "powershell -e ", "\"a\",", "<<<a\n", "class a\n", "if x\n"]


class Hostile(unittest.TestCase):
    @unittest.skipUnless(hasattr(scanner, "scan"), "no single-text entry point")
    def test_half_matches_do_not_stall_the_scan(self):
        for unit in UNITS:
            with self.subTest(unit=unit[:30]):
                text = unit * (40000 // len(unit)) + "\x01\n"
                start = time.process_time()
                scanner.scan(text)
                self.assertLess(time.process_time() - start, 12)

    def test_open_ended_repeats_are_capped(self):
        self.assertEqual(scanner._rx(r"a\s*(?:-\w+\s+)*[*+]\*b+").pattern,
                         r"a\s{0,40}(?:-\w{1,300}\s{1,40}){0,12}[*+]\*b{1,300}")

    @unittest.skipUnless(hasattr(scanner, "_text"), "reads no files itself")
    def test_encoding_does_not_hide_a_file(self):
        want = "one\ntwo\n"
        for raw in (b"one\ntwo\n", b"\xef\xbb\xbfone\ntwo\n", b"one\r\ntwo\r\n", b"one\rtwo\r",
                    want.encode("utf-16"), b"\xfe\xff" + want.encode("utf-16-be")):
            self.assertEqual(scanner._text(raw), want)
            if hasattr(scanner, "_binary"):
                self.assertFalse(scanner._binary(raw))

    def test_padding_is_shortened_and_lines_are_kept(self):
        text = scanner._unpad("    x = 1\nrun" + " " * 150 + "(y)\n" + " " * 30000 + "z()\n")
        self.assertEqual(text.count("\n"), 3)
        self.assertTrue(text.startswith("    x = 1\nrun    (y)\n"))
        self.assertLess(len(text), 300)

    @unittest.skipUnless(hasattr(scanner, "_comment_flags"), "has no line-comment rule")
    def test_code_after_a_comment_is_code(self):
        lines = ["// a", "/* a */", "/* a */ run()", "/* a", " * b", " */ run()", "x", "* run()", "/* a */ // b", "", "<!-- a --> run()"]
        self.assertEqual(scanner._comment_flags(lines),
                         [True, True, False, True, True, False, False, False, True, True, False])
        self.assertEqual(scanner._comment_flags(["# a", "#!/bin/sh", "//bin/sh -c x"], slash=False, hashes=True),
                         [True, False, False])


if __name__ == "__main__":
    unittest.main()
