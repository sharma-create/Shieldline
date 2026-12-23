import io, unittest
from endpointguard.gatekeeper.hashing import hash_stream
from endpointguard.gatekeeper.file_detector import assess_claim, detect_type, split_extension
from tests.fixtures import builders as b


def det(data: bytes):
    return detect_type(io.BytesIO(data), len(data))


class HashTests(unittest.TestCase):
    def test_known_vectors(self):
        h = hash_stream(io.BytesIO(b"abc"))
        self.assertEqual(h.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(h.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d")
        self.assertEqual(h.md5, "900150983cd24fb0d6963f7d28e17f72")
        self.assertEqual(h.size, 3)

    def test_empty_and_multichunk(self):
        self.assertEqual(hash_stream(io.BytesIO(b"")).size, 0)
        data = b"x" * 5000
        self.assertEqual(hash_stream(io.BytesIO(data), chunk_size=7), hash_stream(io.BytesIO(data)))


class DetectorTests(unittest.TestCase):
    def test_formats(self):
        cases = {
            "pe_exe": b.make_pe(), "pe_dll": b.make_pe(dll=True), "ooxml": b.make_docx(),
            "jar": b.make_jar(), "zip": b.make_zip({"a.txt": b"hi"}), "ole": b.OLE, "lnk": b.LNK,
            "png": b.PNG, "jpeg": b.JPEG, "pdf": b.PDF, "script_ps1": b.PS1, "script_bat": b.BAT,
            "script_vbs": b.VBS, "text": b"just some notes\nnothing special\n", "empty": b"",
            "script_sh": b"#!/bin/sh\necho hi\n",
        }
        for expected, data in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(det(data).actual_type, expected)

    def test_pe_details(self):
        i = det(b.make_pe(sections=3))
        self.assertEqual((i.confidence, i.details["sections"], i.details["machine"]), ("structural", 3, "0x14c"))

    def test_malformed_mz_is_not_pe(self):
        for data, reason in [(b"MZ", "truncated_dos_header"),
                             (b.make_pe(e_lfanew=0x80)[:0x90], "e_lfanew_out_of_range"),
                             (b"MZ" + b"\x00" * 0x3A + b"\xff\xff\xff\x7f" + b"\x00" * 64, "e_lfanew_out_of_range")]:
            with self.subTest(reason=reason):
                i = det(data)
                self.assertEqual((i.actual_type, i.details["reason"]), ("dos_mz", reason))
        bad = bytearray(b.make_pe()); bad[0x80:0x84] = b"XXXX"
        self.assertEqual(det(bytes(bad)).details["reason"], "missing_pe_signature")

    def test_corrupt_zip_does_not_crash(self):
        i = det(b"PK\x03\x04" + b"\x00" * 50)
        # Hardened detector validates the End-of-Central-Directory first; the note is now more precise.
        self.assertEqual((i.actual_type, i.details["note"]), ("zip", "no_end_of_central_directory"))

    def test_garbage_binary_is_unknown(self):
        self.assertEqual(det(bytes(range(256)) * 4).actual_type, "unknown")

    def test_utf16_script_detected(self):
        self.assertEqual(det(b"\xff\xfe" + b.PS1.decode().encode("utf-16-le")).actual_type, "script_ps1")

    def test_eicar_is_just_text_here(self):
        # reputation/signature matching is Phase 5, not the type detector's job
        self.assertEqual(det(b.EICAR).actual_type, "text")


class ClaimTests(unittest.TestCase):
    def test_spoofed_image_is_high_weight(self):
        c = assess_claim("photo.jpg", det(b.make_pe()))
        self.assertTrue(c.mismatch); self.assertEqual((c.claimed_family, c.mismatch_weight), ("image", 45))

    def test_honest_files_do_not_mismatch(self):
        for name, data in [("a.exe", b.make_pe()), ("a.dll", b.make_pe(dll=True)), ("a.jpg", b.JPEG),
                           ("a.docx", b.make_docx()), ("a.msi", b.OLE), ("a.ps1", b.PS1),
                           ("a.txt", b"hello"), ("a.zip", b.make_docx())]:
            with self.subTest(name=name):
                self.assertFalse(assess_claim(name, det(data)).mismatch)

    def test_weights_ordering(self):
        w = lambda n, d: assess_claim(n, det(d)).mismatch_weight
        self.assertEqual(w("notes.txt", b.PS1), 15)          # script in .txt: mild
        self.assertEqual(w("a.ps1", b.make_pe()), 30)        # PE pretending to be a script
        self.assertEqual(w("a.exe", b"hello text"), 20)      # .exe that isn't one
        self.assertEqual(w("a.jpg", b.PNG), 10)              # benign-ish
        self.assertEqual(w("a.jpg", b.make_zip({"a": b"b"})), 20)  # hidden archive
        self.assertEqual(w("a.exe", b""), 5)

    def test_unknown_extension_with_runnable_content(self):
        c = assess_claim("update.dat", det(b.make_pe()))
        self.assertTrue(c.unusual_extension_for_content); self.assertFalse(c.mismatch)
        self.assertFalse(assess_claim("data.dat", det(b"plain")).unusual_extension_for_content)
        self.assertTrue(assess_claim("noext", det(b.make_pe())).unusual_extension_for_content)

    def test_filename_tricks(self):
        info = det(b.make_pe())
        self.assertIn("double_extension", assess_claim("invoice.pdf.exe", info).flags)
        self.assertNotIn("double_extension", assess_claim("setup.v2.exe", info).flags)
        self.assertIn("bidi_override_in_filename", assess_claim("report\u202egpj.exe", info).flags)
        self.assertIn("trailing_dot_or_space", assess_claim("a.exe ", info).flags)
        self.assertIn("padded_filename", assess_claim("a.pdf" + " " * 12 + ".exe", info).flags)

    def test_trailing_space_extension_is_normalized(self):
        self.assertEqual(split_extension("a.exe. ")[0], "exe")
        self.assertTrue(assess_claim("a.jpg.", det(b.make_pe())).mismatch)


if __name__ == "__main__":
    unittest.main()
