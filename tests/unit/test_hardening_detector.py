"""Adversarial tests for structural validation and resource bounds (Phase 2 hardening)."""
import io, random, struct, tracemalloc, unittest, zipfile
from unittest import mock

from endpointguard.gatekeeper.file_detector import detector
from endpointguard.gatekeeper.file_detector import detect_type
from endpointguard.gatekeeper.hashing import HashIncomplete, hash_stream
from tests.fixtures import builders as b


def det(data, analyze=True):
    return detect_type(io.BytesIO(data), len(data), analyze_content=analyze)


def eocd(entries, cd_size, cd_off):
    return struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, entries, entries, cd_size, cd_off, 0)


class PeValidationTests(unittest.TestCase):
    def test_complete_pe_variants_are_valid_without_warnings(self):
        for label, blob, t in [("pe32", b.make_pe(), "pe_exe"), ("pe32+", b.make_pe(pe32plus=True), "pe_exe"),
                               ("dll", b.make_pe(dll=True), "pe_dll"), ("3 sections", b.make_pe(sections=3), "pe_exe")]:
            with self.subTest(label):
                i = det(blob)
                self.assertEqual(i.actual_type, t)
                self.assertNotIn("structure_warnings", i.details)

    def test_old_header_only_stub_is_rejected(self):
        # Regression for confirmed defect P4: a PE with no optional header used to be accepted.
        stub = bytearray(0x80); stub[0:2] = b"MZ"; struct.pack_into("<I", stub, 0x3C, 0x80)
        stub += struct.pack("<4sHHIIIHH", b"PE\0\0", 0x14C, 1, 0, 0, 0, 0, 0x102) + b"\0" * 64
        i = det(bytes(stub))
        self.assertEqual((i.actual_type, i.details["reason"]), ("dos_mz", "optional_header_too_small"))

    def test_each_corruption_is_classified_with_its_reason(self):
        cases = {
            "too_many_sections": b.make_pe(sections=0, nsec_field=60000),
            "section_table_out_of_bounds": b.make_pe(nsec_field=96),
            "optional_header_too_small": b.make_pe(size_of_optional=10),
            "optional_header_out_of_bounds": b.make_pe(size_of_optional=60000),
            "unknown_optional_header_magic": b.make_pe(opt_magic=0x107),
            "optional_header_size_inconsistent": b.make_pe(pe32plus=True, size_of_optional=100),
            "invalid_data_directory_count": b.make_pe(ndd=17),
            "e_lfanew_out_of_range": b.make_pe(e_lfanew=0x7FFFFFFF),
            "e_lfanew_inside_dos_header": b.make_pe(e_lfanew=4),
        }
        for reason, blob in cases.items():
            with self.subTest(reason):
                i = det(blob)
                self.assertEqual((i.actual_type, i.details.get("reason")), ("dos_mz", reason))

    def test_data_directories_exceeding_declared_size(self):
        i = det(b.make_pe(size_of_optional=100))   # PE32 needs 96 + 8*16 = 224
        self.assertEqual(i.details["reason"], "invalid_data_directory_count")

    def test_out_of_bounds_section_raw_data_is_a_warning_not_a_verdict(self):
        i = det(b.make_pe(section_raw_oob=True))
        self.assertEqual(i.actual_type, "pe_exe")
        self.assertEqual(i.details["structure_warnings"], ["section_raw_data_out_of_bounds:1"])

    def test_no_sections_warning(self):
        self.assertIn("no_sections", det(b.make_pe(sections=0)).details["structure_warnings"])

    def test_every_truncation_point_is_safe(self):
        full = b.make_pe(); hdr_end = 0x80 + 24 + 224 + 40
        for cut in range(0, len(full)):
            with self.subTest(cut=cut):
                i = det(full[:cut])
                if cut < hdr_end:
                    self.assertNotIn(i.actual_type, ("pe_exe", "pe_dll"))

    def test_random_header_corruption_never_raises(self):
        rnd, full = random.Random(1234), b.make_pe(sections=2)
        for _ in range(1500):
            blob = bytearray(full)
            for _ in range(rnd.randint(1, 6)):
                blob[rnd.randrange(0, 0x1F0)] = rnd.randrange(256)
            det(bytes(blob))   # must not raise


class ArchiveBoundTests(unittest.TestCase):
    def _no_zipfile(self):
        return mock.patch.object(detector.zipfile, "ZipFile", side_effect=AssertionError("zipfile must not be used"))

    def test_too_many_entries_detected_from_eocd_without_loading_directory(self):
        data = b.make_zip({f"f{i}": b"" for i in range(100)})
        with mock.patch.object(detector, "MAX_ZIP_ENTRIES", 50), self._no_zipfile():
            i = det(data)
        self.assertEqual((i.actual_type, i.details["note"], i.details["entries"]), ("zip", "too_many_entries", 100))

    def test_hostile_central_directory_size_rejected_before_parsing(self):
        data = b"PK\x03\x04" + b"\0" * 30 + eocd(1, 0x7FFFFFFF, 0)
        with self._no_zipfile():
            self.assertEqual(det(data).details["note"], "central_directory_too_large")

    def test_central_directory_out_of_bounds(self):
        data = b"PK\x03\x04" + b"\0" * 30 + eocd(1, 100, 100000)
        with self._no_zipfile():
            self.assertEqual(det(data).details["note"], "central_directory_out_of_bounds")

    def test_zip64_marker_is_not_inspected(self):
        data = b"PK\x03\x04" + b"\0" * 30 + eocd(0xFFFF, 10, 0)
        with self._no_zipfile():
            self.assertEqual(det(data).details["note"], "zip64_or_large_archive_not_inspected")

    def test_corrupt_central_directory_is_classified_not_raised(self):
        data = bytearray(b.make_zip({"a.txt": b"hello"}))
        cd_off = struct.unpack_from("<I", data, len(data) - 22 + 16)[0]
        data[cd_off:cd_off + 4] = b"XXXX"
        self.assertEqual(det(bytes(data)).details["note"], "corrupt_or_unreadable_zip")

    def test_unexpected_parser_exception_is_contained(self):
        data = b.make_zip({"a": b"b"})
        with mock.patch.object(detector.zipfile, "ZipFile", side_effect=RuntimeError("parser bug")):
            self.assertEqual(det(data).details["note"], "corrupt_or_unreadable_zip")

    def test_nested_archive_is_not_opened(self):
        outer = b.make_zip({"inner.zip": b.make_zip({"x": b"y"})})
        real = zipfile.ZipFile
        with mock.patch.object(detector.zipfile, "ZipFile", wraps=real) as zf:
            self.assertEqual(det(outer).actual_type, "zip")
        self.assertEqual(zf.call_count, 1)

    def test_decompression_bomb_is_never_decompressed(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("zeros.bin", bytes(20 * 1024 * 1024))
        data = buf.getvalue()
        self.assertLess(len(data), 100 * 1024)
        tracemalloc.start()
        with mock.patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("no extraction")), \
                mock.patch.object(zipfile.ZipFile, "read", side_effect=AssertionError("no extraction")):
            i = det(data)
        peak = tracemalloc.get_traced_memory()[1]; tracemalloc.stop()
        self.assertEqual(i.actual_type, "zip"); self.assertLess(peak, 5 * 1024 * 1024)

    def test_oversize_skips_archive_probe(self):
        data = b.make_zip({"a": b"b"})   # build BEFORE patching zipfile (the builder uses it too)
        with self._no_zipfile():
            i = det(data, analyze=False)
        self.assertEqual(i.details["note"], "content_analysis_skipped_oversize")

    def test_oversize_still_recognizes_headers(self):
        self.assertEqual(det(b.make_pe(), analyze=False).actual_type, "pe_exe")


class HashingBoundTests(unittest.TestCase):
    class Zeros:
        def __init__(self, n): self.left = n
        def read(self, k):
            k = min(k, self.left); self.left -= k; return bytes(k)

    def test_streaming_uses_bounded_memory(self):
        tracemalloc.start()
        h = hash_stream(self.Zeros(128 * 1024 * 1024))
        peak = tracemalloc.get_traced_memory()[1]; tracemalloc.stop()
        self.assertEqual(h.size, 128 * 1024 * 1024); self.assertLess(peak, 8 * 1024 * 1024)

    def test_deadline_raises_incomplete_never_partial_hash(self):
        with self.assertRaises(HashIncomplete) as cm:
            hash_stream(io.BytesIO(b"abc"), deadline=0.0)
        self.assertEqual(cm.exception.reason, "timeout")

    def test_growth_beyond_cap_raises(self):
        with self.assertRaises(HashIncomplete) as cm:
            hash_stream(io.BytesIO(b"x" * 100), chunk_size=10, max_bytes=50)
        self.assertEqual(cm.exception.reason, "size_limit_exceeded")

    def test_hash_covers_all_bytes_from_current_position(self):
        self.assertEqual(hash_stream(io.BytesIO(b"abc")).size, 3)
        self.assertEqual(hash_stream(io.BytesIO(b"")).sha256,
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")


if __name__ == "__main__":
    unittest.main()
