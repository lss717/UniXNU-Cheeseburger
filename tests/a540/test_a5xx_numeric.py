import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a5xx_numeric  # noqa: E402


class A5xxNumericSemanticsTests(unittest.TestCase):
    def test_hardcoded_widening_and_roundtrip_edges(self):
        expected = {
            ("float16", 0x0000): (0x00000000, 0x0000),
            ("float16", 0x8000): (0x80000000, 0x8000),
            ("float16", 0x3C00): (0x3F800000, 0x3C00),
            ("float16", 0xBC00): (0xBF800000, 0xBC00),
            ("float16", 0x0001): (0x33800000, 0x0001),
            ("float16", 0x03FF): (0x387FC000, 0x03FF),
            ("float16", 0x0400): (0x38800000, 0x0400),
            ("float16", 0x7BFF): (0x477FE000, 0x7BFF),
            ("float16", 0x7C00): (0x7F800000, 0x7C00),
            ("float16", 0xFC00): (0xFF800000, 0xFC00),
            ("int16", 0x8000): (0xFFFF8000, 0x8000),
            ("int16", 0x8001): (0xFFFF8001, 0x8001),
            ("int16", 0xFFFF): (0xFFFFFFFF, 0xFFFF),
            ("int16", 0x0000): (0x00000000, 0x0000),
            ("int16", 0x0001): (0x00000001, 0x0001),
            ("int16", 0x7FFF): (0x00007FFF, 0x7FFF),
            ("uint16", 0x0000): (0x00000000, 0x0000),
            ("uint16", 0x0001): (0x00000001, 0x0001),
            ("uint16", 0x7FFF): (0x00007FFF, 0x7FFF),
            ("uint16", 0x8000): (0x00008000, 0x8000),
            ("uint16", 0xFFFE): (0x0000FFFE, 0xFFFE),
            ("uint16", 0xFFFF): (0x0000FFFF, 0xFFFF),
        }
        actual = a5xx_numeric.conversion_cases()
        self.assertEqual(len(expected), len(actual))
        for item in actual:
            key = (item["kind"], item["source_16"])
            self.assertEqual(expected[key], (item["widened_32"], item["narrowed_16"]), key)
            self.assertTrue(item["exact_roundtrip"], key)

    def test_raw_16_bit_patterns_are_not_valid_widened_values(self):
        # These distinguish bit-pattern passthrough from the numeric widen
        # that the VS must emit before the VPC output register.
        self.assertNotEqual(a5xx_numeric.widen_16(0x3C00, "float16"), 0x00003C00)
        self.assertEqual(a5xx_numeric.widen_16(0x3C00, "float16"), 0x3F800000)
        self.assertNotEqual(a5xx_numeric.widen_16(0x8001, "int16"), 0x00008001)
        self.assertEqual(a5xx_numeric.widen_16(0x8001, "int16"), 0xFFFF8001)
        self.assertEqual(a5xx_numeric.widen_16(0xFFFF, "uint16"), 0x0000FFFF)
        self.assertNotEqual(a5xx_numeric.widen_16(0xFFFF, "uint16"), 0xFFFFFFFF)


if __name__ == "__main__":
    unittest.main()
