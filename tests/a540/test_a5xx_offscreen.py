import json
import struct
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a5xx_host as host  # noqa: E402
import a5xx_offscreen as off  # noqa: E402
import a5xx_offscreen_probe  # noqa: E402


def allocate_guarded(base, size, alignment, owner):
    guard = 0x1000
    allocator = host.IovaAllocator(base, size + 2 * guard)
    mapping = allocator.allocate(
        size, owner=owner, alignment=alignment,
        guard_before=guard, guard_after=guard, writable=True)
    return allocator, mapping


class V2ClearTests(unittest.TestCase):
    def _run_clear_case(self, spec, clear_rgba, base, sequence):
        allocator, mapping = allocate_guarded(base, spec.size, 64, "target")
        blit_iova = base + 0x700000
        marker_iova = base + 0x800000
        words = off.build_v2_clear_words(
            spec, mapping.address, blit_iova, marker_iova, sequence, clear_rgba)
        digest = off.clear_stream_sha256(words)
        decoded = off.decode_clear_or_draw(words)
        self.assertEqual(mapping.address, decoded["target_iova"])
        self.assertEqual(spec.size, decoded["target_size"])
        self.assertEqual(spec.pitch, decoded["pitch"])
        self.assertEqual(spec.width, decoded["width"])
        self.assertEqual(spec.height, decoded["height"])
        self.assertEqual(spec.pixel_format, decoded["pixel_format"])
        self.assertEqual(0xF2, decoded["clear_control"])
        self.assertEqual(off.pack_color_dword(spec.pixel_format, clear_rgba),
                         decoded["clear_color_dword"])
        self.assertEqual(0x20000, decoded["registers"][off.REG_A5XX_RB_CNTL])
        self.assertEqual(0, decoded["registers"][off.REG_A5XX_RB_RENDER_CNTL])
        self.assertEqual(8, decoded["registers"][off.REG_A5XX_GRAS_SC_CNTL])
        self.assertEqual(spec.pitch >> 6, decoded["registers"][off.REG_A5XX_RB_MRT_PITCH0])
        self.assertEqual(spec.size >> 6,
                         decoded["registers"][off.REG_A5XX_RB_MRT_ARRAY_PITCH0])

        # Fence completion is separate from image mutation.
        target_bytes = bytearray([spec.sentinel]) * spec.size
        fence = off.decoded_fence(decoded)
        self.assertEqual(marker_iova, fence["address"])
        self.assertEqual(sequence, fence["value"])
        self.assertTrue(fence["irq"])
        completion = host.CompletionModel()
        record = completion.register(sequence, marker_iova,
                                     expected_value=sequence,
                                     ring_range=(0, len(words)))
        completion.inject_irq(sequence)
        completion.inject_rptr(len(words))
        self.assertEqual("pending", record.status)
        self.assertEqual("completed", completion.inject_writeback(sequence, sequence))
        self.assertEqual("completed", record.status)
        self.assertEqual(bytearray([spec.sentinel]) * spec.size, target_bytes)

        # Explicit application is the only operation that changes pixels.
        target_resource = off.HostResource(allocator, mapping, target_bytes)
        frame = off.apply_decoded_clear(decoded, target_resource,
                                        sentinel=spec.sentinel)
        reference = off.cpu_reference_clear(spec, clear_rgba)
        self.assertEqual(reference.data, frame.data)
        self.assertTrue(frame.sentinel_tails_intact())
        self.assertEqual(reference.sha256(), frame.sha256())
        self.assertEqual(bytes(frame.data), bytes(target_resource.data))
        return words, digest, decoded, frame

    def test_v2_clear_256x256_rgba8_linear(self):
        spec = off.FramebufferSpec(256, 256, "RGBA8", 1024, sentinel=0xA5)
        clear = (0x10, 0x20, 0x30, 0xFF)
        words, digest, decoded, frame = self._run_clear_case(
            spec, clear, 0x00000002_00000000, 0x11110001)
        self.assertEqual(off.pack_color_dword("RGBA8", clear), 0xFF302010)
        self.assertEqual((0x10, 0x20, 0x30, 0xFF), frame.pixel(0, 0))
        self.assertEqual(0, spec.row_tail_bytes)
        self.assertEqual("3643faafd26850391ef5a684170d963e4c8ea0aee415c72d82405349a4f4e8fd",
                         digest)

    def test_v2_clear_63x37_noncompact_bgra8_preserves_row_sentinels(self):
        spec = off.FramebufferSpec(63, 37, "BGRA8", 320, sentinel=0xA5)
        clear = (0x11, 0x22, 0x33, 0x44)
        words, digest, decoded, frame = self._run_clear_case(
            spec, clear, 0x00000003_00000000, 0x11110002)
        self.assertEqual(68, spec.row_tail_bytes)
        self.assertEqual(0x44112233, off.pack_color_dword("BGRA8", clear))
        self.assertEqual((0x11, 0x22, 0x33, 0x44), frame.pixel(62, 36))
        self.assertTrue(frame.sentinel_tails_intact())
        self.assertEqual(0x44, frame.data[3])
        self.assertEqual(0xA5, frame.data[63 * 4])
        self.assertEqual("2932ddad7452eb42f8780745db5d091125b10d7a77ec83660ac8b3a033d61f8b",
                         digest)

    def test_decoded_clear_refuses_non_fast_clear_and_guarded_address(self):
        spec = off.FramebufferSpec(63, 37, "BGRA8", 320)
        allocator, mapping = allocate_guarded(
            0x00000004_00000000, spec.size, 64, "target")
        words = off.build_v2_clear_words(spec, mapping.address,
                                         mapping.address + 0x100000,
                                         mapping.address + 0x100100,
                                         9, (1, 2, 3, 4))
        decoded = off.decode_clear_or_draw(words)
        bad = dict(decoded)
        bad["clear_control"] = 0
        with self.assertRaisesRegex(host.HostModelError, "FAST_CLEAR"):
            off.apply_decoded_clear(
                bad, off.HostResource(allocator, mapping, bytearray(spec.size)))
        with self.assertRaises(host.IovaError):
            allocator.validate(mapping.address - 1, 1)


class V3TriangleTests(unittest.TestCase):
    VERTICES = [(-0.75, -0.55), (0.70, -0.35), (-0.05, 0.65)]
    INDICES = [0, 1, 2]
    COLOR = (0xE1, 0x4A, 0x2C, 0xFF)

    def _setup(self, indices=None, sequence=0x22220001):
        indices = self.INDICES if indices is None else indices
        spec = off.FramebufferSpec(63, 37, "BGRA8", 320, sentinel=0xD7)
        target_alloc, target = allocate_guarded(
            0x00000005_00000000, spec.size, 64, "target")
        vertex_data = bytearray()
        color_dword = off.pack_color_dword("BGRA8", self.COLOR)
        for x, y in self.VERTICES:
            vertex_data.extend(struct.pack("<ffI", x, y, color_dword))
        vertex_alloc, vertex = allocate_guarded(
            0x00000006_00000000, len(vertex_data), 4, "vertices")
        index_data = struct.pack("<%dH" % len(indices), *indices)
        index_alloc, index = allocate_guarded(
            0x00000007_00000000, len(index_data), 2, "indices")
        marker_iova = 0x00000008_00000000
        words = off.build_v3_triangle_words(
            spec, target.address, index.address, marker_iova, sequence,
            index_count=len(indices))
        decoded = off.decode_clear_or_draw(words)
        target_bytes = bytearray([spec.sentinel]) * spec.size
        target_resource = off.HostResource(target_alloc, target, target_bytes)
        vertex_resource = off.HostResource(vertex_alloc, vertex, vertex_data)
        index_resource = off.HostResource(index_alloc, index, index_data)
        return (spec, target_resource, vertex_resource, index_resource,
                marker_iova, sequence, words, decoded)

    def test_v3_decoded_triangle_matches_separate_cpu_reference_and_tails(self):
        (spec, target_resource, vertex_resource, index_resource,
         marker_iova, sequence, words, decoded) = self._setup()
        self.assertEqual(1, len(decoded["draws"]))
        draw = decoded["draws"][0]
        self.assertEqual(off.DI_PT_TRILIST, draw["prim_type"])
        self.assertEqual(off.DI_SRC_SEL_DMA, draw["source_select"])
        self.assertEqual(off.INDEX4_SIZE_16_BIT, draw["index_size"])
        self.assertEqual(3, draw["count"])
        self.assertEqual(1, draw["instances"])
        self.assertEqual(index_resource.mapping.address, draw["index_iova"])
        self.assertEqual(0, decoded["depth_format"])
        self.assertEqual(0, decoded["blend_control"])
        self.assertEqual(0, decoded["render_control"])
        self.assertEqual(spec.width / 2.0, decoded["viewport"]["xoffset"])
        self.assertEqual(spec.width / 2.0, decoded["viewport"]["xscale"])

        # Fence completion must not fill or modify the target.
        completion = host.CompletionModel()
        completion.register(sequence, marker_iova, expected_value=sequence)
        self.assertEqual("completed", completion.inject_writeback(sequence, sequence))
        self.assertEqual(bytearray([spec.sentinel]) * spec.size,
                         target_resource.data)

        binding = off.VertexBufferBinding(vertex_resource, stride=12)
        frame = off.execute_decoded_triangle(
            decoded, target_resource, index_resource, binding,
            sentinel=spec.sentinel)
        reference = off.cpu_reference_triangle(spec, self.VERTICES, self.INDICES,
                                               self.COLOR)
        self.assertEqual(reference.data, frame.data)
        self.assertTrue(frame.sentinel_tails_intact())
        self.assertNotEqual(bytes([spec.sentinel]) * spec.size, bytes(frame.data))
        self.assertEqual(self.COLOR, frame.pixel(31, 18))
        self.assertEqual(bytes(frame.data), bytes(target_resource.data))
        self.assertEqual(
            "cc50c9634b6882965444b1e77cb964bcf8570d36011ce98a2dd8ac7cbd31d9bf",
            a5xx_offscreen_probe.build_report()["v3"][
                "triangle_63x37_noncompact_bgra8"]["shader_contract_sha256"])
        self.assertEqual("6247a7fc6a844ace77f1599d1e3b66a1242b4fa8db5a34e591a5fb7a789c719c",
                         frame.sha256())
        self.assertEqual("ea4fc6ad92423b03dda5eede5e784df0c73cf926beac09c597b0ce1bf8dcc9ec",
                         off.clear_stream_sha256(words))

    def test_v3_out_of_range_index_is_rejected_by_bound_index_resource(self):
        (spec, target_resource, vertex_resource, index_resource,
         marker_iova, sequence, words, decoded) = self._setup(indices=[0, 1, 9])
        with self.assertRaisesRegex(host.HostModelError, "exceeds the bound vertex"):
            off.execute_decoded_triangle(
                decoded, target_resource, index_resource,
                off.VertexBufferBinding(vertex_resource, stride=12),
                sentinel=spec.sentinel)


class OffscreenEvidenceTests(unittest.TestCase):
    def test_probe_report_matches_committed_v2_v3_evidence(self):
        expected = json.loads(
            (ROOT / "tools/a540/evidence/a5xx-host-v2-v3.json").read_text())
        actual = a5xx_offscreen_probe.build_report()
        self.assertEqual(expected, actual)
        self.assertFalse(actual["qualification"]["hardware"])
        self.assertFalse(actual["qualification"]["pixels"])
        self.assertFalse(actual["qualification"]["gpu_execution_ready"])
        for key in ("clear_256x256_rgba8_linear", "clear_63x37_noncompact_bgra8"):
            case = actual["v2"][key]
            self.assertEqual(case["cpu_reference_sha256"],
                             case["decoded_result_sha256"])
            self.assertTrue(case["row_tail_sentinels_intact"])
            self.assertTrue(case["fence_did_not_fill_pixels"])
        v3 = actual["v3"]["triangle_63x37_noncompact_bgra8"]
        self.assertEqual(v3["cpu_reference_sha256"],
                         v3["decoded_result_sha256"])
        self.assertTrue(v3["row_tail_sentinels_intact"])
        self.assertTrue(v3["fence_did_not_fill_pixels"])
        self.assertIn("exceeds the bound vertex", v3["negative_out_of_range_index"])


if __name__ == "__main__":
    unittest.main()
