import copy
from dataclasses import replace
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a5xx_host as host  # noqa: E402
import a5xx_offscreen as off  # noqa: E402
import a5xx_v31 as v31  # noqa: E402
import a5xx_v31_probe  # noqa: E402

PROGRAM_EVIDENCE = ROOT / "tools/a540/evidence/20g81-v3-program.json"
HOST_EVIDENCE = ROOT / "tools/a540/evidence/a5xx-v31-host.json"


def allocate_guarded(address: int, size: int, alignment: int, owner: str):
    guard = 0x1000
    allocator = host.IovaAllocator(address - guard, size + 2 * guard)
    mapping = allocator.allocate(size, owner=owner, alignment=alignment,
                                 guard_before=guard, guard_after=guard,
                                 writable=True)
    assert mapping.address == address
    return allocator, mapping


def allocate_exact(address, size, alignment, owner, *, writable, guarded=True):
    guard = 0x1000 if guarded else 0
    allocator = host.IovaAllocator(address - guard, size + 2 * guard)
    mapping = allocator.allocate(size, owner=owner, alignment=alignment,
                                 guard_before=guard, guard_after=guard,
                                 readable=True, writable=writable)
    assert mapping.address == address
    return allocator, mapping


def word_bytes(words):
    return bytearray(struct.pack("<%dI" % len(words), *words))


def fixture_resources(pair):
    ta, tm = allocate_exact(v31.TARGET_IOVA, v31.FIXED_SPEC.size, 64,
                            "target", writable=True)
    va, vm = allocate_exact(v31.VERTEX_IOVA, len(v31.VERTEX_BYTES), 64,
                            "vertices", writable=False)
    ia, im = allocate_exact(v31.INDEX_IOVA, len(v31.INDEX_BYTES), 64,
                            "indices", writable=False)
    ma, mm = allocate_exact(v31.MARKER_IOVA, v31.V31_MARKER_BYTES, 64,
                            "fence", writable=True)
    ca, cm = allocate_exact(v31.VS_CODE_IOVA, pair.vs.binary_bytes, 128,
                            "vs-shader", writable=False, guarded=False)
    fa, fm = allocate_exact(v31.FS_CODE_IOVA, pair.fs.binary_bytes, 128,
                            "fs-shader", writable=False, guarded=False)
    return v31.V31Resources(
        target=off.HostResource(ta, tm, bytearray([v31.FIXED_SENTINEL]) * v31.FIXED_SPEC.size),
        vertex=off.HostResource(va, vm, bytearray(v31.VERTEX_BYTES)),
        index=off.HostResource(ia, im, bytearray(v31.INDEX_BYTES)),
        marker=off.HostResource(ma, mm, bytearray(v31.V31_MARKER_BYTES)),
        vs_code=off.HostResource(ca, cm, word_bytes(pair.vs.binary_words)),
        fs_code=off.HostResource(fa, fm, word_bytes(pair.fs.binary_words)))


class V31ProgramEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.program_evidence = json.loads(PROGRAM_EVIDENCE.read_text())
        cls.pair = v31.ProgramPair.from_compiled_evidence(cls.program_evidence)

    def test_air_full_chain_variants_and_link_contract(self):
        d = self.program_evidence
        self.assertTrue(d["qualification"]["air_full_chain_reader"])
        self.assertTrue(d["qualification"]["air_full_chain_nir"])
        self.assertTrue(d["qualification"]["air_full_chain_ir3"])
        self.assertTrue(d["qualification"]["air_full_chain_assembler"])
        self.assertTrue(d["qualification"]["stage_link"])
        self.assertTrue(d["qualification"]["independent_nir_backend"])
        self.assertFalse(d["qualification"]["hardware"])
        self.assertFalse(d["qualification"]["pixels"])
        self.assertFalse(d["qualification"]["gpu_executable"])
        chain = d["air_full_chain"]
        vs = chain["vs"]["compile_binary"]
        fs = chain["fs"]["compile_binary"]
        self.assertEqual("v31_attr_vs", vs["entry"])
        self.assertEqual("v31_interp_fs", fs["entry"])
        self.assertEqual((1, 1), (vs["max_reg"], fs["max_reg"]))
        self.assertEqual((-1, -1), (vs["max_half_reg"], fs["max_half_reg"]))
        self.assertEqual((0, 0), (vs["constlen"], fs["constlen"]))
        self.assertEqual((1, 1), (vs["instrlen"], fs["instrlen"]))
        self.assertEqual((128, 128), (vs["binary_bytes"], fs["binary_bytes"]))
        self.assertEqual((32, 32), (vs["code_dwords"], fs["code_dwords"]))
        self.assertEqual("6cd39280f9596b305c0e80311c1b4dc73a05e210a6382c285debb22eeeec9ece",
                         vs["binary_sha256"])
        self.assertEqual("026c60df5accb7a7a02331adf1f069816608de99d49cf1ac8fc3b63b2c73b040",
                         fs["binary_sha256"])
        self.assertIn("mov.u32u32 r0.z, 0", chain["vs"]["disasm"])
        self.assertIn("bary.f", chain["fs"]["disasm"])
        self.assertIn("FRAG: outputs: r0.z (FRAG_RESULT_DATA0)",
                      chain["fs"]["disasm"])
        link = chain["link"]["json"]
        self.assertTrue(link["strict_inputs_have_vs_output"])
        self.assertTrue(link["link"]["called"])
        self.assertEqual(4, link["link"]["max_loc"])
        self.assertEqual(1, link["link"]["cnt"])
        self.assertEqual([15, 0, 0, 0], link["link"]["varmask"])
        self.assertEqual({"slot": 32, "regid": 4, "compmask": 15, "loc": 0},
                         link["link"]["vars"][0])
        self.assertEqual(255, link["link"]["clip0_loc"])
        self.assertEqual(255, link["link"]["clip1_loc"])
        self.assertGreaterEqual(len(d["air_full_chain"]["commands"]), 9)

    def test_independent_nir_backend_is_separate_from_air_binary(self):
        nir = self.program_evidence["independent_nir_backend"]
        self.assertIn("TGSI", nir["path"])
        self.assertNotIn("AIR", nir["path"])
        self.assertEqual("vertex", nir["vs"]["compile_binary"]["stage"])
        self.assertEqual("fragment", nir["fs"]["compile_binary"]["stage"])
        self.assertEqual(0, nir["vs"]["compile_binary"]["constlen"])
        self.assertEqual(0, nir["fs"]["compile_binary"]["constlen"])
        self.assertFalse(nir["binary_matches_air"]["vs"])
        self.assertFalse(nir["binary_matches_air"]["fs"])
        self.assertNotEqual(
            nir["vs"]["compile_binary"]["binary_sha256"],
            self.pair.vs.binary_sha256)
        self.assertNotEqual(
            nir["fs"]["compile_binary"]["binary_sha256"],
            self.pair.fs.binary_sha256)

    def test_compiler_eliminated_input_negative_is_real(self):
        dead = self.program_evidence["air_full_chain"][
            "negative_compiler_eliminated_fs"]
        compile_binary = dead["compile_binary"]
        self.assertEqual(0, compile_binary["total_in"])
        self.assertEqual(0, compile_binary["varying_in"])
        self.assertEqual(0, compile_binary["inputs"][0]["compmask"])
        self.assertFalse(dead["link_json"]["strict_inputs_have_vs_output"])
        self.assertIn("fragment IR3 input is missing",
                      dead["link_json"]["first_error"])
        dead_pair = replace(
            self.pair,
            fs=replace(v31.Variant.from_probe(compile_binary),
                       entry=self.pair.fs.entry))
        with self.assertRaisesRegex(v31.V31Error,
                                    "varying input is missing/empty"):
            dead_pair.validate()


class V31HostModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence = json.loads(PROGRAM_EVIDENCE.read_text())
        cls.pair = v31.ProgramPair.from_compiled_evidence(cls.evidence)
        cls.words = v31.build_v31_triangle_words(cls.pair, 0x22220001)
        cls.decoded = v31.decode_v31_stream(cls.words)

    def test_state_matches_fd5_program_and_emit_contract(self):
        p = v31.derive_program_registers(self.pair)
        self.assertEqual(0x1, p["vs_config"])
        self.assertEqual(0x3F01, p["fs_config"])
        self.assertEqual(0x2, p["vs_cntl"])
        self.assertEqual(0x2, p["fs_cntl"])
        self.assertEqual(0x806, p["vs_ctrl_reg0"])
        self.assertEqual(0x50806, p["fs_ctrl_reg0"])
        self.assertEqual(0xF000F04, p["sp_vs_out"])
        self.assertEqual(0x400, p["sp_vs_vpc_dst"])
        self.assertEqual(2, p["sp_primitive_cntl"])
        self.assertEqual(0x10808, p["vpc_cntl_0"])
        self.assertEqual(0x408, p["pc_primitive_cntl"])
        self.assertEqual(0xFF04, p["vpc_pack"])
        self.assertEqual([0] * 8, p["vpc_varying_interp"])
        self.assertEqual(0x00FCFC00, p["hlsq_control_3"])
        self.assertEqual(0x1F9F81, p["sp_fs_output_cntl"])
        self.assertEqual(0, p["constant_state"]["constant_bytes"])
        self.assertEqual(0, p["constant_state"]["function_constant_count"])
        self.assertEqual([0xFFFFFFF0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF],
                         p["vpc_var_disable"])
        self.assertEqual([2] + [0xFC] * 7, p["sp_fs_output"])
        vfd = v31.derive_vfd_registers(self.pair)
        self.assertEqual(0xC6700000, vfd["decode"][0]["instr"])
        self.assertEqual(0xC3000001, vfd["decode"][1]["instr"])
        self.assertEqual(3, vfd["dest"][0]["value"])
        self.assertEqual(0x4F, vfd["dest"][1]["value"])
        self.assertEqual([0, 1], [item["index"] for item in vfd["fetch"]])
        self.assertEqual([36, 28], [item["size"] for item in vfd["fetch"]])
        self.assertEqual([12, 12], [item["stride"] for item in vfd["fetch"]])

    def test_stream_is_deterministic_and_contains_real_binary_loads(self):
        self.assertEqual(344, len(self.words))
        self.assertEqual(
            "7634d6a3b436622414e9e437a030a7615b4c7940152d2bd30303bf71523b978c",
            v31.sha256_le32(self.words))
        self.assertEqual(self.words, v31.build_v31_triangle_words(self.pair, 0x22220001))
        loads = {item["state_block"]: item for item in self.decoded["shader_loads"]}
        self.assertEqual(8, loads[v31.SB4_VS_SHADER]["state_block"])
        self.assertEqual(12, loads[v31.SB4_FS_SHADER]["state_block"])
        self.assertEqual(self.pair.vs.binary_words,
                         loads[v31.SB4_VS_SHADER]["code_words"])
        self.assertEqual(self.pair.fs.binary_words,
                         loads[v31.SB4_FS_SHADER]["code_words"])
        self.assertEqual(self.pair.vs.binary_sha256,
                         loads[v31.SB4_VS_SHADER]["code_sha256"])
        self.assertEqual(self.pair.fs.binary_sha256,
                         loads[v31.SB4_FS_SHADER]["code_sha256"])

    def test_decoded_execution_matches_independent_cpu_reference(self):
        v31.validate_v31_decoded(self.decoded, self.pair)
        resources = fixture_resources(self.pair)
        resources.validate(self.pair)
        frame, decoded_samples = v31.execute_v31_decoded(
            self.decoded, self.pair, resources.target, resources.vertex,
            resources.index)
        reference, reference_samples = v31.cpu_reference_v31()
        self.assertEqual(reference.data, frame.data)
        self.assertEqual(reference.sha256(), frame.sha256())
        self.assertTrue(frame.sentinel_tails_intact())
        self.assertEqual(
            "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a",
            frame.sha256())
        self.assertEqual((93, 100, 117, 255), frame.pixel(30, 17))
        self.assertEqual((84, 102, 126, 255), frame.pixel(31, 18))
        sample = {(s["x"], s["y"]): s for s in decoded_samples}
        self.assertEqual([93, 100, 117, 255], sample[(30, 17)]["rgba8"])
        self.assertEqual([84, 102, 126, 255], sample[(31, 18)]["rgba8"])
        self.assertEqual(len(reference_samples), len(decoded_samples))
        for ref_sample, decoded_sample in zip(reference_samples, decoded_samples):
            self.assertEqual(ref_sample["x"], decoded_sample["x"])
            self.assertEqual(ref_sample["y"], decoded_sample["y"])
            self.assertEqual(ref_sample["rgba8"], decoded_sample["rgba8"])
            for key in ("barycentric", "interpolated_float"):
                delta = max(abs(a - b) for a, b in zip(ref_sample[key], decoded_sample[key]))
                self.assertLess(delta, 1e-6)
        # Raw BGRA bytes at (30,17) are B,G,R,A, not R,G,B,A.
        offset = 17 * v31.FIXED_PITCH + 30 * 4
        self.assertEqual(bytes((117, 100, 93, 255)),
                         bytes(frame.data[offset:offset + 4]))

    def test_fence_completion_never_auto_fills_pixels(self):
        resources = fixture_resources(self.pair)
        before = bytes(resources.target.data)
        completion = host.CompletionModel()
        record = completion.register(0x22220001, v31.MARKER_IOVA,
                                     expected_value=0x22220001,
                                     ring_range=(0, len(self.words)))
        completion.inject_irq(0x22220001)
        completion.inject_rptr(len(self.words))
        self.assertEqual("pending", record.status)
        self.assertEqual(before, bytes(resources.target.data))
        completion.inject_writeback(0x22220001, 0x22220001)
        self.assertEqual("completed", record.status)
        self.assertEqual(before, bytes(resources.target.data))

    def test_channel_swap_stream_is_rejected(self):
        swapped = v31.build_v31_triangle_words(
            self.pair, 0x22220001, pixel_format="RGBA8")
        decoded = v31.decode_v31_stream(swapped)
        with self.assertRaisesRegex(v31.V31Error,
                                    "not the fixed 63x37 BGRA8 case"):
            v31.validate_v31_decoded(decoded, self.pair)
        bgra = off.pack_color_dword("BGRA8", (93, 100, 117, 255))
        rgba = off.pack_color_dword("RGBA8", (93, 100, 117, 255))
        self.assertNotEqual(bgra, rgba)

    def test_wrong_stride_partial_mask_and_slot_are_rejected(self):
        wrong_stride = v31.mutate_register(
            self.words, v31.REG_VFD_FETCH + 3, 16)
        with self.assertRaisesRegex(v31.V31Error, "VFD fetch 0 mismatch"):
            v31.validate_v31_decoded(v31.decode_v31_stream(wrong_stride), self.pair)
        p = v31.derive_program_registers(self.pair)
        bad_mask_value = (p["sp_vs_out"] & ~0xF00) | (0x7 << 8)
        wrong_mask = v31.mutate_register(
            self.words, v31.REG_SP_VS_OUT, bad_mask_value)
        with self.assertRaisesRegex(v31.V31Error,
                                    "decoded sp_vs_out mismatch"):
            v31.validate_v31_decoded(v31.decode_v31_stream(wrong_mask), self.pair)
        bad_link = copy.deepcopy(dict(self.pair.link))
        bad_link["vars"][0]["slot"] = 33
        with self.assertRaisesRegex(v31.V31Error,
                                    "linked varying does not match"):
            replace(self.pair, link=bad_link).validate()

    def test_truncated_index_resource_is_rejected(self):
        resources = fixture_resources(self.pair)
        bad = off.HostResource(resources.index.allocator, resources.index.mapping,
                               bytearray(v31.INDEX_BYTES[:-2]))
        with self.assertRaisesRegex(v31.V31Error, "differ from fixed bytes"):
            v31.execute_v31_decoded(self.decoded, self.pair, resources.target,
                                    resources.vertex, bad)


    def test_shader_object_high_word_gap_and_private_memory_are_rejected(self):
        self.assertEqual(151, next(
            i for i, word in enumerate(self.words)
            if word == host.pkt4_header(v31.REG_SP_VS_OBJ_START_LO, 6)))
        self.assertEqual(158, next(
            i for i, word in enumerate(self.words)
            if word == host.pkt4_header(v31.REG_SP_FS_OBJ_START_LO, 6)))
        # Exact reported gap: flipping the high start word used to pass validation.
        for label, register, index in (
            ("vs", v31.REG_SP_VS_OBJ_START_LO, 151),
            ("fs", v31.REG_SP_FS_OBJ_START_LO, 158),
        ):
            self.assertEqual(host.pkt4_header(register, 6), self.words[index])
            for delta in (1, 2, 3, 4, 5, 6):
                mutated = list(self.words)
                mutated[index + delta] ^= 1
                with self.assertRaises(v31.V31Error, msg=f"{label} delta {delta}"):
                    v31.validate_v31_decoded(
                        v31.decode_v31_stream(mutated), self.pair)

    def test_resource_layout_and_mapping_aliases_are_rejected(self):
        baseline = list(v31.default_resource_layout(self.pair))
        v31.validate_resource_layout(self.pair, tuple(baseline))
        alias = list(baseline)
        alias[5] = replace(alias[5],
                           data_address=alias[4].data_address,
                           block_first=alias[4].block_first,
                           block_last=alias[4].block_last)
        with self.assertRaisesRegex(v31.V31Error, "resource spaces alias"):
            v31.validate_resource_layout(self.pair, tuple(alias))
        wrong_owner = list(baseline)
        wrong_owner[0] = replace(wrong_owner[0], owner="attacker")
        with self.assertRaisesRegex(v31.V31Error, "owner mismatch"):
            v31.validate_resource_layout(self.pair, tuple(wrong_owner))
        wrong_size = list(baseline)
        wrong_size[4] = replace(wrong_size[4], size=wrong_size[4].size - 1)
        with self.assertRaisesRegex(v31.V31Error, "size mismatch"):
            v31.validate_resource_layout(self.pair, tuple(wrong_size))
        wrong_alignment = list(baseline)
        wrong_alignment[5] = replace(wrong_alignment[5], alignment=64)
        with self.assertRaisesRegex(v31.V31Error, "alignment mismatch"):
            v31.validate_resource_layout(self.pair, tuple(wrong_alignment))
        wrong_guard = list(baseline)
        wrong_guard[1] = replace(wrong_guard[1],
                                 block_first=wrong_guard[1].block_first - 1)
        with self.assertRaisesRegex(v31.V31Error, "guard boundary mismatch"):
            v31.validate_resource_layout(self.pair, tuple(wrong_guard))
        resources = fixture_resources(self.pair)
        resources.validate(self.pair)
        with self.assertRaisesRegex(v31.V31Error, "fs_code mapping address mismatch"):
            replace(resources, fs_code=resources.vs_code).validate(self.pair)
        # Releasing one fixed mapping invalidates later ownership validation.
        resources.vs_code.allocator.free(resources.vs_code.mapping.generation)
        with self.assertRaises(host.IovaError):
            resources.validate(self.pair)


class V31EvidenceTests(unittest.TestCase):
    def test_host_report_matches_committed_evidence(self):
        expected = json.loads(HOST_EVIDENCE.read_text())
        actual = a5xx_v31_probe.build_report()
        self.assertEqual(expected, actual)
        self.assertFalse(actual["qualification"]["hardware"])
        self.assertFalse(actual["qualification"]["pixels"])
        self.assertFalse(actual["qualification"]["gpu_execution_ready"])
        self.assertTrue(actual["qualification"]["decoded_matches_independent_cpu_reference"])
        self.assertTrue(actual["reference"]["byte_for_byte_equal"])
        self.assertEqual([93, 100, 117, 255],
                         actual["reference"]["selected_pixel_30_17_rgba8"])
        self.assertEqual(4284310645,
                         actual["reference"]["selected_pixel_30_17_bgra_dword"])
        self.assertTrue(actual["fence_isolation"]["fence_did_not_mutate_pixels"])
        self.assertIn("channel_swap", actual["negative_tests"])
        self.assertIn("compiler_eliminated_unused_input", actual["negative_tests"])
        self.assertIn("wrong_mask", actual["negative_tests"])
        self.assertIn("wrong_stride", actual["negative_tests"])


if __name__ == "__main__":
    unittest.main()