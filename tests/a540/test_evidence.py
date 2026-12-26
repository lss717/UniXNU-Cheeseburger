import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "tools/a540/evidence"


def load(name):
    return json.loads((EVIDENCE / name).read_text())


class CommittedEvidenceTests(unittest.TestCase):
    def test_air_inventory_index_is_complete_and_contains_no_raw_air(self):
        report = load("20g81-air-inventory-index.json")
        self.assertEqual(188, len(report["modules"]))
        self.assertEqual({"fragment": 124, "kernel": 7, "vertex": 57}, report["stage_counts"])
        self.assertEqual(141, report["inputs"][0]["functions"])
        self.assertEqual(47, report["inputs"][1]["functions"])
        by_key = {(item["library"], item["index"]): item for item in report["modules"]}
        self.assertEqual("upsample_vert_lpf", by_key[("QuartzCore", 2)]["name"])
        self.assertEqual("590d0de59bb7fc64e81e059105517472da7476e81782f6c251aaf4988c5c8030",
                         by_key[("QuartzCore", 2)]["bitcode_sha256"])
        self.assertEqual("upsample_frag_lpf", by_key[("QuartzCore", 17)]["name"])
        self.assertEqual("22de9a7742fb452a892544410a528864e850dc9cd69a39fe9899f825ac4f56d0",
                         by_key[("QuartzCore", 17)]["bitcode_sha256"])
        self.assertTrue(report["qualification"]["air_container"])
        self.assertFalse(report["qualification"]["hardware"])
        self.assertFalse(report["qualification"]["pixels"])
        text = (EVIDENCE / "20g81-air-inventory-index.json").read_text()
        for marker in ("/Users/", "/Volumes/", "/home/", "/tmp/", "BC\xc0\xde"):
            self.assertNotIn(marker, text)

    def test_air_ir3_evidence_qualifies_offline_path_only(self):
        report = load("20g81-air-ir3-report.json")
        q = report["qualification"]
        self.assertTrue(q["air_container"] and q["nir"] and q["ir3"] and q["ir3_stage_link_registers"])
        self.assertFalse(q["hardware"] or q["pixels"])
        self.assertEqual("FD540", report["gen5_control"]["chip_query"]["name"])
        self.assertEqual(540, report["gen5_control"]["chip_query"]["gpu_id"])
        self.assertEqual(5, report["gen5_control"]["chip_query"]["fd_dev_gen"])
        self.assertEqual(88, report["shaders"]["QuartzCore#2"]["nir"]["report"]["nir_instrs"])
        self.assertEqual(27, report["shaders"]["QuartzCore#2"]["ir3"]["disassembly"]["instruction_like_lines"])
        self.assertEqual(211, report["shaders"]["QuartzCore#17"]["nir"]["report"]["nir_instrs"])
        self.assertEqual(70, report["shaders"]["QuartzCore#17"]["ir3"]["disassembly"]["instruction_like_lines"])
        self.assertEqual(192, report["shaders"]["QuartzCore#8"]["nir"]["report"]["nir_instrs"])
        self.assertEqual(54, report["shaders"]["QuartzCore#8"]["ir3"]["disassembly"]["instruction_like_lines"])
        self.assertEqual(36, report["shaders"]["QuartzCore#50"]["nir"]["report"]["nir_instrs"])
        self.assertEqual(25, report["shaders"]["QuartzCore#50"]["ir3"]["disassembly"]["instruction_like_lines"])
        positive = report["stage_link"]["positive"]
        self.assertTrue(positive["strict_inputs_have_vs_output"])
        self.assertEqual(0, positive["missing_vs_outputs"])
        self.assertEqual(3, positive["link"]["cnt"])
        self.assertEqual(8, positive["link"]["max_loc"])
        self.assertEqual([15, 19, 21], [item["regid"] for item in positive["link"]["vars"]])
        self.assertEqual(256, positive["vs"]["binary_bytes"])
        self.assertEqual(640, positive["fs"]["binary_bytes"])
        additional = report["stage_link"]["additional_positive"]
        self.assertEqual(2, len(additional))
        path_rect = additional[0]["result"]
        self.assertTrue(path_rect["strict_inputs_have_vs_output"])
        self.assertEqual(3, path_rect["link"]["cnt"])
        self.assertEqual(3, path_rect["link"]["max_loc"])
        plane = additional[1]["result"]
        self.assertTrue(plane["strict_inputs_have_vs_output"])
        self.assertEqual(0, plane["link"]["cnt"])
        self.assertEqual(0, plane["link"]["max_loc"])
        negative = report["stage_link"]["negative"]
        self.assertFalse(negative["strict_inputs_have_vs_output"])
        self.assertEqual(3, negative["missing_vs_outputs"])

    def test_board_and_firmware_evidence_are_pinned_metadata_only(self):
        board = load("20g81-board-inventory.json")
        self.assertEqual("0x05040001", board["board"]["chip_id"])
        self.assertEqual("0x40000", hex(board["board"]["kgsl"]["mmio"][0]["size"]))
        self.assertEqual("0x5040000", board["board"]["smmu"]["mmio"][0]["base"])
        self.assertEqual("0x95600000", board["board"]["reserved_gpu"]["regions"][0]["base"])
        self.assertTrue(board["board"]["reserved_gpu"]["no_map"])
        self.assertTrue(board["board"]["validation"]["blockers"])
        firmware = load("20g81-firmware-manifest.json")
        self.assertEqual("6ed7a0c53dbbd804e68b7de64faaa5d4f2fb75585b905303cc7b5df1b4a45acd",
                         firmware["input"]["sha256"])
        self.assertEqual(8, len(firmware["files"]))
        self.assertEqual(240051, firmware["vendor_image"]["mapped_new_blocks"])
        self.assertEqual(262144, firmware["vendor_image"]["logical_blocks"])
        self.assertEqual(4096, firmware["vendor_image"]["ext4"]["block_bytes"])


if __name__ == "__main__":
    unittest.main()
