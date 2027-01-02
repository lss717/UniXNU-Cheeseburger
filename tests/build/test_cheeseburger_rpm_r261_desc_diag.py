from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/cheeseburger_rpm_r261_desc_diag.py"
SPEC = importlib.util.spec_from_file_location("rpm_r261_desc_diag_test_module", SCRIPT)
diag = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = diag
SPEC.loader.exec_module(diag)

CORE = ROOT / "tests/macos/cheeseburger_rpm_r261_desc_diag_core.cpp"
HEADER = ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmApDescDiag.h"
NATIVE = ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp"
NONCE = "1b0fb237022f1fd7"


def mask_for(first, second):
    mask = 0
    if second["tx_write"] != first["tx_write"]:
        mask |= 1
    if second["rx_read"] != first["rx_read"]:
        mask |= 2
    if second["tx_read"] != first["tx_read"]:
        mask |= 4
    if second["rx_write"] != first["rx_write"]:
        mask |= 8
    if second["local_ops"] != first["local_ops"]:
        mask |= 16
    return mask


def class_for(mask):
    ap = bool(mask & 3)
    peer = bool(mask & 12)
    ops = bool(mask & 16)
    if not ap and not peer and not ops:
        return 1
    if not ap and not peer:
        return 7
    if not ap:
        return 2
    if ops:
        return 5 if peer else 3
    return 6 if peer else 4


def default_sample(phase, nonce=NONCE, local_ops=0, tx_read=0, tx_write=0,
                   rx_read=0, rx_write=0, tx_read2=None, tx_write2=None,
                   rx_read2=None, rx_write2=None, ok=1, access=1, map_ok=1,
                   toc=0, txv=1, rxv=1, txs=1, rxs=1):
    tx_read2 = tx_read if tx_read2 is None else tx_read2
    tx_write2 = tx_write if tx_write2 is None else tx_write2
    rx_read2 = rx_read if rx_read2 is None else rx_read2
    rx_write2 = rx_write if rx_write2 is None else rx_write2
    return {
        "phase": phase, "nonce": nonce, "ok": ok, "toc": toc,
        "txoff": 0x200, "txb": 0x6f8, "rxoff": 0x900, "rxb": 0x6f8,
        "access": access, "map_ok": map_ok,
        "txv": txv, "rxv": rxv, "txs": txs, "rxs": rxs,
        "local": local_ops, "local_ops": local_ops,
        "tx_read": tx_read, "tx_write": tx_write,
        "rx_read": rx_read, "rx_write": rx_write,
        "tx": (tx_read, tx_write, tx_read2, tx_write2),
        "rx": (rx_read, rx_write, rx_read2, rx_write2),
    }


def render_sample(s, tag="CB-RAD"):
    tx = "/".join(f"{v & 0xffffffff:x}" for v in s["tx"])
    rx = "/".join(f"{v & 0xffffffff:x}" for v in s["rx"])
    return (
        f"{tag} s={s['phase']} tag=261 n={s['nonce']} ok={s['ok']} "
        f"t={s['toc']:x} o={s['txoff']:x}/{s['txb']:x}/{s['rxoff']:x}/{s['rxb']:x} "
        f"a={s['access']} m={s['map_ok']} txv={s['txv']} rxv={s['rxv']} "
        f"txs={s['txs']} rxs={s['rxs']} local={s['local']} reads=8 tx={tx} rx={rx}"
    )


def render_log(first, second, *, nonce=NONCE, include_diff=True, include_second=True):
    lines = [
        f"t=1 CB-REBS status present=1 decoded=1 nonce={nonce}",
        "t=2 " + render_sample(first),
    ]
    if include_second:
        lines.append("t=3 " + render_sample(second))
    if include_diff:
        mask = mask_for(first, second)
        cls = class_for(mask)
        lines.append(
            f"t=4 CB-RAD d=prelocal tag=261 n={second['nonce']} ok={int(first['ok'] and second['ok'])} "
            f"cls={cls} mask={mask:x} ap={int(bool(mask & 3))} "
            f"peer={int(bool(mask & 12))} local={first['local']}/{second['local']}"
        )
    return "\n".join(lines) + "\n"


def render_log3(postebs, first, prelocal):
    lines = [
        f"t=1 CB-REBS status present=1 decoded=1 nonce={prelocal['nonce']}",
        "t=2 " + render_sample(postebs),
        "t=3 " + render_sample(first),
    ]
    m1 = mask_for(postebs, first)
    c1 = class_for(m1)
    lines.append(
        f"t=4 CB-RAD d=first tag=261 n={first['nonce']} ok={int(postebs['ok'] and first['ok'])} "
        f"cls={c1} mask={m1:x} ap={int(bool(m1 & 3))} "
        f"peer={int(bool(m1 & 12))} local={postebs['local']}/{first['local']}"
    )
    lines.append("t=5 " + render_sample(prelocal))
    m2 = mask_for(first, prelocal)
    c2 = class_for(m2)
    lines.append(
        f"t=6 CB-RAD d=prelocal tag=261 n={prelocal['nonce']} ok={int(first['ok'] and prelocal['ok'])} "
        f"cls={c2} mask={m2:x} ap={int(bool(m2 & 3))} "
        f"peer={int(bool(m2 & 12))} local={first['local']}/{prelocal['local']}"
    )
    return "\n".join(lines) + "\n"


class R261HostParserTests(unittest.TestCase):
    def test_stable_and_peer_only(self):
        first = default_sample("first")
        stable = default_sample("prelocal")
        r = diag.parse_log_text(render_log(first, stable))
        self.assertTrue(r["diagnosis_complete"], r)
        self.assertEqual(r["outcome"], "stable")
        self.assertTrue(r["samples"]["first"]["valid"])
        self.assertTrue(r["samples"]["prelocal"]["valid"])

        peer = default_sample("prelocal", tx_read=0x20, rx_write=0x28)
        r = diag.parse_log_text(render_log(first, peer))
        self.assertTrue(r["diagnosis_complete"], r)
        self.assertEqual(r["outcome"], "peer-only")
        self.assertEqual(r["diff"]["device_mask"], 0xC)

    def test_local_owned_change_with_and_without_local_ops(self):
        first = default_sample("first", local_ops=0)
        local_ops = default_sample("prelocal", local_ops=1, tx_write=0x10)
        r = diag.parse_log_text(render_log(first, local_ops))
        self.assertTrue(r["diagnosis_complete"], r)
        self.assertEqual(r["outcome"], "ap-owned-with-local-ops")
        self.assertFalse(r["xnu_ring_write_attribution_proven"])

        no_ops = default_sample("prelocal", local_ops=0, rx_read=0x18)
        r = diag.parse_log_text(render_log(first, no_ops))
        self.assertTrue(r["diagnosis_complete"], r)
        self.assertEqual(r["outcome"], "ap-owned-without-local-ops")
        self.assertFalse(r["change_attributable_to_tz"])

    def test_invalid_unstable_missing_and_wrong_nonce_are_not_complete(self):
        first = default_sample("first")
        second = default_sample("prelocal")
        bad_unstable = default_sample(
            "prelocal", tx_write=0x10, tx_write2=0x18, txs=1)
        bad_nonce = default_sample("prelocal", nonce="1111111111111111")
        bad_oob = default_sample("prelocal", tx_read=0x6f8)
        cases = [
            render_log(first, bad_unstable),
            render_log(first, bad_nonce),
            render_log(first, bad_oob),
            render_log(first, second, nonce="1111111111111111"),
            render_log(first, second, include_second=False),
            render_log(first, second, include_diff=False),
            render_log(first, second, include_second=False, include_diff=False),
        ]
        for i, text in enumerate(cases):
            with self.subTest(i=i):
                r = diag.parse_log_text(text)
                self.assertFalse(r["diagnosis_complete"], r)
                self.assertFalse(r["r3_authorized"])

    def test_postebs_three_sample_compare_and_backward_compatibility(self):
        postebs = default_sample("postebs")
        first = default_sample("first")
        prelocal = default_sample("prelocal")
        r = diag.parse_log_text(render_log3(postebs, first, prelocal))
        self.assertTrue(r["diagnosis_complete"], r)
        self.assertEqual(r["outcome"], "stable")
        self.assertTrue(r["stationary_proves_exclusivity"] is False)
        self.assertEqual(set(r["comparisons"]), {
            "postebs_to_first", "first_to_prelocal", "postebs_to_prelocal"
        })
        self.assertTrue(all(v["mask"] == 0 for v in r["comparisons"].values()))

        changed = default_sample("first", tx_write=0x18)
        r = diag.parse_log_text(render_log3(postebs, changed, prelocal))
        self.assertTrue(r["diagnosis_complete"], r)
        self.assertEqual(r["outcome"], "changed")
        self.assertEqual(r["comparisons"]["postebs_to_first"]["class"], 4)
        self.assertEqual(r["comparisons"]["first_to_prelocal"]["class"], 4)
        self.assertEqual(r["comparisons"]["postebs_to_prelocal"]["mask"], 0)

        bad = default_sample("first")
        lines = render_log3(postebs, bad, prelocal).splitlines()
        lines = [line for line in lines if "CB-RAD d=first " not in line]
        r = diag.parse_log_text("\n".join(lines) + "\n")
        self.assertFalse(r["diagnosis_complete"], r)

    def test_skip_and_malformed_lines_are_not_complete(self):
        first = default_sample("first")
        second = default_sample("prelocal")
        skip = (
            f"CB-REBS status present=1 decoded=1 nonce={NONCE}\n"
            f"CB-RAD skip=1 tag=261 s=first n={NONCE} gate=conflict reads=0 writes=0\n"
        )
        r = diag.parse_log_text(skip)
        self.assertEqual(r["outcome"], "skipped")
        self.assertFalse(r["diagnosis_complete"])
        r = diag.parse_log_text(render_log(first, second) + "CB-RAD broken\n")
        self.assertEqual(r["outcome"], "invalid")
        self.assertFalse(r["diagnosis_complete"])


class R261SourceAndHostCoreTests(unittest.TestCase):
    def test_native_readonly_boundary_and_phase_wiring(self):
        native = NATIVE.read_text(encoding="utf-8")
        self.assertIn('#include "CheeseburgerRpmApDescDiag.h"', native)
        self.assertIn('w1RpmDescDiagPhase("postebs"', native)
        self.assertIn('w1RpmDescDiagPhase("first"', native)
        self.assertIn('w1RpmDescDiagPhase("prelocal"', native)
        self.assertIn('PE_parse_boot_argn("cb-rpm-desc"', native)
        self.assertIn("w1RpmDescRead32", native)
        self.assertIn("w1RpmReadOnlyMap", native)
        self.assertIn("kIOMapReadOnly", native)
        self.assertIn("w1RpmLocalRingWriteOps", native)
        self.assertIn("__atomic_add_fetch(&w1RpmLocalRingWriteOps", native)
        self.assertIn("rpmDiagArgPresent", native)
        start = native.index("static void w1RpmDescDiagPhase")
        end = native.index("\nstatic unsigned w1RpmTxAppend", start)
        body = native[start:end]
        for forbidden in ("writeMmio(", "w1RpmLeaseWrite(", "w1RpmNotifyIrq(",
                          "appendTxFrame(", "commitRxTail(", "w1RpmSendFrame("):
            self.assertNotIn(forbidden, body)
        self.assertIn("w1RpmReadToc", body)
        self.assertIn("w1RpmReadApDescSample", body)

    @unittest.skipUnless(shutil.which("clang++") or shutil.which("xcrun"),
                         "no host C++ compiler available")
    def test_real_cpp_header_desc_core(self):
        compiler = "clang++" if shutil.which("clang++") else "xcrun"
        with tempfile.TemporaryDirectory(prefix="r261-desc-") as td:
            exe = Path(td) / "r261-desc-core"
            cmd = [compiler]
            if compiler == "xcrun":
                cmd += ["clang++"]
            cmd += [
                "-std=c++17", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-I", str(ROOT / "drivers/CheeseburgerInput"),
                str(CORE), "-o", str(exe),
            ]
            cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            rp = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(rp.returncode, 0, rp.stdout + rp.stderr)
            self.assertIn("PASS: R2.61 AP descriptor diagnostic host verification",
                          rp.stdout)


if __name__ == "__main__":
    unittest.main()
