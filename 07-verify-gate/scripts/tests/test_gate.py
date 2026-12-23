"""Tests for verify_gate itself. Each test builds a throwaway project in tmp."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify_gate as vg

PY = sys.executable
# Some hosts block unprivileged namespaces. CI sets REQUIRE_NETNS so the test must run there.
CAN_ISOLATE = bool(os.environ.get("REQUIRE_NETNS") or vg._offline_wrapper()[0])


def check(id, kind, code, **kw):
    """A check that runs a tiny inline Python program."""
    return {"id": id, "kind": kind, "cmd": [PY, "-c", code], **kw}


def full_checks(**overrides):
    base = [
        check("h", "happy", "print('ok')", covers=["a"]),
        check("e", "empty", "import sys;sys.exit(2)", expect_exit=2),
        check("o", "offline", "print('ok')"),
        check("b", "break", "import sys;sys.exit(2)", expect_exit=2),
    ]
    return base


class GateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_spec(self, spec, claims=None):
        path = self.dir / "verify.json"
        path.write_text(json.dumps(spec))
        return vg.execute(path, claims)

    # --- happy path -------------------------------------------------------
    def test_all_categories_present_passes(self):
        manifest, _ = self.run_spec({"checks": full_checks()})
        self.assertTrue(manifest["gate_passed"], manifest["gate_problems"])

    # --- structural rules -------------------------------------------------
    def test_missing_category_without_skip_fails(self):
        checks = [c for c in full_checks() if c["kind"] != "offline"]
        manifest, _ = self.run_spec({"checks": checks})
        self.assertFalse(manifest["gate_passed"])
        self.assertTrue(any("'offline'" in p for p in manifest["gate_problems"]))

    def test_declared_skip_is_allowed_but_reported(self):
        checks = [c for c in full_checks() if c["kind"] != "offline"]
        manifest, _ = self.run_spec({"checks": checks, "skip": {"offline": "pure function, no I/O at all"}})
        self.assertTrue(manifest["gate_passed"])
        self.assertIn("offline", manifest["skips"])

    def test_lazy_skip_reason_rejected(self):
        spec = {"checks": full_checks(), "skip": {"offline": "n/a"}}
        (self.dir / "verify.json").write_text(json.dumps(spec))
        with self.assertRaises(vg.SpecError):
            vg.load_spec(self.dir / "verify.json")

    def test_touched_but_not_exercised_fails(self):
        manifest, _ = self.run_spec({"checks": full_checks(), "touched": ["a", "button:save"]})
        self.assertFalse(manifest["gate_passed"])
        self.assertTrue(any("button:save" in p for p in manifest["gate_problems"]))

    def test_duplicate_ids_rejected(self):
        c = full_checks()
        c.append(dict(c[0]))
        (self.dir / "verify.json").write_text(json.dumps({"checks": c}))
        with self.assertRaises(vg.SpecError):
            vg.load_spec(self.dir / "verify.json")

    # --- individual check behaviour --------------------------------------
    def test_crash_traceback_fails_even_if_exit_expected(self):
        c = full_checks()
        c[1] = check("e", "empty", "raise ValueError('boom')", expect_exit=1)
        manifest, _ = self.run_spec({"checks": c})
        self.assertFalse(manifest["gate_passed"])

    def test_timeout_fails_not_hangs(self):
        c = full_checks()
        c[0] = check("h", "happy", "import time;time.sleep(5)", timeout=1)
        manifest, _ = self.run_spec({"checks": c})
        self.assertIn("timeout", " ".join(manifest["results"][0]["reasons"]))

    def test_missing_command_fails_cleanly(self):
        c = full_checks()
        c[0] = {"id": "h", "kind": "happy", "cmd": ["definitely-not-a-binary-xyz"]}
        manifest, _ = self.run_spec({"checks": c})
        self.assertIn("command not found", " ".join(manifest["results"][0]["reasons"]))

    def test_non_idempotent_command_detected(self):
        counter = self.dir / "n"
        counter.write_text("0")
        code = (f"p=r'{counter}';n=int(open(p).read())+1;open(p,'w').write(str(n));print(n)")
        c = full_checks()
        c[0] = check("h", "happy", code, repeat=2, stable=True)
        manifest, _ = self.run_spec({"checks": c})
        self.assertIn("not idempotent", " ".join(manifest["results"][0]["reasons"]))

    def test_missing_isolation_is_reported_as_weak(self):
        with mock.patch.object(vg.shutil, "which", return_value=None):
            prefix, label = vg._offline_wrapper()
        self.assertEqual(prefix, [])
        self.assertIn("WEAK", label)

    @unittest.skipUnless(CAN_ISOLATE, "this host blocks network namespaces for this user")
    def test_offline_check_really_has_no_network(self):
        code = "import socket;socket.create_connection(('1.1.1.1',80),timeout=2);print('REACHED')"
        c = full_checks()
        c[2] = check("o", "offline", code, expect_exit=1, allow_traceback=True)
        manifest, _ = self.run_spec({"checks": c})
        res = manifest["results"][2]
        self.assertEqual(res["status"], "pass", res["reasons"])  # failed to connect = isolation works
        self.assertIn("namespace", res["isolation"])

    # --- ratchet: deleting tests must fail -------------------------------
    def test_deleting_a_test_trips_the_ratchet(self):
        tests = self.dir / "tests"
        tests.mkdir()
        body = "import unittest\nclass T(unittest.TestCase):\n" + "".join(
            f"    def test_{i}(self): pass\n" for i in range(3)
        )
        (tests / "test_x.py").write_text(body)
        spec = {
            "checks": full_checks(),
            "ratchet": {"tests_cmd": [PY, "-m", "unittest", "discover", "-s", "tests"],
                        "count_regex": r"Ran (\d+) tests?", "baseline_file": ".verify/baseline.json"},
        }
        first, _ = self.run_spec(spec)
        self.assertTrue(first["gate_passed"], first["gate_problems"])
        self.assertEqual(first["test_count"], 3)
        (tests / "test_x.py").write_text(body.replace("    def test_2(self): pass\n", ""))  # "delete" one
        second, _ = self.run_spec(spec)
        self.assertFalse(second["gate_passed"])
        self.assertTrue(any("dropped" in r for res in second["results"] for r in res["reasons"]))

    def test_zero_tests_never_passes(self):
        (self.dir / "tests").mkdir()
        spec = {"checks": full_checks(),
                "ratchet": {"tests_cmd": [PY, "-c", "print('Ran 0 tests')"],
                            "count_regex": r"Ran (\d+) tests?", "baseline_file": ".verify/b.json"}}
        manifest, _ = self.run_spec(spec)
        self.assertFalse(manifest["gate_passed"])

    # --- claims scan ------------------------------------------------------
    def test_should_work_claim_fails_gate(self):
        report = self.dir / "report.md"
        report.write_text("Fixed the bug.\nThis should work now.\n")
        manifest, _ = self.run_spec({"checks": full_checks()}, claims=report)
        self.assertFalse(manifest["gate_passed"])
        self.assertTrue(manifest["claim_hits"])

    def test_clean_report_passes_claims_scan(self):
        report = self.dir / "report.md"
        report.write_text("Ran 7 checks, all passed. Offline check skipped? No.\n")
        manifest, _ = self.run_spec({"checks": full_checks()}, claims=report)
        self.assertTrue(manifest["gate_passed"])

    # --- independent recheck ---------------------------------------------
    def test_recheck_confirms_untouched_evidence(self):
        _, mpath = self.run_spec({"checks": full_checks()})
        self.assertEqual(vg.recheck(mpath), 0)

    def test_recheck_detects_tampered_evidence(self):
        _, mpath = self.run_spec({"checks": full_checks()})
        ev = mpath.parent / "h.txt"
        ev.write_text(ev.read_text() + "\nfaked extra line\n")
        self.assertEqual(vg.recheck(mpath), 1)

    def test_recheck_detects_edited_spec(self):
        _, mpath = self.run_spec({"checks": full_checks()})
        spec = self.dir / "verify.json"
        data = json.loads(spec.read_text())
        data["checks"][0]["cmd"] = [PY, "-c", "print('different')"]
        spec.write_text(json.dumps(data))
        self.assertEqual(vg.recheck(mpath), 1)


if __name__ == "__main__":
    unittest.main()
