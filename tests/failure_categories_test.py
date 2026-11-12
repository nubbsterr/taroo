"""Keep missing runtime/environment models distinct from guest faults."""
import sys
from pathlib import Path
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from sweep_vmcorpus import failure_category


class FailureCategoryTests(unittest.TestCase):
    def test_environment_model_in_current_and_legacy_diagnostics(self):
        for detail in ("unsupported environment model required: __taroo_environment at 0x1234",
                       "fault __taroo_environment", "environment model required"):
            self.assertEqual(failure_category([detail]), "environment_model")

    def test_opaque_intrinsics_are_not_architectural_faults(self):
        for detail in ("fault __taroo_opaque", "unsupported __taroo_op.cpuid.64",
                       "intrinsic model required: __taroo_op.example"):
            self.assertEqual(failure_category([detail]), "unmodeled_intrinsic")

    def test_genuine_faults_external_calls_and_budgets_retain_categories(self):
        for detail, expected in (("fault __taroo_fault", "fault_or_fault_model"),
                                 ("import VCRUNTIME140.dll!memset", "external_call"),
                                 ("block path budget exhausted", "analysis_budget"),
                                 ("symbolic evaluation: arena is full (1048576 nodes)", "analysis_budget"),
                                 ("symbolic arena during state widening: arena is full (1048576 nodes)", "analysis_budget"),
                                 ("a guest address the path does not determine", "symbolic_address"),
                                 ("runtime helper model required: __taroo_stop", "runtime_model")):
            self.assertEqual(failure_category([detail]), expected)


if __name__ == "__main__":
    unittest.main()
