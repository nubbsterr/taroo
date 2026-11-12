"""Conservative structural disjointness proofs and their runtime fallbacks."""
import argparse
import ctypes
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from block_lowering_test import DAG, program
from check_block_semantics import Expression, Program
from lower_block_semantics import guard_equalities, lower


def disjoint(first, second):
    intern = {}
    a, b = guard_equalities(first, intern), guard_equalities(second, intern)
    return any(key in b and b[key] != value for key, value in a.items())


class GuardFactsTests(unittest.TestCase):
    serial = 0

    def fixture(self, address=0x100, width=64, zero=0, one=0):
        dag = DAG()
        value = dag.input(address, width, zero, one)
        constant = dag.constant(width, 7)
        eq = dag.node("eq", 1, value, constant)
        ne = dag.node("ne", 1, value, constant)
        other = dag.node("eq", 1, value, dag.constant(width, 9))
        return dag, eq, ne, other

    def test_positive_boolean_conjunction_and_opposite_comparisons(self):
        dag, eq, ne, other = self.fixture()
        conjunction = dag.node("and", 1, eq, other)
        self.assertTrue(disjoint([dag.expression(conjunction)], [dag.expression(ne)]))
        self.assertTrue(disjoint([dag.expression(eq)], [dag.expression(other)]))
        inverted = dag.node("not", 1, eq)
        self.assertTrue(disjoint([dag.expression(eq)], [dag.expression(inverted)]))
        xor = dag.node("xor", 1, dag.constant(1, 1), eq)
        self.assertTrue(disjoint([dag.expression(eq)], [dag.expression(xor)]))

    def test_or_negative_and_and_wide_bitwise_and_remain_indivisible(self):
        dag, eq, ne, other = self.fixture()
        union = dag.node("or", 1, eq, other)
        self.assertFalse(disjoint([dag.expression(union)], [dag.expression(ne)]))
        conjunction = dag.node("and", 1, eq, other)
        negative = dag.node("not", 1, conjunction)
        self.assertFalse(disjoint([dag.expression(negative)], [dag.expression(eq)]))
        wide = dag.node("and", 8, dag.node("zext", 8, eq), dag.node("zext", 8, other))
        self.assertFalse(disjoint([dag.expression(wide)], [dag.expression(ne)]))

    def test_comparisons_nested_inside_operands_are_not_normalized(self):
        dag, eq, ne, other = self.fixture()
        union_eq = dag.node("or", 1, eq, other)
        union_ne = dag.node("or", 1, ne, other)
        inverted = dag.node("not", 1, union_ne)
        # At input 7, both guards hold. Normalizing nested eq/ne values would
        # incorrectly identify these different OR expressions as opposites.
        self.assertFalse(disjoint([dag.expression(union_eq)], [dag.expression(inverted)]))

    def test_full_origin_width_facts_and_operand_definitions_prevent_aliases(self):
        original, eq, _, _ = self.fixture()
        for address, width, zero, one in ((0x300, 64, 0, 0), (0x100, 8, 0, 0),
                                           (0x100, 64, 1, 0), (0x100, 64, 0, 1)):
            with self.subTest(address=address, width=width, zero=zero, one=one):
                other, _, ne, _ = self.fixture(address, width, zero, one)
                self.assertFalse(disjoint([original.expression(eq)], [other.expression(ne)]))
        other, _, ne, _ = self.fixture()
        other.nodes[1]["value"] = "0x8"
        self.assertFalse(disjoint([original.expression(eq)], [other.expression(ne)]))

    def test_raw_ids_are_not_structural_identity(self):
        dag, eq, ne, _ = self.fixture()
        data = dict(schema="taroo.bitvector.v1", exact=True, root=ne + 100,
                    nodes=[dict(n, id=n["id"] + 100, args=[c + 100 for c in n["args"]])
                           for n in dag.nodes],
                    inputs=[dict(i, id=i["id"] + 100) for i in dag.inputs])
        self.assertTrue(disjoint([dag.expression(eq)], [Expression(data)]))

    def compile(self, body):
        GuardFactsTests.serial += 1
        base = OPTIONS.work / str(GuardFactsTests.serial)
        source, library = base.with_suffix(".ll"), base.with_suffix(".dll" if sys.platform == "win32" else ".so")
        source.write_text(body, encoding="utf-8")
        command = [OPTIONS.clang, "-O1", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wno-override-module"]
        command += ["-Wl,/noentry,/export:recovered"] if sys.platform == "win32" else ["-fPIC"]
        subprocess.run(command + [str(source), "-o", str(library)], check=True,
                       capture_output=True, text=True, timeout=30)
        dll = ctypes.CDLL(str(library.resolve()))
        self.libraries = getattr(self, "libraries", []) + [dll]
        function = dll.recovered
        function.argtypes = [ctypes.c_uint64, ctypes.c_void_p]
        function.restype = ctypes.c_uint64
        return function, library

    def assert_traps(self, library, seed):
        code = "import ctypes,sys\n"
        if sys.platform == "win32": code += "ctypes.windll.kernel32.SetErrorMode(0x8003)\n"
        code += ("f=ctypes.CDLL(sys.argv[1]).recovered\n"
                 "f.argtypes=[ctypes.c_uint64,ctypes.c_void_p]\nf.restype=ctypes.c_uint64\n"
                 "buffer=ctypes.create_string_buffer(1024)\nf(int(sys.argv[2]),buffer)\n")
        child = subprocess.run([sys.executable, "-B", "-c", code, str(library.resolve()), str(seed)],
                               capture_output=True, timeout=15)
        self.assertNotEqual(child.returncode, 0, child.stderr)

    def outcomes(self, dag, first, second):
        return program("recovered", {0: [({}, [
            (None, "returned", [dag.expression(first)], [(0x200, 8, dag.expression(dag.constant(64, 11)))]),
            (None, "returned", [dag.expression(second)], [(0x200, 8, dag.expression(dag.constant(64, 22)))])])]})

    def test_overlapping_or_outcomes_still_trap(self):
        dag, eq, ne, other = self.fixture()
        union = dag.node("or", 1, eq, other)
        function, library = self.compile(lower(self.outcomes(dag, union, ne))[0])
        memory = ctypes.create_string_buffer(1024)
        self.assertEqual(function(7, memory), 11)
        self.assertEqual(function(8, memory), 22)
        self.assert_traps(library, 9)

    def test_boolean_conjunction_disjointness_preserves_results(self):
        dag, eq, ne, _ = self.fixture()
        true = dag.node("eq", 1, dag.constant(64, 1), dag.constant(64, 1))
        first = dag.node("and", 1, eq, true)
        second = dag.node("and", 1, ne, true)
        function, _ = self.compile(lower(self.outcomes(dag, first, second))[0])
        memory = ctypes.create_string_buffer(1024)
        for value in range(16): self.assertEqual(function(value, memory), 11 if value == 7 else 22)

    def test_colliding_arena_ids_keep_runtime_ambiguity_checks(self):
        first, eq, _, _ = self.fixture()
        second, _, ne, _ = self.fixture(address=0x300)
        p = program("recovered", {0: [({}, [
            (None, "returned", [first.expression(eq)], [(0x200, 8, first.expression(first.constant(64, 11)))]),
            (None, "returned", [second.expression(ne)], [(0x200, 8, second.expression(second.constant(64, 22)))])])]})
        function, library = self.compile(lower(p)[0])
        self.assertEqual(function(8, ctypes.create_string_buffer(1024)), 22)
        self.assert_traps(library, 7) # external input zero satisfies second guard too

    def test_input_preconditions_remain_runtime_checks(self):
        dag, _, ne, _ = self.fixture(zero=1)
        p = program("recovered", {0: [({}, [
            (None, "returned", [dag.expression(ne)], [(0x200, 8, dag.expression(dag.constant(64, 11)))])])]})
        function, library = self.compile(lower(p)[0])
        self.assertEqual(function(8, ctypes.create_string_buffer(1024)), 11)
        self.assert_traps(library, 9) # true guard, violated known-zero bit

    def sparse_membership(self, dag, value, members=(0, 2, 5)):
        tests = [dag.node("eq", 1, value, dag.constant(64, member)) for member in members]
        root = tests[0]
        for test in tests[1:]: root = dag.node("or", 1, root, test)
        return dag.expression(root)

    def checker(self, fixture):
        checker = Program.__new__(Program)
        checker.metadata, checker.blocks = fixture.metadata, fixture.blocks
        return checker

    def contract(self, fixture, max_steps):
        ir, _ = lower(fixture, observation="contracts", max_steps=max_steps)
        self.assertNotIn("@llvm.assume", ir)
        ir = ir.replace("@recovered(", "@checked(")
        # Widen i1 explicitly, avoiding platform-dependent upper return bits.
        ir += ("\ndefine i64 @recovered(i64 %arg, ptr %initial) {\n"
               " %ok = call i1 @checked(i64 %arg, ptr %initial)\n"
               " %wide = zext i1 %ok to i64\n ret i64 %wide\n}\n")
        return self.compile(ir)[0]

    def test_sparse_entry_membership_rejects_mask_compatible_holes(self):
        dag = DAG()
        value = dag.input(zero=((1 << 64) - 1) ^ 7)
        membership = self.sparse_membership(dag, value)
        # The bounded recovery expression is identical to the original input
        # only under membership, including its default arm for the first value.
        reconstructed = dag.constant(64, 0)
        for member in (2, 5):
            constant = dag.constant(64, member)
            equal = dag.node("eq", 1, value, constant)
            reconstructed = dag.node("select", 64, equal, constant, reconstructed)
        fixture = program("recovered", {0: [({}, [(None, "returned", [membership], [
            (0x200, 8, dag.expression(reconstructed))])])]})
        checker, contract = self.checker(fixture), self.contract(fixture, 1)
        for seed in range(9):
            if seed in (0, 2, 5): self.assertEqual(checker.run(seed), seed)
            else:
                with self.assertRaisesRegex(AssertionError, "no matching semantics"):
                    checker.run(seed)
            self.assertEqual(contract(seed, ctypes.create_string_buffer(1024)), int(seed in (0, 2, 5)))
        for project in (False, True):
            function, library = self.compile(lower(fixture, project=project)[0])
            for seed in (0, 2, 5): self.assertEqual(function(seed, None), seed)
            for seed in (1, 3, 4, 6, 7, 8): self.assert_traps(library, seed)

    def test_entry_membership_keeps_dead_result_input_and_incoming_write_live(self):
        incoming = DAG()
        argument = incoming.input()
        successor = DAG()
        word = successor.input(0x300, zero=((1 << 64) - 1) ^ 7)
        membership = self.sparse_membership(successor, word)
        fixture = program("recovered", {
            0: [({}, [(1, "dispatch", [], [(0x300, 8, incoming.expression(argument))])])],
            1: [({}, [(None, "returned", [membership], [
                (0x200, 8, successor.expression(successor.constant(64, 42)))])])]})
        checker, contract = self.checker(fixture), self.contract(fixture, 2)
        for seed in (0, 2, 5):
            self.assertEqual(checker.run(seed), 42)
            self.assertEqual(contract(seed, ctypes.create_string_buffer(1024)), 1)
        for seed in (1, 3, 7):
            with self.assertRaisesRegex(AssertionError, "no matching semantics at block 1"):
                checker.run(seed)
            self.assertEqual(contract(seed, ctypes.create_string_buffer(1024)), 0)
        # Constant return effects do not permit projection to remove the
        # successor membership predicate or its incoming memory dependency.
        for project in (False, True):
            ir, _ = lower(fixture, project=project)
            function, library = self.compile(ir)
            for seed in (0, 2, 5): self.assertEqual(function(seed, None), 42)
            for seed in (1, 3, 7): self.assert_traps(library, seed)

    def test_cfg_edge_presence_does_not_accept_incompatible_successor_domain(self):
        dag = DAG()
        word = dag.input(0x300, zero=((1 << 64) - 1) ^ 7)
        membership = self.sparse_membership(dag, word)
        fixture = program("recovered", {
            0: [({}, [(1, "dispatch", [], [(0x300, 8, dag.expression(dag.constant(64, 6)))])])],
            1: [({}, [(None, "returned", [membership], [
                (0x200, 8, dag.expression(dag.constant(64, 42)))])])]})
        with self.assertRaisesRegex(AssertionError, "no matching semantics at block 1"):
            self.checker(fixture).run(0)
        contract = self.contract(fixture, 2)
        self.assertEqual(contract(0, ctypes.create_string_buffer(1024)), 0)
        for project in (False, True):
            _, library = self.compile(lower(fixture, project=project)[0])
            self.assert_traps(library, 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--clang", required=True)
    parser.add_argument("--work", type=Path, required=True)
    OPTIONS, rest = parser.parse_known_args()
    OPTIONS.work.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[sys.argv[0]] + rest)
