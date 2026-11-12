"""Root-table export compatibility and fail-closed reference regressions."""
import copy
import gc
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_block_semantics import Program, RowExpressionResolver, PreconditionError
from lower_block_semantics import lower
from abi_memory import observe, constant
from report_vmcorpus import recovery_details


def graph(root=2, address="0x300", zero="0x0", one="0x0"):
    return dict(schema="taroo.bitvector.v1", exact=True, root=root, nodes=[
        dict(id=0, width=64, op="input", name="x", args=[]),
        dict(id=1, width=64, op="constant", value="0x1", args=[]),
        dict(id=2, width=64, op="add", args=[0, 1])], inputs=[
        dict(id=0, address=address, opaque=False, known_zero=zero, known_one=one)])

def literal(value, at=10):
    return dict(schema="taroo.bitvector.v1", exact=True, root=at, inputs=[], nodes=[
        dict(id=at, width=64, op="constant", value=hex(value), args=[])])

def ref(index):
    return dict(schema="taroo.bitvector.ref.v1", index=index)

def outcome(value, address="0x200", target=None, guards=()):
    result = dict(exact=True, gaps=[], guards=list(guards), stop="returned" if target is None else "dispatch",
                  memory_trace_complete=True, effects=[dict(address=address, bytes=8, value=value)], memory_accesses=[])
    if target is not None: result["target_block"] = target
    return result

def row(block, outcomes, table=None):
    semantics = dict(complete=True, entry_constants={}, outcomes=outcomes)
    if table is not None:
        semantics.update(schema="taroo.block_semantics.v2", expression_table=table)
    return dict(block=block, semantics=semantics)

def load_program(folder, rows):
    prefix = str(Path(folder) / "recovery")
    metadata = dict(function="fixture", entry_block=0, registers=dict(rcx="0x100", rax="0x200"))
    blocks, instructions = [], []
    for entry in rows:
        outcomes = entry["semantics"]["outcomes"]
        index = len(instructions)
        returned = any(item["stop"] == "returned" for item in outcomes)
        instructions.append(dict(returned=returned))
        successors = sorted({item["target_block"] for item in outcomes if item["stop"] == "dispatch"})
        blocks.append(dict(id=entry["block"], successors=successors, instructions=[index]))
    cfg = dict(exploration_complete=True, unresolved=[], entry_block=0, blocks=blocks, instructions=instructions)
    Path(prefix + ".blocks.meta.json").write_text(json.dumps(metadata))
    Path(prefix + ".cfg.json").write_text(json.dumps(cfg))
    Path(prefix + ".blocks.jsonl").write_text("".join(json.dumps(entry) + "\n" for entry in rows))
    return Program(prefix)


class SharedExpressionTableTests(unittest.TestCase):
    def test_program_restores_gc_state_on_success_and_malformed_failure(self):
        caller_enabled = gc.isenabled()
        original_load = Program._load
        loading_states = []
        def inspect_load(program, prefix):
            loading_states.append(gc.isenabled())
            return original_load(program, prefix)
        try:
            for enabled in (True, False):
                with self.subTest(caller_gc_enabled=enabled), tempfile.TemporaryDirectory() as folder:
                    if enabled: gc.enable()
                    else: gc.disable()
                    with patch.object(Program, "_load", autospec=True, side_effect=inspect_load):
                        program = load_program(folder, [row(0, [outcome(ref(0))], [literal(7)])])
                        self.assertEqual(gc.isenabled(), enabled)
                        self.assertEqual(program.run(0), 7)
                        self.assertEqual(gc.isenabled(), enabled)
                        Path(folder, "recovery.blocks.jsonl").write_text("{")
                        with self.assertRaises(json.JSONDecodeError):
                            Program(str(Path(folder, "recovery")))
                        self.assertEqual(gc.isenabled(), enabled)
            self.assertEqual(loading_states, [False] * 4)
        finally:
            if caller_enabled: gc.enable()
            else: gc.disable()

    def test_legacy_and_table_evaluation_and_both_lowerings_match(self):
        legacy = [row(0, [outcome(graph(), "0x300", 1)]), row(1, [outcome(graph())])]
        shared = [row(0, [outcome(ref(0), "0x300", 1)], [graph()]), row(1, [outcome(ref(0))], [graph()])]
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            old, new = load_program(a, legacy), load_program(b, shared)
            for seed in (0, 1, 127, 255):
                memory = {0x300: seed}
                self.assertEqual(old.run(9, initial_memory=memory), seed + 2)
                self.assertEqual(new.run(9, initial_memory=memory), seed + 2)
            for projection in (False, True):
                self.assertEqual(lower(old, "scalars", project=projection)[0], lower(new, "scalars", project=projection)[0])

    def test_cache_holds_only_row_local_immutable_expressions_not_values(self):
        data = dict(schema="taroo.block_semantics.v2", expression_table=[graph()])
        resolver = RowExpressionResolver(data)
        value = resolver.resolve(ref(0))
        self.assertIs(value, resolver.resolve(ref(0)))
        self.assertEqual(value.evaluate({0x300: 7}), 8)
        self.assertEqual(value.evaluate({0x300: 23}), 24)
        data["expression_table"][0]["nodes"][1]["value"] = "0x9"
        data["expression_table"][0]["nodes"][2]["args"] = [1, 1]
        data["expression_table"][0]["inputs"][0]["address"] = "0x301"
        data["expression_table"][0]["inputs"][0]["known_zero"] = "0xffff"
        self.assertEqual(value.evaluate({0x300: 7}), 8)
        other = RowExpressionResolver(dict(schema="taroo.block_semantics.v2", expression_table=[graph(address="0x301")]))
        self.assertIsNot(value, other.resolve(ref(0)))
        self.assertEqual(other.resolve(ref(0)).evaluate({0x300: 7, 0x301: 15}), 16)

    def test_private_program_rows_need_no_deepcopy_and_remain_isolated(self):
        legacy = [row(0, [outcome(graph(), "0x300", 1)]), row(1, [outcome(graph())])]
        shared = [row(0, [outcome(ref(0), "0x300", 1)], [graph()]), row(1, [outcome(ref(0))], [graph()])]
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            old = load_program(a, legacy)
            with patch("check_block_semantics.copy.deepcopy", side_effect=AssertionError("private row copied")):
                new = load_program(b, shared)
            # Neither the caller's original records nor later file changes own
            # Program's privately decoded nodes, operands or input preconditions.
            shared[0]["semantics"]["expression_table"][0]["nodes"][1]["value"] = "0xff"
            shared[0]["semantics"]["expression_table"][0]["inputs"][0]["known_zero"] = "0xffff"
            Path(b, "recovery.blocks.jsonl").write_text("malformed replacement")
            for seed in (0, 7, 127, 255):
                self.assertEqual(new.run(9, initial_memory={0x300: seed}), old.run(9, initial_memory={0x300: seed}))
            for observation in ("return", "contracts"):
                self.assertEqual(lower(old, "scalars", observation=observation, max_steps=2),
                                 lower(new, "scalars", observation=observation, max_steps=2))

    def test_owned_graph_records_are_reused_without_evaluation_mutation(self):
        data = dict(schema="taroo.block_semantics.v2", expression_table=[graph()])
        before = copy.deepcopy(data)
        resolver = RowExpressionResolver(data, copy_graphs=False)
        value = resolver.resolve(ref(0))
        self.assertIs(value.nodes[1], data["expression_table"][0]["nodes"][1])
        self.assertIs(value.inputs[0], data["expression_table"][0]["inputs"][0])
        for number in (0, 7, 255):
            self.assertEqual(value.evaluate({0x300: number}), number + 1)
        self.assertEqual(data, before)
        self.assertIs(value, resolver.resolve(ref(0)))

    def test_unrelated_root_input_facts_do_not_bleed(self):
        even, odd = graph(root=0, zero="0x1"), graph(root=0, one="0x1")
        records = [row(0, [outcome(ref(2), guards=[ref(0)]), outcome(ref(3), guards=[ref(1)])],
                       [even, odd, literal(100), literal(200, 11)])]
        with tempfile.TemporaryDirectory() as folder:
            program = load_program(folder, records)
            self.assertEqual(program.run(0, initial_memory={0x300: 2}), 100)
            self.assertEqual(program.run(0, initial_memory={0x300: 3}), 200)
        # Self-contained input metadata outside the root's reachable cone
        # must not become a constraint of this constant root.
        unrelated = graph(root=1, one="0x1")
        expression = RowExpressionResolver(dict(schema="taroo.block_semantics.v2", expression_table=[unrelated])).resolve(ref(0))
        self.assertEqual(expression.inputs, {})
        self.assertEqual(expression.evaluate({0x300: 0}), 1)

    def test_shared_ids_with_conflicting_definitions_or_facts_fail_closed(self):
        for conflict in (literal(7, 0), graph(root=0, one="0x1")):
            records = [row(0, [outcome(ref(1), guards=[ref(0)])], [graph(root=0), conflict])]
            with self.subTest(conflict=conflict), tempfile.TemporaryDirectory() as folder:
                with self.assertRaisesRegex(ValueError, "conflicting outcome"):
                    load_program(folder, records)

    def test_malformed_reference_schema_type_bounds_and_graphs_fail_closed(self):
        valid = dict(schema="taroo.block_semantics.v2", expression_table=[graph()])
        for value in (ref(True), ref(False), ref(-1), ref(1), ref(0.0), ref("0"),
                      dict(schema="taroo.bitvector.ref.v1"), dict(schema="taroo.bitvector.ref.v1", index=0, root=0),
                      dict(schema="unknown", index=0)):
            with self.subTest(value=value), self.assertRaises(ValueError): RowExpressionResolver(valid).resolve(value)
        for semantics in (dict(schema="unknown"), dict(schema="taroo.block_semantics.v2"),
                          dict(schema="taroo.block_semantics.v2", expression_table={}),
                          dict(schema="taroo.block_semantics.v2", expression_table=[ref(0)])):
            with self.subTest(semantics=semantics), self.assertRaises(ValueError): RowExpressionResolver(semantics)
        self.assertIsNone(RowExpressionResolver(valid).resolve(None))
        with self.assertRaisesRegex(ValueError, "requires root references"):
            RowExpressionResolver(valid).resolve(graph())
        wide = literal(1); wide["nodes"][0]["width"] = 1024
        self.assertEqual(RowExpressionResolver(dict(schema="taroo.block_semantics.v2", expression_table=[wide])).resolve(ref(0)).evaluate({}), 1)
        with self.assertRaises(ValueError): RowExpressionResolver({}).resolve(ref(0))
        missing = graph(); missing["nodes"].pop()
        cycle = graph(); cycle["nodes"][2]["args"] = [2, 1]
        conflict = graph(); conflict["nodes"].append(dict(id=1, width=64, op="constant", value="0x9", args=[]))
        missing_input = graph(); missing_input["inputs"] = []
        for malformed in (missing, cycle, conflict, missing_input):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                RowExpressionResolver(dict(schema="taroo.block_semantics.v2", expression_table=[malformed])).resolve(ref(0))

    def test_abi_ordered_observer_matches_legacy_and_ref_barrier(self):
        names = ["rax", "rcx", "rsp", "rip", "df", "rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15", "fpcw", "mxcsr", "rflags_control"] + [f"zmm{i}" for i in range(6, 16)]
        regs = {name: 0x10000 + i * 16 for i, name in enumerate(names)}
        initial = {}
        for at, value in ((regs["rsp"], 0x20000), (0x20000, 0x30000), (regs["rflags_control"], 0)):
            initial.update({at + i: (value >> (8 * i)) & 255 for i in range(8)})
        program = SimpleNamespace(metadata=dict(function="fixture", entry_block=0, ordered_memory_accesses=True,
            state_base="0x10000", state_bytes=0x1000, registers={name: hex(at) for name, at in regs.items()},
            register_storage=[dict(name=name, address=hex(at), bytes=16 if name.startswith("zmm") else 8) for name, at in regs.items()],
            image_segments=[dict(address="0x40000", bytes=0x1000, permissions="rw-", name=".data")],
            symbolic_memory=[dict(address="0x40008", bytes=8)]),
            blocks={0: [(initial, [(None, "returned", [], [(regs["rsp"], 8, constant(0x20008))])])]})
        barrier = graph(root=0, address="0x40008")
        event = dict(kind="read", address="0x40008", bytes=8, value=barrier)
        result = dict(stop="returned", next="0x30000", memory_trace_complete=True, memory_accesses=[event], effects=[dict(address=hex(regs["rsp"]), bytes=8)])
        legacy = [dict(block=0, semantics=dict(outcomes=[result]))]
        shared = copy.deepcopy(legacy)
        shared[0]["semantics"].update(schema="taroo.block_semantics.v2", expression_table=[barrier])
        shared[0]["semantics"]["outcomes"][0]["memory_accesses"][0]["value"] = ref(0)
        old, old_certificate = observe(program, legacy, 0x1f000, 0x40008)
        new, new_certificate = observe(program, shared, 0x1f000, 0x40008)
        self.assertEqual(old_certificate, new_certificate)
        self.assertEqual(lower(old, "scalars", observation="contracts", max_steps=3)[0], lower(new, "scalars", observation="contracts", max_steps=3)[0])
        shared[0]["semantics"]["outcomes"][0]["memory_accesses"][0]["value"] = ref(True)
        with self.assertRaises(ValueError): observe(program, shared, 0x1f000, 0x40008)

    def test_program_rejects_malformed_unused_ordered_event_references(self):
        for value in (ref(1), ref(True), graph(), None):
            result = outcome(ref(0))
            result["memory_accesses"] = [dict(kind="read", address="0x300", bytes=8, value=value)]
            with self.subTest(value=value), tempfile.TemporaryDirectory() as folder:
                with self.assertRaises(ValueError): load_program(folder, [row(0, [result], [literal(7)])])

    def test_coverage_report_dereferences_opaque_diagnostics_without_execution(self):
        opaque = literal(7); opaque["exact"] = False
        result = outcome(ref(0))
        result["effects"] += [dict(address="0x208", bytes=8, value=ref(1)), dict(address="0x210", bytes=8, value=None)]
        records = row(0, [result], [opaque, literal(9)])
        with tempfile.TemporaryDirectory() as folder:
            prefix = Path(folder) / "recovery"
            Path(str(prefix) + ".blocks.jsonl").write_text(json.dumps(records) + "\n")
            report = recovery_details(dict(status="semantics_incomplete", reason="other_incomplete",
                stages=dict(recovery=dict(log=str(prefix) + ".log", cutoff=None))))
            self.assertEqual(report["opaque_effects"], 2)
            self.assertEqual(report["reason"], "opaque_value_expressions")


if __name__ == "__main__": unittest.main()
