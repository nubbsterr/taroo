"""Fail-closed ABI observation of complete, ordered native-memory traces.

The private stack extent is an explicit recovery precondition, never inferred
from an unmapped address. Windows x64 home space is callee-owned. All accesses
outside that extent, home space, the return slot, and immutable image sections
must be the explicitly identified observable read. No public write is accepted.
"""
import json
from collections import deque
from types import SimpleNamespace

from check_block_semantics import Expression, RowExpressionResolver


class DAG:
    next_id = -1  # Native expression IDs are unsigned; observer arenas cannot alias them.
    def __init__(self):
        self.nodes, self.inputs = [], []

    def node(self, op, width, *args, **extra):
        at = DAG.next_id
        DAG.next_id -= 1
        self.nodes.append(dict(id=at, op=op, width=width, args=list(args), **extra))
        return at

    def constant(self, width, value):
        return self.node("constant", width, value=hex(value & ((1 << width) - 1)))

    def input(self, address, width=64):
        at = self.node("input", width, name=f"abi{len(self.nodes)}")
        self.inputs.append(dict(id=at, address=hex(address), opaque=False,
                                known_zero="0x0", known_one="0x0"))
        return at

    def expression(self, root):
        # Each expression owns its complete arena. Do not mutate after export.
        return Expression(dict(schema="taroo.bitvector.v1", exact=True, root=root,
                               nodes=list(self.nodes), inputs=list(self.inputs)))


def constant(value, width=64):
    dag = DAG()
    return dag.expression(dag.constant(width, value))


def value_at(address, width=64):
    dag = DAG()
    return dag.expression(dag.input(address, width))


def equal(left, right=None, *, value=None, width=64, mask=None):
    dag = DAG()
    a = dag.input(left, width)
    b = dag.constant(width, value) if right is None else dag.input(right, width)
    if mask is not None:
        m = dag.constant(width, mask)
        a, b = dag.node("and", width, a, m), dag.node("and", width, b, m)
    return dag.expression(dag.node("eq", 1, a, b))


def observe(program, records, private_low, barrier):
    meta = program.metadata
    if not meta.get("ordered_memory_accesses"):
        raise ValueError("ordered native memory traces are required")
    registers = {r["name"]: (int(r["address"], 16), r["bytes"]) for r in meta["register_storage"]}
    entry = meta["entry_block"]
    initial = program.blocks[entry][0][0]
    rsp_at = registers["rsp"][0]
    if any(rsp_at + i not in initial for i in range(8)):
        raise ValueError("recovery must specify its entry stack pointer")
    rsp = sum(initial[rsp_at + i] << (8 * i) for i in range(8))
    if any(rsp + i not in initial for i in range(8)):
        raise ValueError("missing return continuation")
    return_address = sum(initial[rsp + i] << (8 * i) for i in range(8))
    if not 0 < private_low < rsp:
        raise ValueError("invalid explicit private-stack precondition")
    state = int(meta["state_base"], 16)
    state_end = state + meta["state_bytes"]
    segments = [(int(s["address"], 16), int(s["address"], 16) + s["bytes"], s["permissions"], s["name"])
                for s in meta["image_segments"]]
    if any(private_low < end and start < rsp + 40 for start, end, _, _ in segments):
        raise ValueError("private stack overlaps image")
    if private_low < state_end and state < rsp + 40:
        raise ValueError("private stack overlaps evaluator state")
    if not any(start <= barrier and barrier + 8 <= end and "w" in permissions
               for start, end, permissions, _ in segments) or barrier % 8:
        raise ValueError("observable global must be an aligned mapped writable i64")
    if meta.get("symbolic_memory") != [{"address": hex(barrier), "bytes": 8}]:
        raise ValueError("observable read must be recovered with arbitrary value")
    counts, footprints, final_writes, trace_facts = {}, set(), set(), {}
    variants = {}
    for record in records:
        resolver = RowExpressionResolver(record["semantics"])
        block = record["block"]
        if any(barrier <= int(at, 16) < barrier + 8 for at in record["semantics"].get("entry_constants", {})):
            raise ValueError("observable global was specialized to entry constants")
        variant = variants.get(block, 0)
        variants[block] = variant + 1
        for index, outcome in enumerate(record["semantics"]["outcomes"]):
            if not outcome.get("memory_trace_complete"):
                raise ValueError("incomplete native memory trace")
            if outcome["stop"] == "returned" and int(outcome["next"], 16) != return_address:
                raise ValueError("native return does not reach the caller continuation")
            count = 0
            facts = set()
            for event in outcome["memory_accesses"]:
                at, size, kind = int(event["address"], 16), event["bytes"], event["kind"]
                if kind not in ("read", "write") or size <= 0 or at + size > 1 << 64:
                    raise ValueError("invalid memory event")
                if state < at + size and at < state_end:
                    raise ValueError("native guest access aliases synthetic register state")
                if private_low <= at and at + size <= rsp:
                    region = "private-stack"
                elif rsp + 8 <= at and at + size <= rsp + 40:
                    region = "callee-owned-home-space"
                elif rsp <= at and at + size <= rsp + 8 and kind == "read":
                    region = "return-address"
                elif at == barrier and size == 8 and kind == "read":
                    region = "observable-read"
                    count += 1
                elif kind == "read" and any(start <= at and at + size <= end and "r" in perm and "w" not in perm
                                             for start, end, perm, _ in segments):
                    region = "immutable-image"
                else:
                    raise ValueError(f"unmatched caller-visible access: {kind} {hex(at)} +{size}")
                footprints.add((kind, at, size, region))
                expr = resolver.resolve(event["value"])
                if expr is None: raise ValueError("missing memory event expression")
                if region == "observable-read":
                    root = expr.nodes[expr.root]
                    info = expr.inputs.get(expr.root, {})
                    if (root["op"] != "input" or root["width"] != 64 or info.get("address") != hex(barrier)
                            or info.get("opaque", True) or int(info.get("known_zero", "1"), 16)
                            or int(info.get("known_one", "1"), 16)):
                        raise ValueError("observable read value is not an arbitrary global input")
                for node, info in expr.inputs.items():
                    if info.get("opaque"):
                        raise ValueError("opaque trace input")
                    width = expr.nodes[node]["width"]
                    zero, one = int(info["known_zero"], 16), int(info["known_one"], 16)
                    if zero or one:
                        facts.add((int(info["address"], 16), width, zero, one))
            counts[(block, variant, index)] = count
            trace_facts[(block, variant, index)] = facts
            for effect in outcome["effects"]:
                final_writes.update(range(int(effect["address"], 16), int(effect["address"], 16) + effect["bytes"]))
    # Count over ALL syntactic paths, including infeasible alternatives. A
    # saturating two means a repeated read can never wrap back to one.
    work, seen, returns = deque([(entry, 0)]), set(), set()
    while work:
        block, before = work.popleft()
        if (block, before) in seen:
            continue
        seen.add((block, before))
        for variant, (_, outcomes) in enumerate(program.blocks[block]):
            for index, (target, stop, _, _) in enumerate(outcomes):
                after = min(2, before + counts[(block, variant, index)])
                if after == 2:
                    raise ValueError("a CFG path repeats the observable read")
                if stop == "returned":
                    returns.add(after)
                else:
                    work.append((target, after))
    if returns != {1}:
        raise ValueError("every returning CFG path must read the barrier exactly once")
    preserved = [(name, registers[name][0], 8, None) for name in ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15")]
    preserved += [(f"xmm{i}", registers[f"zmm{i}"][0], 16, None) for i in range(6, 16)]
    preserved += [("fpcw", *registers["fpcw"], None), ("mxcsr-control", *registers["mxcsr"], 0xffc0)]
    # Other architectural control state has no ABI permission to change.
    for name, (at, size) in registers.items():
        if name.startswith(("cr", "dr")) or name in ("rflags_control", "es", "cs", "ss", "ds", "fs", "gs", "ldtr", "tr", "fs_base", "gs_base", "kernel_gs_base", "ssp", "shstk_enabled"):
            # RF is a transient instruction-restart flag, cleared by ordinary
            # instruction execution/POPFQ. Check its required zero result
            # separately instead of requiring an arbitrary entry RF to survive.
            preserved.append((name, at, size, ((1 << 64) - 1) ^ (1 << 16) if name == "rflags_control" else None))
    all_addresses = set(final_writes) | set(initial)
    for variants_in_block in program.blocks.values():
        for constants, outcomes in variants_in_block:
            all_addresses.update(constants)
            for _, _, guards, effects in outcomes:
                for expr in guards + [e for _, _, e in effects]:
                    for node, info in expr.inputs.items():
                        at = int(info["address"], 16)
                        all_addresses.update(range(at, at + (expr.nodes[node]["width"] + 7) // 8))
    for facts in trace_facts.values():
        for at, width, _, _ in facts:
            all_addresses.update(range(at, at + (width + 7) // 8))
    ghost = (max(max(all_addresses), state_end) + 15) & ~7
    original_entry, terminal = max(program.blocks) + 1, max(program.blocks) + 2
    snapshots, checks, saved = [], [], []
    new_initial = dict(initial)
    for name, at, size, mask in preserved:
        if not set(range(at, at + size)) & final_writes:
            saved.append(dict(register=name, method="no recovered writes", address=hex(at), bytes=size))
            continue
        for offset in range(0, size, 8):
            width = min(8, size - offset) * 8
            snapshots.append((ghost, width // 8, value_at(at + offset, width)))
            checks.append(equal(at + offset, ghost, width=width, mask=mask))
            for byte in range(8): new_initial[ghost + byte] = 0
            ghost += 8
        saved.append(dict(register=name, method="SMT final equals entry", address=hex(at), bytes=size, mask=mask))
    checks.append(equal(rsp_at, value=rsp + 8))
    # The fixed return continuation is part of the recovered entry contract.
    # RIP is not an archsem register: native control flow is the outcome's
    # `next`, checked above, rather than taroo's unused PC storage slot.
    checks.append(equal(registers["df"][0], value=0, width=8))
    checks.append(equal(registers["rflags_control"][0], value=0, mask=1 << 16))
    # Windows ABI callers enter with DF clear.
    new_initial[registers["df"][0]] = 0
    blocks = {}
    for block, entries in program.blocks.items():
        blocks[block] = []
        for variant, (constants, outcomes) in enumerate(entries):
            instrumented = []
            for index, (target, stop, guards, effects) in enumerate(outcomes):
                extra = []
                for at, width, zero, one in sorted(trace_facts[(block, variant, index)]):
                    extra.append(equal(at, value=one, width=width, mask=zero | one))
                instrumented.append((terminal if stop == "returned" else target, "dispatch", guards + extra, effects))
            blocks[block].append((constants, instrumented))
    blocks[original_entry] = [(new_initial, [(entry, "dispatch", [], snapshots)])]
    blocks[terminal] = [({}, [(None, "returned", checks, [])])]
    metadata = dict(meta, entry_block=original_entry)
    certificate = dict(schema="taroo.abi_memory_observation.v1", function=meta["function"],
        contract="Windows x64, normal return under explicit recovered entry and mapped-memory preconditions",
        private_stack=dict(start=hex(private_low), end=hex(rsp), precondition="valid private nonescaping stack bytes, disjoint from all caller-owned live objects"),
        home_space=dict(start=hex(rsp + 8), end=hex(rsp + 40), ownership="callee-owned Windows x64 argument home space"),
        observable_read=dict(address=hex(barrier), bytes=8, count_on_every_returning_path=1, value="arbitrary i64"),
        public_writes=0, immutable_image_precondition="readable image bytes equal the bound image; no concurrent mutation",
        observable_memory_precondition="aligned ordinary cacheable memory; global address bound by matching PE/PDB identity",
        direction_flag_precondition="DF is clear on ABI entry", resume_flag_result="RF cleared; other modeled control bits preserved",
        preserved_registers=saved, return_stack_pointer=hex(rsp + 8), return_continuation=hex(return_address),
        footprints=[dict(kind=k, address=hex(a), bytes=s, region=r) for k, a, s, r in sorted(footprints)],
        abi_sources=["https://learn.microsoft.com/en-us/cpp/build/stack-usage?view=msvc-170",
                     "https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170"],
        added_block_steps=2)
    return SimpleNamespace(metadata=metadata, blocks=blocks), certificate


def read_records(prefix):
    with open(str(prefix) + ".blocks.jsonl", encoding="utf-8") as source:
        return [json.loads(line) for line in source]
