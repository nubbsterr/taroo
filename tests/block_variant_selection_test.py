"""Independent checker variant-selection regressions, without native builds."""
import json
import ctypes
import random
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_block_semantics import Expression, Program, MASK, ROUNDS, asm_bit_ops, asm_div_idiv, asm_flags_dance, oracle
from check_light_cases import arguments, seed_buffers


def constant(value):
    return Expression(dict(schema="taroo.bitvector.v1", exact=True, root=0, inputs=[],
        nodes=[dict(id=0, op="constant", width=64, args=[], value=hex(value))]))


def returned(value):
    return None, "returned", [], [(0x200, 8, constant(value))]


def program(variants, entry_constants=None, entry_effects=()):
    result = Program.__new__(Program)
    result.metadata = dict(entry_block=0, registers=dict(rcx="0x100", rax="0x200"))
    result.blocks = {0: [(entry_constants or {}, [(1, "dispatch", [], list(entry_effects))])],
                     1: [(constants, [returned(answer)]) for constants, answer in variants]}
    return result


class CountingConstants(dict):
    item_reads = 0
    def items(self):
        self.item_reads += 1
        return super().items()


class BlockVariantSelectionTests(unittest.TestCase):
    def test_late_discriminator_skips_wrong_variants_full_constant_scan(self):
        shared = {0x300 + i: 7 for i in range(256)}
        variants = [(CountingConstants(shared | {0x100: i}), 100 + i) for i in (1, 2, 3)]
        fixture = program(variants, shared)
        fixture.prepare_constant_prechecks()
        for constants, _ in variants: constants.item_reads = 0
        self.assertEqual(fixture.run(2), 102)
        self.assertEqual([constants.item_reads for constants, _ in variants], [0, 1, 0])

    def test_non_discriminating_constants_are_still_mandatory(self):
        fixture = program([({0x100: 1, 0x300: 7}, 111), ({0x100: 2, 0x300: 7}, 222)],
                          {0x300: 9})
        for seed in (1, 2):
            with self.assertRaisesRegex(AssertionError, "no matching semantics at block 1"):
                fixture.run(seed)

    def test_every_matching_variant_is_checked_for_ambiguity(self):
        fixture = program([({0x100: 1}, 111), ({0x100: 1}, 999), ({0x100: 2}, 222)])
        with self.assertRaisesRegex(AssertionError, "ambiguous semantics at block 1"):
            fixture.run(1)
        self.assertEqual(fixture.run(2), 222)

    def test_identical_overlapping_transfers_remain_valid(self):
        fixture = program([({0x100: 1}, 111), ({0x100: 1}, 111), ({0x100: 2}, 222)])
        self.assertEqual(fixture.run(1), 111)

    def test_missing_constraints_are_not_invented_for_other_variants(self):
        fixture = program([({0x100: 1}, 111), ({}, 222)])
        with self.assertRaisesRegex(AssertionError, "ambiguous semantics"):
            fixture.run(1)
        self.assertEqual(fixture.run(2), 222)

    def test_unwritten_memory_still_defaults_to_zero(self):
        fixture = program([({0x100: 1, 0x350: 0}, 111), ({0x100: 2, 0x350: 1}, 222)])
        self.assertEqual(fixture.run(1), 111)
        with self.assertRaisesRegex(AssertionError, "no matching semantics"):
            fixture.run(2)

    def test_conditions_observe_changed_memory_on_later_steps_and_runs(self):
        fixture = program([({0x100: 1, 0x350: 0}, 111), ({0x100: 2, 0x350: 1}, 222)],
                          entry_effects=[(0x350, 1, constant(1))])
        self.assertEqual(fixture.run(2), 222)
        with self.assertRaisesRegex(AssertionError, "no matching semantics"):
            fixture.run(1)

    def test_cached_address_plans_use_current_dictionary_conditions(self):
        fixture = program([({0x100: 1}, 111), ({0x100: 2}, 222)])
        self.assertEqual(fixture.run(1), 111)
        fixture.blocks[1][0][0][0x100] = 3
        self.assertEqual(fixture.run(3), 111)
        del fixture.blocks[1][0][0][0x100]
        with self.assertRaisesRegex(AssertionError, "ambiguous semantics"):
            fixture.run(2)
        fixture.blocks[1].append(({0x100: 4}, [returned(444)]))
        with self.assertRaisesRegex(AssertionError, "ambiguous semantics"):
            fixture.run(4)

    def test_prechecks_prioritize_more_distinct_required_values(self):
        fixture = program([({0x100: 1, 0x350: 7}, 111),
                           ({0x100: 2, 0x350: 7}, 222),
                           ({0x100: 3, 0x350: 8}, 333)])
        fixture.prepare_constant_prechecks()
        self.assertEqual(fixture.constant_prechecks[1], [(0x100, 0x350)] * 3)

    def test_loader_prepares_discriminators_without_changing_constant_maps(self):
        with tempfile.TemporaryDirectory() as directory:
            prefix = str(Path(directory) / "fixture")
            Path(prefix + ".blocks.meta.json").write_text(json.dumps(
                dict(entry_block=0, registers=dict(rcx="0x100", rax="0x200"))), encoding="utf-8")
            Path(prefix + ".cfg.json").write_text(json.dumps(dict(exploration_complete=True,
                unresolved=[], entry_block=0, blocks=[dict(id=0, successors=[1], instructions=[0]),
                dict(id=1, successors=[], instructions=[1])], instructions=[dict(returned=False),
                dict(returned=True)])), encoding="utf-8")
            def outcome(stop, value=0):
                result = dict(exact=True, gaps=[], stop=stop, guards=[], effects=[])
                if stop == "dispatch": result["target_block"] = 1
                else:
                    result["effects"] = [dict(address="0x200", bytes=8, value=dict(
                        schema="taroo.bitvector.v1", exact=True, root=0, inputs=[],
                        nodes=[dict(id=0, op="constant", width=64, args=[], value=hex(value))]))]
                return result
            rows = [dict(block=0, semantics=dict(complete=True, entry_constants={}, outcomes=[outcome("dispatch")]))]
            rows += [dict(block=1, semantics=dict(complete=True, entry_constants={"0x100": seed},
                                               outcomes=[outcome("returned", answer)]))
                     for seed, answer in ((1, 111), (2, 222))]
            Path(prefix + ".blocks.jsonl").write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
            fixture = Program(prefix)
            self.assertEqual(fixture.constant_prechecks[1], [(0x100,), (0x100,)])
            self.assertEqual(fixture.blocks[1][0][0], {0x100: 1})
            self.assertEqual(fixture.run(1), 111)
            self.assertEqual(fixture.run(2), 222)


class InitialMemoryTests(unittest.TestCase):
    def fixture(self, expression, constants=None):
        result = Program.__new__(Program)
        names = ["rcx", "rax", "rdx", "rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"]
        result.metadata = dict(entry_block=0, registers={name: hex(0x100 + 16 * i) for i, name in enumerate(names)})
        result.blocks = {0: [(constants or {}, [(None, "returned", [], [(0x110, 8, expression)])])]}
        return result

    def input(self, address, width=64):
        return Expression(dict(schema="taroo.bitvector.v1", exact=True, root=0,
            nodes=[dict(id=0, op="input", width=width, args=[])],
            inputs=[dict(id=0, opaque=False, address=hex(address), known_zero="0x0", known_one="0x0")]))

    def test_explicit_unknown_memory_is_read_and_default_stays_zero(self):
        fixture = self.fixture(self.input(0x800))
        value = 0xFEDCBA9876543210
        memory = {0x800 + i: (value >> (8 * i)) & 255 for i in range(8)}
        original = dict(memory)
        self.assertEqual(fixture.run(7, initial_memory=memory), value)
        self.assertEqual(memory, original)
        self.assertEqual(fixture.run(7), 0)
        self.assertEqual(fixture.run(7, initial_memory={}), 0)

    def test_authoritative_entry_constants_override_supplied_memory(self):
        fixture = self.fixture(self.input(0x800, 8), {0x800: 42})
        self.assertEqual(fixture.run(0, initial_memory={0x800: 99}), 42)

    def test_caller_and_argument_override_arbitrary_initial_register_bytes(self):
        fixture = self.fixture(self.input(0x120))  # rdx
        caller = {name: 0 for name in fixture.metadata["registers"]}
        caller.update(rcx=99, rdx=0x123456789ABCDEF0)
        initial = {at: 255 for at in range(0x100, 0x1b0)}
        self.assertEqual(fixture.run(7, caller, initial), caller["rdx"])
        # RCX in the caller map is itself overridden by the argument.
        fixture.blocks[0][0][1][0][3][0] = (0x110, 8, self.input(0x100))
        self.assertEqual(fixture.run(7, caller, initial), 7)

    def test_invalid_initial_memory_does_not_wrap_or_create_non_byte_values(self):
        fixture = self.fixture(constant(42))
        for memory in ({-1: 0}, {1 << 64: 0}, {0x800: 256}, {0x800: -1}, {"0x800": 0}):
            with self.subTest(memory=memory), self.assertRaises(ValueError):
                fixture.run(0, initial_memory=memory)

    def test_compiled_forms_share_bytes_by_address_despite_different_packing(self):
        left, right = (ctypes.c_uint8 * 2)(), (ctypes.c_uint8 * 2)()
        functions = [(None, {0x800: 0, 0x900: 1}, left), (None, {0x900: 0, 0xA00: 1}, right)]
        seed_buffers(functions, {}, {}, {0x800: 11, 0x900: 22, 0xA00: 33})
        self.assertEqual(list(left), [11, 22])
        self.assertEqual(list(right), [22, 33])
        seed_buffers(functions, {}, {}, {0x800: 44, 0x900: 55, 0xA00: 66})
        self.assertEqual(list(left), [44, 55])
        self.assertEqual(list(right), [55, 66])

    def test_compiled_buffer_caller_precedence_and_default_zero_bytes(self):
        initial = (ctypes.c_uint8 * 4)()
        functions = [(None, {0x100: 0, 0x101: 1, 0x900: 2, 0x901: 3}, initial)]
        seed_buffers(functions, {"rdx": 0x1234}, {"rdx": "0x100"})
        self.assertEqual(list(initial), [0x34, 0x12, 0, 0])
        seed_buffers(functions, {"rdx": 0x5678}, {"rdx": "0x100"},
                     {0x100: 99, 0x101: 99, 0x900: 77, 0x901: 88})
        self.assertEqual(list(initial), [0x78, 0x56, 77, 88])


class IntegerOracleTests(unittest.TestCase):
    def reference_scan(self, a):
        bits = [bit for bit in range(64) if a & (1 << bit)]
        low = [bit for bit in bits if bit < 32]
        high = [bit - 32 for bit in bits if bit >= 32]
        t = bits[0] if bits else 0
        if bits: t ^= bits[-1] * 256
        if low: t += low[0] * 3
        if high: t ^= high[-1]
        t += 5 if 17 in bits else 9
        return (t ^ (len(bits) << 16)) & MASK

    def reference_cmov(self, a, b):
        difference = abs(a - b)
        t = (3 * difference + 1) % (1 << 64) if difference % 2 else difference // 2
        if t >= 1 << 63: t = MASK - t
        if not t: t = 0xC2B2AE3D27D4EB4F
        t = (t ^ a) if t < a else (t + a) % (1 << 64)
        if t > 1 << 63: t -= 1 << 63
        return (t + difference) % (1 << 64)

    def test_scan_zero_halves_and_all_single_bit_positions(self):
        pairs = arguments("VmcArithBitScan", random.Random(0), 0)
        values = {a for a, _ in pairs}
        self.assertEqual(oracle("VmcArithBitScan", 0), 9)
        self.assertTrue(all(1 << bit in values for bit in range(64)))
        self.assertIn(0xffffffff00000000, values)
        self.assertIn(0xffffffff, values)
        for a, _ in pairs:
            self.assertEqual(oracle("VmcArithBitScan", a), self.reference_scan(a), a)

    def test_cmov_grid_signed_and_wrap_thresholds_in_both_orderings(self):
        pairs = arguments("VmcCfTernaryCmov", random.Random(0), 0)
        samples = set(pairs)
        for d in ((1 << 63) - 1, 1 << 63, (1 << 63) + 1, MASK,
                  (1 << 64) // 3 - 1, (1 << 64) // 3, (1 << 64) // 3 + 1):
            self.assertIn((0, d), samples)
            self.assertIn((d, 0), samples)
        # Signed boundary after t+a, equality and odd 3*d+1 wrapping to zero.
        pivot = ((1 << 63) - ROUNDS[1]) & MASK
        self.assertIn((pivot, pivot), samples)
        self.assertEqual(oracle("VmcCfTernaryCmov", pivot, pivot), 1 << 63)
        self.assertEqual(len(pairs), len(samples))
        for a, b in pairs:
            self.assertEqual(oracle("VmcCfTernaryCmov", a, b), self.reference_cmov(a, b), (a, b))


class Mul128AndFallthroughOracleTests(unittest.TestCase):
    @staticmethod
    def unsigned_product(a, b):
        # Independent base-2^32 multiplication with explicit carries.
        mask32 = (1 << 32) - 1
        a0, a1, b0, b1 = a & mask32, a >> 32, b & mask32, b >> 32
        bottom = a0 * b0
        middle = (bottom >> 32) + a1 * b0 + a0 * b1
        return ((middle & mask32) << 32) | (bottom & mask32), (a1 * b1 + (middle >> 32)) & MASK

    def test_mul128_grid_signed_high_correction_and_unsigned_carries(self):
        pairs = arguments("VmcArithMul128", random.Random(0), 0)
        self.assertEqual(len(pairs), len(set(pairs)))
        samples = set(pairs)
        for a in (0, MASK, 1 << 63, (1 << 63) - 1, 1 << 32):
            for b in (0, MASK, MASK - 10, 1 << 63, (1 << 63) - 1):
                self.assertIn((a, b), samples)
        for a, b in pairs:
            lo, hi = self.unsigned_product(a, b)
            _, hi2 = self.unsigned_product(a ^ 0x5DEECE66D, (b + 11) & MASK)
            odd = b | 1
            slo, shi = self.unsigned_product(a, odd)
            # Convert unsigned high half to signed high half without signed wide multiplication.
            shi = (shi - (odd if a >> 63 else 0) - (a if odd >> 63 else 0)) & MASK
            expected = (lo ^ (hi * 31) ^ hi2 ^ slo ^ (shi << 3)) & MASK
            self.assertEqual(oracle("VmcArithMul128", a, b), expected, (a, b))

    def test_fallthrough_grid_all_entries_and_ordered_source_steps(self):
        pairs = arguments("VmcCfSwitchFallthrough", random.Random(0), 0)
        samples = {a for a, _ in pairs}
        self.assertTrue(set(range(256)).issubset(samples))
        self.assertEqual(len(pairs), len(samples))
        for a, _ in pairs:
            t = a
            for step in range(a & 7, 8):
                if step == 0: t += ROUNDS[0]
                elif step == 1: t ^= ROUNDS[1]
                elif step == 2: t = ((t << 5) | (t >> 59))
                elif step == 3: t *= 3
                elif step == 4: t -= 7
                elif step == 5: t ^= t >> 19
                elif step == 6: t += 0x1000193
                else: t = (t >> 11) | (t << 53)
                t &= MASK
            self.assertEqual(oracle("VmcCfSwitchFallthrough", a), t, a)


class CarryAndSaturatingOracleTests(unittest.TestCase):
    @staticmethod
    def carry_reference(a, b):
        x = (a, a ^ 0xffffffff, a ^ MASK, (a + (1 << 63)) & MASK)
        y = (b, b ^ MASK, (3 * b) & MASK, b ^ 0xaaaaaaaaaaaaaaaa)
        carry = borrow = 0
        sums, differences = [], []
        # Independent byte-at-a-time carry chains, including all limb boundaries.
        for left, right in zip(x, y):
            s = d = 0
            for shift in range(0, 64, 8):
                l, r = (left >> shift) & 255, (right >> shift) & 255
                added, subtracted = l + r + carry, l - r - borrow
                carry, borrow = int(added > 255), int(subtracted < 0)
                s |= (added & 255) << shift
                d |= (subtracted & 255) << shift
            sums.append(s)
            differences.append(d)
        result = carry << 40
        for s in sums: result ^= s
        return (result + sum(differences) + borrow) & MASK

    @staticmethod
    def saturated_bits(a, b, width, subtract=False):
        mask, sign = (1 << width) - 1, 1 << (width - 1)
        a, b = a & mask, b & mask
        result = (a - b if subtract else a + b) & mask
        opposite = a ^ b
        overflow = ((opposite if subtract else ~opposite) & (a ^ result) & sign) != 0
        return (sign if a & sign else sign - 1) if overflow else result

    def test_carry_grid_and_independent_byte_chain(self):
        pairs = arguments("VmcArithCarryChain", random.Random(0), 0)
        self.assertEqual(len(pairs), len(set(pairs)))
        samples = set(pairs)
        for boundary in (0, MASK, 1 << 32, 1 << 63, MASK // 3):
            self.assertIn((boundary, 0), samples)
            self.assertIn((0, boundary), samples)
        for a, b in pairs:
            self.assertEqual(oracle("VmcArithCarryChain", a, b), self.carry_reference(a, b), (a, b))

    def test_saturating_grid_and_independent_overflow_bit_detection(self):
        pairs = arguments("VmcArithSaturating", random.Random(0), 0)
        self.assertEqual(len(pairs), len(set(pairs)))
        samples = set(pairs)
        for pair in (((1 << 63) - 1, 1), (1 << 63, MASK), ((1 << 63) - 1, MASK),
                     (1 << 63, 1), (0x7fffffff, 1), (0x80000000, 0xffffffff)):
            self.assertIn(pair, samples)
        for a, b in pairs:
            add = self.saturated_bits(a, b, 64)
            sub = self.saturated_bits(a, b, 64, subtract=True)
            add32 = self.saturated_bits(a, b, 32)
            expected = (add ^ ((sub * 3) & MASK) ^ (add32 << 17)) & MASK
            self.assertEqual(oracle("VmcArithSaturating", a, b), expected, (a, b))


class SimdRefOracleTests(unittest.TestCase):
    def test_scalar_rounds_match_independent_rotation_arithmetic(self):
        # Split at bit51 instead of using the checker's rotation helper.
        samples = [a for a, _ in arguments("VmcArithSimdRef", random.Random(0), 0)]
        for a in samples:
            x, y = a, a ^ 0x9E3779B97F4A7C15
            for i in range(4):
                added = (x + ROUNDS[i]) % (1 << 64)
                mixed = y ^ ROUNDS[i + 4]
                high, low = divmod(mixed, 1 << 51)
                x, y = low * (1 << 13) + high, (added + mixed) % (1 << 64)
            for unrelated in (0, 1 << 63, MASK):
                self.assertEqual(oracle("VmcArithSimdRef", a, unrelated), x ^ y)

    def test_grid_includes_first_and_second_add_wrap_boundaries(self):
        pairs = arguments("VmcArithSimdRef", random.Random(0), 0)
        self.assertEqual(len(pairs), len(set(pairs)))
        values = {a for a, _ in pairs}
        for delta in (-1, 0, 1):
            self.assertIn((-ROUNDS[0] + delta) & MASK, values)
            target = (-ROUNDS[1] + delta) & MASK
            before = ((target >> 13) | (target << 51)) & MASK
            self.assertIn(before ^ 0x9E3779B97F4A7C15 ^ ROUNDS[4], values)
        for bit in range(64): self.assertIn(1 << bit, values)


class SimdSse2OracleTests(unittest.TestCase):
    @staticmethod
    def packed_reference(a, wrongly_carry_between_lanes=False):
        # Independent 128-bit register model of the literal intrinsic order.
        # Arithmetic lane boundaries are retained even though the carrier is
        # one Python integer. UNPACKLO takes only each operand's low 64 bits.
        a &= MASK
        packed = a | ((a ^ 0x9E3779B97F4A7C15) << 64)
        for i in range(4):
            if wrongly_carry_between_lanes:
                packed = (packed + ROUNDS[i]) & ((1 << 128) - 1)
            else:
                packed = ((packed & MASK) + ROUNDS[i]) & MASK | (packed & (MASK << 64))
            packed ^= ROUNDS[i + 4] << 64
            high = packed >> 64
            repeated_high = high | (high << 64)
            left = ((repeated_high & MASK) << 13) & MASK
            right = high >> 51
            rotated_low = left | right
            summed_low = ((packed & MASK) + (repeated_high & MASK)) & MASK
            packed = rotated_low | (summed_low << 64)
        return (packed & MASK) ^ (packed >> 64)

    def test_packed_intrinsic_order_and_independent_lane_carries(self):
        values = {a for a, _ in arguments("VmcArithSimdSse2", random.Random(0), 0)}
        rng = random.Random(0x53534532)
        values.update(rng.getrandbits(64) for _ in range(1024))
        for a in values:
            expected = self.packed_reference(a)
            for unrelated_rdx in (0, 1 << 63, MASK):
                self.assertEqual(oracle("VmcArithSimdSse2", a, unrelated_rdx), expected)
                self.assertEqual(oracle("VmcArithSimdRef", a, unrelated_rdx), expected)
        # A whole-register add incorrectly carries from the low lane into the
        # untouched high lane. Require this test set to expose that mistake.
        self.assertTrue(any(self.packed_reference(a) != self.packed_reference(a, True)
                            for a in values))
        for a in (-ROUNDS[0], MASK, 1 << 63):
            self.assertEqual(oracle("VmcArithSimdSse2", a & MASK),
                             self.packed_reference(a))

    def test_grid_preserves_scalar_edges_and_unrelated_caller_argument(self):
        pairs = arguments("VmcArithSimdSse2", random.Random(0x53534532), 512)
        self.assertEqual(pairs, arguments("VmcArithSimdRef", random.Random(0x53534532), 512))
        self.assertEqual(len(pairs), len(set(pairs)))
        values = {a for a, _ in pairs}
        for delta in (-1, 0, 1):
            self.assertIn((-ROUNDS[0] + delta) & MASK, values)
            target = (-ROUNDS[1] + delta) & MASK
            unrotated = ((target >> 13) | (target << 51)) & MASK
            self.assertIn(unrotated ^ 0x9E3779B97F4A7C15 ^ ROUNDS[4], values)
        for bit in range(64): self.assertIn(1 << bit, values)
        for a in ((-ROUNDS[0]) & MASK, 0, MASK):
            for b in (0, 1 << 63, MASK): self.assertIn((a, b), pairs)


class AsmBitsOracleTests(unittest.TestCase):
    def reference_leaf(self, a):
        a &= MASK
        memory = a
        rbx = (memory >> 17) & 1
        rbx |= ((memory >> 33) & 1) << 1
        memory |= 1 << 33
        rbx |= ((memory >> 5) & 1) << 2
        memory &= ~(1 << 5)
        rbx |= ((memory >> 63) & 1) << 3
        memory ^= 1 << 63
        self.assertNotEqual(memory, 0)
        forward = next(bit for bit in range(64) if memory & (1 << bit))
        reverse = next(bit for bit in range(63, -1, -1) if memory & (1 << bit))
        rbx |= forward << 8
        rbx |= reverse << 16
        # Independent wide concatenation reference for the double shifts.
        rax = (((a << 64) | (a ^ MASK)) << 13 >> 64) & MASK
        rdx = ((rax << 64) | (a ^ MASK)) >> 7 & MASK
        rbx = ((rbx ^ rax) + rdx) & MASK
        table = bytes.fromhex("0123456789abcdeffedcba9876543210")
        return (rbx + table[a & 15]) & MASK

    def test_native_shift_order_and_bit_scan_boundaries(self):
        rng = random.Random(0x42495453)
        values = [0, MASK, 1 << 5, 1 << 33, 1 << 63]
        values += [1 << bit for bit in range(64)] + [rng.getrandbits(64) for _ in range(1024)]
        for value in values:
            self.assertEqual(asm_bit_ops(value), self.reference_leaf(value), value)

    def test_wrapper_grid_covers_each_table_index_and_carry_combination(self):
        pairs = arguments("VmcAsmBits", random.Random(0), 0)
        self.assertEqual(len(pairs), len(set(pairs)))
        samples = {a for a, _ in pairs}
        for byte in range(256):
            self.assertIn(byte, samples)
            self.assertIn(byte ^ ROUNDS[2], samples)
        for pattern in range(16):
            value = sum(((pattern >> i) & 1) << bit for i, bit in enumerate((5, 17, 33, 63)))
            self.assertIn(value, samples)
        for a in sorted(samples)[::17]:
            expected = self.reference_leaf(a)
            for value in (0, MASK, a ^ ROUNDS[2]):
                expected = (expected * 31 + self.reference_leaf(value)) & MASK
            self.assertEqual(oracle("VmcAsmBits", a), expected)


class AsmFlagsOracleTests(unittest.TestCase):
    def reference_leaf(self, a, b, wrong_lea_or=False, wrong_cmov_order=False,
                       skip_last_borrow=False):
        a, b = a & MASK, b & MASK
        addition = a + b
        low = addition & MASK
        flags = (128 * int(low >= 1 << 63) + 64 * int(low == 0)
                 + 16 * int((a % 16) + (b % 16) >= 16)
                 + 4 * int(bin(low % 256).count("1") % 2 == 0)
                 + int(addition >= 1 << 64))
        if wrong_lea_or:
            flags |= 2 * (a % 2) | 4 * int(bool(a & 64))
        else:
            flags += 2 * (a % 2) + 4 * int(bool(a & 64))
        mathematical_sub = ((a - (1 << 64) if a >= 1 << 63 else a)
                            - (b - (1 << 64) if b >= 1 << 63 else b))
        of = not -(1 << 63) <= mathematical_sub < 1 << 63
        sf, zf = ((a - b) & MASK) >= 1 << 63, a == b
        greater = not zf and sf == of
        flags |= int(a > b) | (int(a < b) << 1) | (int(greater) << 2)
        flags |= (int(not greater) << 3) | (int(of) << 4)
        # ADC by zero cannot carry after ADD of two uint64 operands: that
        # would require a+b=2^65-1. Collapse just this proven step in reference.
        after_adc0 = (addition + int(addition >= 1 << 64)) & MASK
        after_adc_b = after_adc0 + b
        difference = (after_adc_b & MASK) - a - (after_adc_b >> 64)
        value = (difference - (not skip_last_borrow and difference < 0)) & MASK
        selected = value if value > a else (b if a == 0 else flags)
        if wrong_cmov_order and a == 0: selected = b
        wide_rotate = ((value ^ flags) << 13) | ((value ^ flags) >> 51)
        return (wide_rotate + selected) & MASK

    def test_flags_and_carry_reference_at_byte_and_signed_boundaries(self):
        values = [0, 1, 15, 16, 63, 64, 127, 128, 255, 256,
                  (1 << 63) - 1, 1 << 63, MASK - 1, MASK]
        pairs = [(a, b) for a in values for b in values]
        pairs += [(a, b) for a in range(256) for b in (0, 1, 15, 16, 127, 128, 255, MASK)]
        rng = random.Random(0x464C4147)
        pairs += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(2048)]
        for a, b in pairs:
            self.assertEqual(asm_flags_dance(a, b), self.reference_leaf(a, b), (a, b))
        for a, b, expected in ((0, 0, 0x98000), (1, 0, 0xE007),
                               (MASK, 0, 0x11608B), (MASK, 1 << 63, 0xFFFFFFFFFFFE200E)):
            self.assertEqual(asm_flags_dance(a, b), expected)

    def test_lea_addition_final_borrow_and_cmov_order_are_observable(self):
        self.assertNotEqual(self.reference_leaf(MASK, 1 << 63),
                            self.reference_leaf(MASK, 1 << 63, skip_last_borrow=True))
        self.assertNotEqual(self.reference_leaf(0, 1 << 63),
                            self.reference_leaf(0, 1 << 63, wrong_cmov_order=True))
        self.assertTrue(any(self.reference_leaf(a, b) != self.reference_leaf(a, b, wrong_lea_or=True)
                            for a in range(256) for b in (0, 1, 15, 16, 255)))

    def test_four_round_grid_reaches_each_sahf_byte_and_borrow_corner(self):
        pairs = arguments("VmcAsmFlags", random.Random(0), 0)
        self.assertEqual(len(pairs), len(set(pairs)))
        members = set(pairs)
        for i in range(4):
            for byte in range(256):
                self.assertIn(((byte - i) & MASK, ROUNDS[i]), members)
            self.assertIn(((MASK - i) & MASK, (1 << 63) ^ ROUNDS[i]), members)
            self.assertIn(((-i) & MASK, (1 << 63) ^ ROUNDS[i]), members)
        for a, b in pairs[::53]:
            expected = 0
            for i in range(4):
                expected = (expected * 131 + self.reference_leaf((a + i) & MASK, b ^ ROUNDS[i])) & MASK
            self.assertEqual(oracle("VmcAsmFlags", a, b), expected)


class AsmDivOracleTests(unittest.TestCase):
    def reference_leaf(self, a, b):
        # Independent register-step reference; all register writes wrap.
        d = ((b & MASK) >> 1) | 1
        r8, r9 = divmod(a & MASK, d)
        sx = a & MASK
        if sx & (1 << 63): sx -= 1 << 64
        sq = sx // d if sx >= 0 else -((-sx) // d)
        r8 = (r8 ^ (sq & MASK)) & MASK
        r9 = (r9 + sx - sq * d) & MASK
        r8 = (r8 + (a & 0xffffffff) // ((d & 0xffffffff) | 1)) & MASK
        r9 ^= (a & 0xffffffff) % ((d & 0xffffffff) | 1)
        al, ah = divmod(a & 255, 7)
        return ((r8 ^ (al | ah << 8)) + r9) & MASK

    def test_leaf_signed_rounding_and_register_widths(self):
        values = [0, 1, 7, 127, 128, 255, 256, (1 << 32) - 1, 1 << 32,
                  (1 << 63) - 1, 1 << 63, MASK]
        rng = random.Random(0x444956)
        pairs = [(a, b) for a in values for b in values]
        pairs += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(1024)]
        for a, b in pairs:
            self.assertEqual(asm_div_idiv(a, b), self.reference_leaf(a, b), (a, b))
        # A negative dividend divided by three must round toward zero.
        self.assertEqual(asm_div_idiv(MASK, 4), self.reference_leaf(MASK, 4))

    def test_four_round_wrapper_and_boundary_grid(self):
        pairs = arguments("VmcAsmDiv", random.Random(0), 0)
        self.assertEqual(len(pairs), len(set(pairs)))
        for i in range(4):
            self.assertTrue(all(((byte - ROUNDS[i]) & MASK, 0) in pairs for byte in range(256)))
            for boundary in (0, 1 << 32, 1 << 63, MASK):
                self.assertIn(((boundary - ROUNDS[i]) & MASK, 0), pairs)
        for a, b in pairs[::97]:
            expected = 0
            for i in range(4):
                expected = (expected * 131 + self.reference_leaf((a + ROUNDS[i]) & MASK, (b + i) & MASK)) & MASK
            self.assertEqual(oracle("VmcAsmDiv", a, b), expected)


class OpaquePredicateOracleTests(unittest.TestCase):
    def test_square_wrap_can_reach_the_mix_branch(self):
        n = 0x100000002
        self.assertEqual(n % 3, 0)
        self.assertEqual((n * n) & MASK, 0x400000004)
        self.assertEqual(((n * n) & MASK) % 3, 2)
        t = (n * 3 + ROUNDS[0]) & MASK
        mixed = ((t ^ (t >> 30)) * 0xBF58476D1CE4E5B9) & MASK
        mixed = ((mixed ^ (mixed >> 27)) * 0x94D049BB133111EB) & MASK
        mixed = ((mixed ^ (mixed >> 31)) + 0x1111111111111111 - ROUNDS[2]) & MASK
        expected = (mixed + ((mixed >> 7) | (mixed << 57))) & MASK
        self.assertEqual(oracle("VmcCfOpaquePredicate", n), expected)
        falsely_dead = (((t << 13) | (t >> 51)) - ROUNDS[2]) & MASK
        falsely_dead = (falsely_dead + ((falsely_dead >> 7) | (falsely_dead << 57))) & MASK
        self.assertNotEqual(expected, falsely_dead)

    def test_grid_covers_wrap_neighbours_both_branches_and_unrelated_rdx(self):
        pairs = arguments("VmcCfOpaquePredicate", random.Random(0), 0)
        self.assertEqual(len(pairs), len(set(pairs)))
        samples = {a for a, _ in pairs}
        for delta in range(-8, 9): self.assertIn(0x100000002 + delta, samples)
        for bit in range(64):
            for delta in (-1, 0, 1): self.assertIn(((1 << bit) + delta) & MASK, samples)
        self.assertEqual({((a * a) & MASK) % 3 == 2 for a in samples}, {False, True})
        for a in samples:
            self.assertEqual((a * ((a + 1) & MASK)) & 1, 0)
            self.assertEqual((a * (a + 1) * (a + 2) * (a + 3)) % 4, 0)
            for b in (0, 1 << 63, MASK):
                self.assertIn((a, b), pairs)
                self.assertEqual(oracle("VmcCfOpaquePredicate", a, b),
                                 oracle("VmcCfOpaquePredicate", a))


if __name__ == "__main__":
    unittest.main()
