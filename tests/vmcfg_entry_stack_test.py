"""Check stack-seed propagation through native recovery and artifact contracts."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_block_semantics import Program
from lower_block_semantics import lower


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmcfg", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    source = args.work / "entry-stack.S"
    source.write_text(""".intel_syntax noprefix
.text
.globl entry_stack
entry_stack:
mov rax, rsp
ret
.globl nested_stack
nested_stack:
sub rsp, 40
call entry_stack
add rsp, 40
ret
""")
    image = args.work / "entry-stack.dll"
    subprocess.run([args.clang, "--target=x86_64-pc-windows-msvc", "-shared", "-nostdlib", "-fuse-ld=lld",
                    "-Wl,/noentry,/export:entry_stack,/export:nested_stack", str(source), "-o", str(image)], check=True)
    for i, (flags, seed) in enumerate((([], 0x7ffe0008), (["--entry-rsp=0x7ffe0000"], 0x7ffe0000),
                                      (["--entry-rsp=2147418120"], 2147418120))):
        for name, delta in (("entry_stack", 0), ("nested_stack", 48)):
            prefix = args.work / f"{name}-{i}"
            result = subprocess.run([args.vmcfg, str(image), name, str(prefix), "--memory-semantics", *flags],
                                    capture_output=True, text=True)
            prefix.with_suffix(".log").write_text(result.stdout + result.stderr)
            assert result.returncode == 0, result.stdout + result.stderr
            program = Program(str(prefix))
            assert program.run(0) == seed - delta
            assert program.metadata["entry_rsp"] == hex(seed)
            assert program.metadata["finite_word_values"] == 16
            assert program.metadata["partition_image_rvas"] is False
            timing = json.loads(Path(str(prefix) + ".timing.json").read_text())
            assert timing["entry_rsp"] == hex(seed)
            assert timing["profile_join_allocations"] is False
            assert timing["profile_handler_allocations"] is False
            assert program.metadata["profile_handler_allocations"] is False
            assert timing["finite_word_values"] == 16
            assert timing["partition_image_rvas"] is False
            _, contract = lower(program, "symbolic", True, "return", None)
            assert contract["recovery_entry_rsp"] == hex(seed)
    for invalid in ("", "-1", "0x", "18446744073709551616", "0x10000000000000000", "12garbage"):
        result = subprocess.run([args.vmcfg, str(image), "entry_stack", str(args.work / "invalid"),
                                 "--entry-rsp=" + invalid], capture_output=True, text=True)
        assert result.returncode == 1 and "invalid uint64 stack pointer" in result.stderr, result
    for flags in (("--watch-join-bytes=8",), ("--watch-join-address=-1",),
                  ("--watch-join-address=0xffffffffffffffff", "--watch-join-bytes=2"),
                  ("--watch-join-address=0", "--watch-join-bytes=0"),
                  ("--watch-join-address=0", "--watch-join-bytes=65"),
                  ("--watch-join-related-address=0",),
                  ("--finite-word-values=0",), ("--finite-word-values=257",),
                  ("--finite-word-values=-1",), ("--finite-word-values=64garbage",),
                  ("--trace", "--finite-word-values=64"),
                  ("--trace", "--partition-image-rvas"),
                  ("--trace", "--profile-handler-allocations"),
                  ("--watch-join-address=0", "--watch-join-related-address=1"),
                  ("--watch-join-address=0", "--watch-join-related-address=8", "--watch-join-related-address=8"),
                  tuple(["--watch-join-address=0"] + [f"--watch-join-related-address={i*8}" for i in range(17)]),
                  ("--trace", "--watch-join-address=0"), ("--trace", "--profile-join-allocations")):
        result = subprocess.run([args.vmcfg, str(image), "entry_stack", str(args.work / "invalid-watch"),
                                 *flags], capture_output=True, text=True)
        assert result.returncode == 1, result
    prefix = args.work / "watched"
    result = subprocess.run([args.vmcfg, str(image), "entry_stack", str(prefix),
                             "--memory-semantics", "--finite-word-values=64", "--partition-image-rvas", "--profile-join-allocations", "--profile-handler-allocations", "--watch-join-address=0x7ffdff88", "--watch-join-bytes=8",
                             "--watch-join-related-address=0xdead00000008", "--watch-join-related-address=0xdead00000010"],
                            capture_output=True, text=True)
    assert result.returncode == 0, result
    timing = json.loads(Path(str(prefix) + ".timing.json").read_text())
    assert timing["watch_join_address"] == "0x7ffdff88" and timing["watch_join_bytes"] == 8
    assert timing["watch_join_related_addresses"] == ["0xdead00000008", "0xdead00000010"]
    assert timing["profile_join_allocations"] is True
    assert timing["profile_handler_allocations"] is True
    assert Program(str(prefix)).metadata["profile_handler_allocations"] is True
    assert timing["finite_word_values"] == 64
    assert Program(str(prefix)).metadata["finite_word_values"] == 64
    assert timing["partition_image_rvas"] is True
    assert Program(str(prefix)).metadata["partition_image_rvas"] is True
    print("Native recovery/contract, invalid stack seeds, and join-watch CLI checks passed")


if __name__ == "__main__":
    main()
