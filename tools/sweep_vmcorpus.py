"""Bounded whole-corpus census of protected exports, without executing the DLL.

Measures cold-process recovery and LLVM export. Complete recovery, return-only
cleanup, and previously certified ABI equivalence are separate coverage levels.
CPU/wall limits are censoring, never classified as unsupported semantics.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import threading
import time


def digest(path):
    path = Path(path).resolve()
    return dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def replace_snapshot(temporary, destination):
    # Readers and antivirus scanners can briefly hold a Windows file without
    # delete sharing. Publication must not silently skip an unstarted case.
    for attempt in range(101):
        try:
            temporary.replace(destination)
            return
        except PermissionError:
            if attempt == 100:
                raise
            time.sleep(0.02)


def inventory(registry, image):
    text = registry.read_text(encoding="utf-8")
    pattern = r'^\s*\{\{"(Vmc\w+)",\s*"([^"]+)",\s*"((?:\\.|[^"\\])*)",\s*(\d+)u,\s*([^\n]+)\},$'
    rows = [dict(name=n, group=g, note=note, requested_level=int(level), flags=flags)
            for n, g, note, level, flags in re.findall(pattern, text, re.M)]
    if not rows or len({r["name"] for r in rows}) != len(rows): raise ValueError("invalid active registry")
    data = image.read_bytes()
    pe = struct.unpack_from("<I", data, 60)[0]
    if data[pe:pe + 4] != b"PE\0\0": raise ValueError("not PE")
    count = struct.unpack_from("<H", data, pe + 6)[0]
    optional, size = pe + 24, struct.unpack_from("<H", data, pe + 20)[0]
    if struct.unpack_from("<H", data, optional)[0] != 0x20b: raise ValueError("expected PE32+")
    sections = [struct.unpack_from("<IIII", data, optional + size + 40 * i + 8) for i in range(count)]
    def offset(rva):
        for _, va, raw_size, raw in sections:
            if va <= rva < va + raw_size: return raw + rva - va
        raise ValueError("unbacked export directory")
    export = offset(struct.unpack_from("<I", data, optional + 112)[0])
    count, names = struct.unpack_from("<I", data, export + 24)[0], struct.unpack_from("<I", data, export + 32)[0]
    exports = set()
    for i in range(count):
        at = offset(struct.unpack_from("<I", data, offset(names) + 4 * i)[0])
        exports.add(data[at:data.index(0, at)].decode("ascii"))
    missing = {r["name"] for r in rows} - exports
    if missing: raise ValueError("active registry cases missing from DLL: " + str(sorted(missing)))
    return rows, sorted(exports - {r["name"] for r in rows})


if os.name == "nt":
    get_times = ctypes.WinDLL("kernel32", use_last_error=True).GetProcessTimes
    get_times.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    get_times.restype = wintypes.BOOL


def process_cpu(process):
    if os.name != "nt": return None
    values = [wintypes.FILETIME() for _ in range(4)]
    if not get_times(wintypes.HANDLE(int(process._handle)), *(ctypes.byref(v) for v in values)): return None
    return sum((v.dwHighDateTime << 32) | v.dwLowDateTime for v in values[2:]) / 10000000


def command(argv, log, wall_limit, cpu_limit):
    started = time.perf_counter()
    cutoff = None
    with log.open("w", encoding="utf-8") as output:
        process = subprocess.Popen(list(map(str, argv)), stdout=output, stderr=subprocess.STDOUT,
                                   creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        cpu = None
        while process.poll() is None:
            cpu = process_cpu(process)
            if time.perf_counter() - started >= wall_limit: cutoff = "wall"
            elif cpu is not None and cpu >= cpu_limit: cutoff = "cpu"
            if cutoff:
                process.kill()
                break
            time.sleep(0.1)
        code = process.wait()
        cpu = process_cpu(process) or cpu
    return dict(argv=list(map(str, argv)), wall_seconds=time.perf_counter() - started, cpu_seconds=cpu,
                exit_code=code, cutoff=cutoff, log=str(log.resolve()))


def failure_category(details):
    text = " ".join(details).lower()
    if "budget" in text or "limit" in text or "arena is full" in text: return "analysis_budget"
    if "import" in text: return "external_call"
    if "__taroo_environment" in text or "environment model required" in text: return "environment_model"
    if "unknown address" in text or "address the path does not determine" in text: return "symbolic_address"
    if "intrinsic" in text or "__taroo_opaque" in text or "__taroo_op." in text: return "unmodeled_intrinsic"
    if "runtime helper model required" in text: return "runtime_model"
    if "unsupported" in text: return "unsupported_operation"
    if "division" in text or "fault" in text: return "fault_or_fault_model"
    if "unknown" in text: return "unresolved_state_or_control"
    return "other_incomplete"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--llvm-bin", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--wall-seconds", type=float, default=300)
    parser.add_argument("--cpu-seconds", type=float, default=120)
    parser.add_argument("--postprocess-seconds", type=float, default=60)
    parser.add_argument("--max-evals", type=int, default=30000)
    parser.add_argument("--max-states", type=int, default=16384)
    parser.add_argument("--max-paths", type=int, default=64, help="paths per handler replay and semantic block")
    parser.add_argument("--max-read-addresses", type=int, default=16)
    parser.add_argument("--finite-word-values", type=int, default=16, help="maximum retained alternatives per joined/replayed word, 1..256")
    parser.add_argument("--partition-image-rvas", action="store_true", help="keep states with distinct concrete 32-bit mapped image RVAs separate")
    parser.add_argument("--entry-rsp", type=lambda value: int(value, 0), default=0x7ffe0008,
                        help="concrete entry stack pointer, decimal or 0x hex; default Windows x64 entry alignment")
    parser.add_argument("--max-pointer-contexts", type=int, default=0, help="exact pointer contexts per location before a widened overflow bucket; 0 disables")
    parser.add_argument("--profile-states", action="store_true", help="emit bounded per-location state-partition diagnostics")
    parser.add_argument("--profile-handler-allocations", action="store_true", help="count symbolic nodes by replay/evaluator stage with bounded instruction records")
    parser.add_argument("--profile-join-allocations", action="store_true", help="count symbolic nodes allocated by join stages, with bounded records")
    parser.add_argument("--split-indexed-forks", action="store_true", help="end semantic blocks after indexed-choice handlers")
    parser.add_argument("--shared-expressions", action="store_true", help="emit row-local expression tables while preserving all ordered memory events")
    parser.add_argument("--failure-diagnostics", action="store_true", help="capture bounded failure-local state and address diagnostics")
    parser.add_argument("--watch-join-address", type=lambda value: int(value, 0), help="capture bounded join diagnostics for this address")
    parser.add_argument("--watch-join-bytes", type=int, help="watched join span, 1..64 bytes; default 8 with an address")
    parser.add_argument("--watch-join-related-address", type=lambda value: int(value, 0), action="append", default=[], help="additional aligned word captured before joins; up to 16 distinct words")
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--external-calls", action="store_true", help="model contract-described library calls")
    parser.add_argument("--vmcfg-arg", action="append", default=[], help="extra taroo-vmcfg argument, repeatable (e.g. --arena-nodes=4194304)")
    parser.add_argument("--thread-environment", action="store_true", help="resolve gs-relative TEB/TLS chains; lowered as real gs:/TLS reads")
    parser.add_argument("--load-handler-cache", type=Path, help="trusted prepared-handler snapshot; requires one --only case")
    parser.add_argument("--save-handler-cache", type=Path, help="new prepared-handler snapshot directory; requires one --only case")
    args = parser.parse_args()
    if not 1 <= args.finite_word_values <= 256: parser.error("finite-word limit must be 1..256")
    if args.max_pointer_contexts < 0: parser.error("pointer-context cap must be nonnegative")
    if not 0 <= args.entry_rsp < 1 << 64: parser.error("entry stack pointer must be uint64")
    if args.watch_join_bytes is not None and args.watch_join_address is None: parser.error("--watch-join-bytes requires --watch-join-address")
    if args.watch_join_related_address and args.watch_join_address is None: parser.error("related join addresses require --watch-join-address")
    if len(args.watch_join_related_address) > 16 or len(set(args.watch_join_related_address)) != len(args.watch_join_related_address): parser.error("at most 16 distinct related join addresses")
    if any(not 0 <= at <= (1 << 64) - 8 or at & 7 for at in args.watch_join_related_address): parser.error("related join addresses must be aligned uint64 words")
    if args.watch_join_bytes is None: args.watch_join_bytes = 8
    if not 1 <= args.watch_join_bytes <= 64: parser.error("watched join span must be 1..64 bytes")
    if args.watch_join_address is not None and not 0 <= args.watch_join_address <= (1 << 64) - args.watch_join_bytes:
        parser.error("watched join span must fit uint64 addresses")
    if min(args.jobs, args.wall_seconds, args.cpu_seconds, args.postprocess_seconds, args.max_evals, args.max_states, args.max_paths, args.max_read_addresses) <= 0:
        parser.error("budgets must be positive")
    if args.output.exists() and any(args.output.iterdir()): parser.error("output must be new/empty")
    args.output.mkdir(parents=True, exist_ok=True)
    args.output = args.output.resolve()
    args.bin, args.llvm_bin = args.bin.resolve(), args.llvm_bin.resolve()
    cases, support = inventory(args.registry, args.image)
    total = len(cases)
    if args.only:
        wanted = set(args.only)
        if wanted - {r["name"] for r in cases}: parser.error("unknown --only case")
        cases = [r for r in cases if r["name"] in wanted]
    if args.load_handler_cache or args.save_handler_cache:
        if len(cases) != 1: parser.error("handler snapshots require exactly one selected case")
    if args.load_handler_cache:
        args.load_handler_cache = args.load_handler_cache.resolve()
        if not (args.load_handler_cache / "manifest.json").is_file(): parser.error("handler snapshot manifest is missing")
    if args.save_handler_cache:
        args.save_handler_cache = args.save_handler_cache.resolve()
        if args.save_handler_cache.exists(): parser.error("handler snapshot output must be new")
    tool_dir = Path(__file__).resolve().parent
    tools = [args.bin / "taroo-vmcfg.exe", args.bin / "taroo-irclean.exe", args.llvm_bin / "opt.exe",
             Path(__file__), tool_dir / "lower_block_semantics.py", tool_dir / "check_block_semantics.py"]
    report = dict(schema="taroo.vmcorpus_sweep.v1", status="running", started_utc=datetime.now(timezone.utc).isoformat(),
        image=digest(args.image), registry=digest(args.registry), tools=[digest(p) for p in tools],
        active_cases_in_image=total, excluded_support_exports=support,
        configuration=dict(jobs=args.jobs, recovery_wall_limit_seconds=args.wall_seconds, recovery_cpu_limit_seconds=args.cpu_seconds,
                           postprocess_wall_limit_seconds=args.postprocess_seconds, max_evals=args.max_evals, max_states=args.max_states,
                           max_paths=args.max_paths, max_read_addresses=args.max_read_addresses, finite_word_values=args.finite_word_values, partition_image_rvas=args.partition_image_rvas, entry_rsp=hex(args.entry_rsp), profile_states=args.profile_states, profile_join_allocations=args.profile_join_allocations, profile_handler_allocations=args.profile_handler_allocations, max_pointer_contexts_per_location=args.max_pointer_contexts, split_indexed_forks=args.split_indexed_forks, failure_diagnostics=args.failure_diagnostics, watch_join_address=hex(args.watch_join_address) if args.watch_join_address is not None else None, watch_join_bytes=args.watch_join_bytes, watch_join_related_addresses=[hex(at) for at in args.watch_join_related_address]),
        machine=dict(platform=platform.platform(), logical_cpus=os.cpu_count(), processor=platform.processor()),
        methodology=["Protected DLL is read and lifted, never loaded/executed.",
                     "Every case has a new process; native preparation is cold unless an explicit bound snapshot is loaded. Filesystem cache is uncontrolled.",
                     "Wall timings include contention among configured workers; Windows CPU timings sum kernel and user time.",
                     "Limits are censored measurements, not evidence of unsupported semantics.",
                     "Checked LLVM uses the explicit initial-state interface; cleaned return projections omit observable effects and are not ABI proofs.",
                     "No sampled/source-equivalence success is inferred from CFG, semantics, or LLVM verification."],
        cases=[dict(row, status="pending", stages={}, cfg_complete=False, semantics_complete=False,
                    memory_trace_complete=False, llvm_verified=False, return_candidate=False) for row in cases])
    report["configuration"]["prepared_handlers"] = dict(
        load_manifest=digest(args.load_handler_cache / "manifest.json") if args.load_handler_cache else None,
        save_directory=str(args.save_handler_cache) if args.save_handler_cache else None)
    lock, started = threading.Lock(), time.perf_counter()
    def save():
        report["elapsed_wall_seconds"] = time.perf_counter() - started
        report["completed_cases"] = sum(r["status"] not in ("pending", "running") for r in report["cases"])
        report["coverage"] = {key: sum(bool(r[key]) for r in report["cases"]) for key in
                              ("cfg_complete", "semantics_complete", "memory_trace_complete", "llvm_verified", "return_candidate")}
        temp = args.output / "report.tmp"
        temp.write_text(json.dumps(report, indent=2), encoding="utf-8")
        replace_snapshot(temp, args.output / "report.json")
        columns = ["name", "group", "requested_level", "status", "reason", "cfg_complete", "semantics_complete", "memory_trace_complete",
                   "llvm_verified", "return_candidate", "blocks", "instructions", "outcomes", "total_wall_seconds", "total_cpu_seconds", "recovery_wall_seconds", "recovery_cpu_seconds"]
        with (args.output / "cases.csv").open("w", newline="", encoding="utf-8") as output:
            writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(report["cases"])
    def work(row):
        destination = row
        row = dict(row, stages={})  # Workers publish snapshots only under lock.
        begin = time.perf_counter()
        directory = args.output / row["name"]
        directory.mkdir()
        prefix = directory / "recovery"
        with lock:
            row["status"] = destination["status"] = "running"
            save()
        def stage(name, argv, limit):
            result = command(argv, directory / (name + ".log"), limit, args.cpu_seconds)
            row["stages"][name] = result
            if result["cutoff"]: row["reason"] = name + "_" + result["cutoff"] + "_limit"
            return not result["cutoff"] and result["exit_code"] == 0
        try:
            recovered = stage("recovery", [args.bin / "taroo-vmcfg.exe", args.image.resolve(), row["name"], prefix,
                "--memory-semantics", "--max-evals=" + str(args.max_evals), "--max-states=" + str(args.max_states),
                "--max-paths=" + str(args.max_paths), "--max-read-addresses=" + str(args.max_read_addresses),
                "--finite-word-values=" + str(args.finite_word_values),
                "--entry-rsp=" + hex(args.entry_rsp)] + (["--profile-states"] if args.profile_states else []) +
                (["--max-pointer-contexts=" + str(args.max_pointer_contexts)] if args.max_pointer_contexts else []) +
                (["--split-indexed-forks"] if args.split_indexed_forks else []) +
                (["--shared-expressions"] if args.shared_expressions else []) +
                (["--external-calls"] if args.external_calls else []) +
                (["--thread-environment"] if args.thread_environment else []) + list(args.vmcfg_arg) +
                (["--failure-diagnostics"] if args.failure_diagnostics else []) +
                (["--profile-join-allocations"] if args.profile_join_allocations else []) +
                (["--profile-handler-allocations"] if args.profile_handler_allocations else []) +
                (["--partition-image-rvas"] if args.partition_image_rvas else []) +
                (["--load-handler-cache=" + str(args.load_handler_cache)] if args.load_handler_cache else []) +
                (["--save-handler-cache=" + str(args.save_handler_cache)] if args.save_handler_cache else []) +
                (["--watch-join-address=" + hex(args.watch_join_address), "--watch-join-bytes=" + str(args.watch_join_bytes)] if args.watch_join_address is not None else []) +
                ["--watch-join-related-address=" + hex(at) for at in args.watch_join_related_address], args.wall_seconds)
            result = row["stages"]["recovery"]
            row["recovery_wall_seconds"], row["recovery_cpu_seconds"] = result["wall_seconds"], result["cpu_seconds"]
            graph_path = Path(str(prefix) + ".cfg.json")
            if graph_path.exists():
                try:
                    graph = json.loads(graph_path.read_text())
                    row.update(cfg_complete=bool(graph["exploration_complete"] and not graph["unresolved"]),
                               blocks=len(graph["blocks"]), instructions=len(graph["instructions"]), evaluations=graph.get("evaluations"),
                               unresolved=graph["unresolved"])
                except json.JSONDecodeError:
                    if not result["cutoff"]: raise
                    row["partial_export"] = "CFG JSON was incomplete when recovery was stopped."
            timing_path = Path(str(prefix) + ".timing.json")
            if timing_path.exists():
                try: row["recovery_timing"] = json.loads(timing_path.read_text())
                except json.JSONDecodeError:
                    if not result["cutoff"]: raise
                    row["partial_timing"] = True
            if result["cutoff"]:
                row["status"] = "semantics_timeout" if row["cfg_complete"] else "cfg_timeout"
                return
            if not row["cfg_complete"]:
                row["status"] = "cfg_incomplete" if graph_path.exists() else "recovery_error"
                log = Path(result["log"]).read_text(errors="replace")
                row["diagnostic_tail"] = log[-6000:]
                row["reason"] = failure_category(row.get("unresolved", []) or [log])
                return
            if not recovered:
                row["status"] = "semantics_incomplete"
                row["diagnostic_tail"] = Path(result["log"]).read_text(errors="replace")[-6000:]
                row["reason"] = failure_category([row["diagnostic_tail"]])
                return
            raw, optimized = directory / "checked.ll", directory / "checked-ssa.ll"
            projected, folded, cleaned = directory / "return-projected.ll", directory / "return-o2.ll", directory / "return-clean.ll"
            # The lowerer validates semantic/CFG coverage once and emits both
            # forms from that same parsed program, including ordered-trace status.
            if not stage("lower_checked_and_project", [sys.executable, "-B", tool_dir / "lower_block_semantics.py", prefix, raw, "--also-project", projected], args.postprocess_seconds):
                row["status"] = "llvm_lowering_failed"; return
            contract = json.loads(Path(str(raw) + ".json").read_text())
            row.update(semantics_complete=True, outcomes=contract["outcomes"],
                       memory_trace_complete=bool(contract["outcomes"]) and contract["recovery_memory_trace_complete"])
            if not stage("verify_checked", [args.llvm_bin / "opt.exe", "-passes=function(mem2reg),verify", "-S", raw, "-o", optimized], args.postprocess_seconds):
                row["status"] = "llvm_verification_failed"; return
            row["llvm_verified"] = True
            commands = [
                ("optimize_return", [args.llvm_bin / "opt.exe", "-passes=function(mem2reg),default<O2>", "-vectorize-loops=false", "-vectorize-slp=false", "-S", projected, "-o", folded]),
                ("clean_return", [args.bin / "taroo-irclean.exe", folded, cleaned])]
            for label, argv in commands:
                if not stage(label, argv, args.postprocess_seconds): row["status"] = "return_cleanup_incomplete"; return
            row["return_candidate"] = True
            row["status"] = "return_candidate_ready"
            row["candidate_ir"] = digest(cleaned)
            row["candidate_scope"] = "return/control projection under recovery preconditions; not observable-memory/ABI equivalent output"
        except Exception as error:
            row["status"] = "driver_or_export_error"
            row["reason"] = str(error)
        finally:
            row["total_wall_seconds"] = time.perf_counter() - begin
            cpus = [s["cpu_seconds"] for s in row["stages"].values() if s["cpu_seconds"] is not None]
            row["total_cpu_seconds"] = sum(cpus) if cpus else None
            with lock:
                destination.clear()
                destination.update(row)
                save()
                print(f"{report['completed_cases']}/{len(cases)} {row['name']}: {row['status']} {row['total_wall_seconds']:.2f}s wall / {row['total_cpu_seconds']}s CPU", flush=True)
    save()
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(work, row) for row in report["cases"]]
        for future in as_completed(futures): future.result()
    report["status"] = "complete"
    report["finished_utc"] = datetime.now(timezone.utc).isoformat()
    save()
    print(json.dumps(report["coverage"], indent=2), flush=True)


if __name__ == "__main__": main()
