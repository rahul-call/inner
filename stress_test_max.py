#!/usr/bin/env python3
"""
OS stress test - fully automatic.

Detects CPU cores, RAM, swap partitions/files and zram devices, builds a plan
that tries to take ALL of them (RAM + swap + zram), hits the OS with many kinds
of load at once, escalates while the OS is still responsive, and prints a
detailed report at the end (also saved to a text file + CSV).

Install:  pip install psutil numpy        (numpy optional but much heavier)

Typical:
  python stress_test_max.py --duration 100 --ram-percent 100 --temp-limit 1000 --profile max

Profiles:
  standard : 1 CPU worker/core + parallel RAM workers
  heavy    : 2x CPU oversubscription + page-fault storm + pipe ping-pong
             + syscall/fork churn
  max      : 4x CPU oversubscription, high worker priority, every stressor,
             disk I/O, memory workers protected from the OOM killer (Linux, root),
             and AUTO-ESCALATION: while the OS is still responsive it keeps
             adding more workers every few seconds until it stalls or hits
             --max-procs.

--duration is the time held at FULL load, counted after memory acquisition has
finished (or --alloc-timeout passed). Acquiring tens of GB takes a while and the
system is already under heavy load during that ramp-up.

Platforms: Linux, macOS and Windows (Python 3.9+). Linux gets the most detail
(zram, /proc/vmstat, OOM-kill counter, temperature via psutil). On macOS/Windows
there is no psutil temperature sensor, no zram, and no OOM-protect; macOS swap
is dynamic so free disk space is counted as potential swap.

RUN THIS IN A VM / ON A MACHINE WITH NOTHING UNSAVED. If the OS hard-freezes no
report can be printed - the CSV is fsync'd every second, so its last row shows
exactly when the OS died.
"""

import os

# One BLAS thread per worker process; we create the parallelism ourselves.
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
os.environ.setdefault("VECLIB_MAXIMUM_THREADS", "1")  # macOS Accelerate
os.environ.setdefault("NUMEXPR_NUM_THREADS", "1")

import argparse
import csv
import hashlib
import mmap
import multiprocessing as mp
import platform
import random
import re
import shutil
import sys
import tempfile
import threading
import time
import zlib
from collections import deque

import psutil

try:
    import numpy as np
except ImportError:
    np = None

PAGE = 4096
MB = 1 << 20
PF_SIZE = 64 * MB
IS_LINUX = sys.platform.startswith("linux")


# ==========================================================================
# Helpers
# ==========================================================================
def fmt(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def tune_process(nice, oom_protect):
    """Best-effort: raise priority / hide from the OOM killer (needs root/admin)."""
    if nice:
        try:
            p = psutil.Process()
            if os.name == "nt":
                p.nice(psutil.HIGH_PRIORITY_CLASS if nice < 0 else psutil.NORMAL_PRIORITY_CLASS)
            else:
                p.nice(nice)
        except Exception:
            pass
    if oom_protect and IS_LINUX:
        try:
            with open("/proc/self/oom_score_adj", "w") as f:
                f.write("-1000")
        except OSError:
            pass


# ==========================================================================
# Detection (Linux specifics are guarded - other OSes just report less)
# ==========================================================================
def cpu_model():
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def read_swaps():
    out = []
    try:
        with open("/proc/swaps") as f:
            next(f, None)
            for line in f:
                p = line.split()
                if len(p) >= 5:
                    out.append({"name": p[0], "type": p[1], "size": int(p[2]) * 1024,
                                "used": int(p[3]) * 1024, "prio": p[4]})
    except OSError:
        pass
    return out


def active_algo(s):
    m = re.search(r"\[([^\]]+)\]", s or "")
    return m.group(1) if m else (s or "?")


def read_zram():
    out = []
    base = "/sys/block"
    try:
        names = sorted(n for n in os.listdir(base) if n.startswith("zram"))
    except OSError:
        return out
    for n in names:
        d = os.path.join(base, n)

        def rd(fname):
            try:
                with open(os.path.join(d, fname)) as fh:
                    return fh.read().strip()
            except OSError:
                return ""

        info = {"name": n, "disksize": int(rd("disksize") or 0), "algo": rd("comp_algorithm"),
                "orig": 0, "compr": 0, "used": 0}
        mm = rd("mm_stat").split()
        if len(mm) >= 3:
            try:
                info["orig"], info["compr"], info["used"] = int(mm[0]), int(mm[1]), int(mm[2])
            except ValueError:
                pass
        if info["disksize"] > 0:  # skip unconfigured zram devices
            out.append(info)
    return out


def read_vmstat():
    d = {}
    try:
        with open("/proc/vmstat") as f:
            for line in f:
                k, _, v = line.partition(" ")
                try:
                    d[k] = int(v)
                except ValueError:
                    pass
    except OSError:
        pass
    return d


def read_cpu_temp():
    fn = getattr(psutil, "sensors_temperatures", None)
    if fn is None:
        return None
    try:
        temps = fn()
    except Exception:
        return None
    for name in ("coretemp", "k10temp", "zenpower", "cpu_thermal", "acpitz"):
        if temps.get(name):
            return max(t.current for t in temps[name])
    vals = [t.current for entries in temps.values() for t in entries]
    return max(vals) if vals else None


def read_cpu_freq():
    try:
        f = psutil.cpu_freq()
        return f.current if f else None
    except Exception:
        return None


def snapshot():
    try:
        dio = psutil.disk_io_counters()
    except Exception:
        dio = None
    try:
        cs = psutil.cpu_stats()
    except Exception:
        cs = None
    try:
        sw = psutil.swap_memory()
    except Exception:
        sw = None
    return {"dio": dio, "cs": cs, "sw": sw, "vmstat": read_vmstat()}


# ==========================================================================
# Stress workers
# ==========================================================================
def cpu_worker(stop, size, nice):
    """Matrix math (FMA/AVX) + transcendental floats + hashing + compression."""
    tune_process(nice, False)
    blob = os.urandom(1 << 20)
    if np is not None:
        rng = np.random.default_rng()
        a = rng.random((size, size))
        b = rng.random((size, size))
        v = rng.random(2_000_000)
        while not stop.is_set():
            c = a @ b
            a = c / (np.abs(c).max() + 1e-9)
            if stop.is_set():
                break
            np.sin(v, out=v)
            np.exp(-np.abs(v), out=v)
            zlib.compress(blob, 6)
            hashlib.sha256(blob).digest()
    else:
        x = 123456789
        small = blob[:65536]
        while not stop.is_set():
            for _ in range(200_000):
                x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
            hashlib.sha256(small).digest()
            zlib.compress(small, 6)


def mem_worker(stop, want, chunk, got_total, settled, nice, oom_protect):
    """Acquire `want` bytes in chunks (keeps whatever it can get), filled with
    INCOMPRESSIBLE data so zram/swap really have to store it, then keep
    thrashing: chunk-to-chunk copies, random page touches, random scatter/gather.
    If memory gets freed later (e.g. something was killed) it grabs more."""
    tune_process(nice, oom_protect)
    target_chunks = want // chunk
    chunks = []
    rng = random.Random()

    if np is not None:
        base = np.random.default_rng().integers(0, 256, size=chunk, dtype=np.uint8)
    else:
        base = os.urandom(chunk)

    def grab():
        k = ((len(chunks) + 1) * 4099) % chunk or 1  # different rotation per chunk
        if np is not None:
            c = np.empty(chunk, dtype=np.uint8)
            c[:k] = base[chunk - k:]
            c[k:] = base[:chunk - k]
        else:
            c = bytearray(base[chunk - k:] + base[:chunk - k])
        chunks.append(c)
        with got_total.get_lock():
            got_total.value += chunk

    while len(chunks) < target_chunks and not stop.is_set():
        try:
            grab()
        except MemoryError:
            break
    with settled.get_lock():
        settled.value += 1

    while not stop.is_set():
        if len(chunks) < target_chunks:
            try:
                grab()
            except MemoryError:
                pass
        n = len(chunks)
        if n == 0:
            time.sleep(0.5)
            continue
        for i in range(n):
            if stop.is_set():
                return
            j = rng.randrange(n)
            if np is not None:
                if j != i:
                    np.copyto(chunks[i], chunks[j])          # bandwidth
                chunks[rng.randrange(n)][::PAGE].max()       # touch every page of a random chunk
                c = chunks[rng.randrange(n)]
                idx = np.random.randint(0, chunk, size=250_000)
                c[idx] = c[idx[::-1]] ^ 0x5A                 # random scatter/gather
            else:
                if j != i:
                    chunks[i][:] = chunks[j]
                chunks[rng.randrange(n)][::PAGE]


def pagefault_worker(stop, nice):
    """Map, touch every page, unmap, repeat: stresses the VM subsystem."""
    tune_process(nice, False)
    while not stop.is_set():
        try:
            m = mmap.mmap(-1, PF_SIZE)
            for i in range(0, PF_SIZE, PAGE):
                m[i] = 1
                if (i & 0xFFFFF) == 0 and stop.is_set():
                    break
            m.close()
        except (MemoryError, OSError, ValueError):
            time.sleep(0.1)


def pipe_worker(stop, conn, starter, nice):
    """Two processes bouncing a message forever: context-switch storm."""
    tune_process(nice, False)
    try:
        if starter:
            conn.send(b"x" * 64)
        while not stop.is_set():
            if conn.poll(0.2):
                conn.send(conn.recv())
    except (EOFError, OSError):
        pass


def kernel_worker(stop, nice):
    """Syscall storm + fork/exit churn (process-table and VM-copy stress)."""
    tune_process(nice, False)
    can_fork = hasattr(os, "fork")
    while not stop.is_set():
        for _ in range(2000):
            os.getpid()
            os.stat(".")
            os.urandom(8)
        if can_fork:
            try:
                pid = os.fork()
            except OSError:
                time.sleep(0.01)
                continue
            if pid == 0:
                os._exit(0)
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass


def io_worker(stop, mb, tmpdir, nice):
    """Sequential write + fsync, random 4K sync writes, sequential read."""
    tune_process(nice, False)
    path = os.path.join(tmpdir, f"stress_io_{os.getpid()}.bin")
    data = os.urandom(MB)
    blk = os.urandom(4096)
    size = mb * MB
    try:
        while not stop.is_set():
            with open(path, "wb") as f:
                for _ in range(mb):
                    if stop.is_set():
                        break
                    f.write(data)
                f.flush()
                os.fsync(f.fileno())
            with open(path, "r+b") as f:
                for n in range(2000):
                    if stop.is_set():
                        break
                    f.seek(random.randrange(0, max(1, size - 4096)))
                    f.write(blk)
                    if n % 50 == 0:
                        f.flush()
                        os.fsync(f.fileno())
            with open(path, "rb") as f:
                while not stop.is_set() and f.read(MB):
                    pass
    except OSError:
        pass
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def spawn(procs, target, *a):
    try:
        p = mp.Process(target=target, args=a, daemon=True)
        p.start()
        procs.append(p)
        return True
    except (OSError, MemoryError, RuntimeError):
        return False


# ==========================================================================
# Responsiveness monitor: a thread that sleeps 50 ms and records every time it
# woke up late. Late wake-ups = the OS scheduler/memory manager was stalling.
# ==========================================================================
class StallMonitor(threading.Thread):
    def __init__(self, threshold=0.25):
        super().__init__(daemon=True)
        self.threshold = threshold
        self.events = []          # (seconds since start, stall length)
        self.window_max = 0.0
        self.halt = False
        self.t0 = time.monotonic()

    def run(self):
        last = time.monotonic()
        while not self.halt:
            time.sleep(0.05)
            now = time.monotonic()
            over = now - last - 0.05
            last = now
            if over > self.window_max:
                self.window_max = over
            if over >= self.threshold:
                self.events.append((now - self.t0, over))

    def pop_max(self):
        m = self.window_max
        self.window_max = 0.0
        return m


# ==========================================================================
# Report
# ==========================================================================
def build_report(c):
    L = []
    add = L.append
    ev = c["stall"].events
    longest = max((d for _, d in ev), default=0.0)
    longest_at = next((t for t, d in ev if d == longest), 0.0) if ev else 0.0
    total_stalled = sum(d for _, d in ev)
    if longest >= 10:
        verdict = f"OS FROZE (longest stall {longest:.1f}s)"
    elif longest >= 2:
        verdict = f"SEVERE STALLS (longest {longest:.1f}s) - OS survived but was badly unresponsive"
    elif longest >= 0.25:
        verdict = f"LAGGY (longest stall {longest * 1000:.0f} ms) - OS survived"
    else:
        verdict = "STAYED RESPONSIVE - no stalls over 250 ms (OS handled everything thrown at it)"

    after = c["after"]
    before = c["before"]

    def dv(k):
        return after["vmstat"].get(k, 0) - before["vmstat"].get(k, 0)

    add("=" * 64)
    add("STRESS TEST REPORT")
    add("=" * 64)
    add(f"VERDICT      : {verdict}")
    add(f"Stop reason  : {c['reason']}")
    add(f"Runtime      : {c['runtime']:.0f}s total  (ramp-up {c['ramp']:.0f}s + full-load hold {c['hold']:.0f}s)")
    add("")
    add("-- Machine --")
    add(f"OS / CPU     : {platform.system()} {platform.release()} | {cpu_model()}")
    add(f"Cores        : {c['cores']} logical / {c['phys']} physical")
    add(f"RAM          : {fmt(c['ram_total'])} total, {fmt(c['ram_avail0'])} available at start")
    add(f"Swap total   : {fmt(c['swap_total'])}  (zram devices: {len(c['zram0'])})")
    for z in c["zram0"]:
        add(f"  {z['name']}: {fmt(z['disksize'])} algo={active_algo(z['algo'])}")
    add("")
    add("-- Load applied --")
    add(f"Profile      : {c['profile']}   worker nice: {c['nice']}   OOM-protect: {c['oom_protect']}")
    add(f"Processes    : {c['spawned']} spawned, {c['min_alive']} was the lowest alive count, "
        f"{c['died']} died during test")
    add(f"Escalations  : {c['escalations']} (extra worker batches added while OS was responsive)")
    add("")
    add("-- Memory --")
    add(f"Target       : {fmt(c['target'])}   Acquired (peak): {fmt(c['got_peak'])}"
        f"   ({100 * c['got_peak'] / c['target']:.0f}% of target)" if c["target"] else "Target       : none")
    add(f"RAM used peak: {c['ram_peak']:.1f}%   lowest available: {fmt(c['avail_min'])}")
    add(f"Swap peak    : {c['swap_peak']:.1f}% ({fmt(c['swap_used_peak'])} used)")
    if c["zram0"]:
        ratio = (c["zram_orig"] / c["zram_compr"]) if c["zram_compr"] else 0
        add(f"zram peak    : {fmt(c['zram_used_peak'])} of RAM used by zram"
            f" (data {fmt(c['zram_orig'])} -> {fmt(c['zram_compr'])}, ratio {ratio:.2f}:1)")
    if after["sw"] and before["sw"]:
        add(f"Swapped      : in {fmt(after['sw'].sin - before['sw'].sin)}, out {fmt(after['sw'].sout - before['sw'].sout)}")
    if IS_LINUX:
        add(f"Major faults : {dv('pgmajfault')}   page faults: {dv('pgfault')}")
        add(f"OOM kills    : {dv('oom_kill')} process(es) killed by the kernel OOM killer")
    add("")
    add("-- CPU --")
    add(f"CPU usage    : avg {c['cpu_avg']:.1f}%  peak {c['cpu_peak']:.1f}%")
    add(f"Temperature  : peak {c['temp_peak']:.1f} C" if c["temp_peak"] else "Temperature  : no sensor available")
    if c["freq_min"] is not None:
        add(f"Frequency    : min {c['freq_min']:.0f} MHz  avg {c['freq_avg']:.0f} MHz")
    if c["load_peak"] is not None:
        add(f"Load average : peak (1 min) {c['load_peak']:.1f}")
    if after["cs"] and before["cs"]:
        add(f"Ctx switches : {after['cs'].ctx_switches - before['cs'].ctx_switches:,}   "
            f"interrupts: {after['cs'].interrupts - before['cs'].interrupts:,}")
    add("")
    add("-- Disk --")
    if after["dio"] and before["dio"]:
        add(f"Read {fmt(after['dio'].read_bytes - before['dio'].read_bytes)}, "
            f"wrote {fmt(after['dio'].write_bytes - before['dio'].write_bytes)}")
    else:
        add("not available")
    add("")
    add("-- Responsiveness (wake-up lateness of a 50 ms timer) --")
    add(f"Stalls >=250ms: {len(ev)}   >=1s: {sum(1 for _, d in ev if d >= 1)}   "
        f">=5s: {sum(1 for _, d in ev if d >= 5)}   >=10s: {sum(1 for _, d in ev if d >= 10)}")
    add(f"Longest stall : {longest:.2f}s (at t={longest_at:.0f}s)   total time stalled: {total_stalled:.1f}s")
    add("")
    add(f"CSV log      : {c['log']}")
    add("=" * 64)
    return "\n".join(L)


# ==========================================================================
# Main
# ==========================================================================
def main():
    ap = argparse.ArgumentParser(description="Automatic OS stress test")
    ap.add_argument("--duration", type=int, default=120,
                    help="seconds at FULL load, counted after memory acquisition (default 120)")
    ap.add_argument("--profile", choices=["standard", "heavy", "max"], default="heavy")
    ap.add_argument("--ram-percent", type=int, default=90,
                    help="percent of (available RAM + free swap/zram) to acquire (default 90, up to 200)")
    ap.add_argument("--no-swap", action="store_true", help="do not count swap/zram in the memory target")
    ap.add_argument("--temp-limit", type=float, default=95.0, help="abort at this CPU temp in C (0 = disabled)")
    ap.add_argument("--workers", type=int, default=0, help="override CPU worker count")
    ap.add_argument("--mem-workers", type=int, default=0, help="override RAM worker count")
    ap.add_argument("--matrix-size", type=int, default=1024)
    ap.add_argument("--io-mb", type=int, default=512, help="max disk test file per I/O worker (MB)")
    ap.add_argument("--max-procs", type=int, default=0, help="escalation cap (default cores x 20, min 64)")
    ap.add_argument("--escalate", action=argparse.BooleanOptionalAction, default=None,
                    help="add workers while OS stays responsive (default: on for max)")
    ap.add_argument("--escalate-every", type=int, default=8, help="seconds between escalation batches")
    ap.add_argument("--worker-nice", type=int, default=None,
                    help="worker priority (default: -10 for max, else 0; needs root)")
    ap.add_argument("--oom-protect", action=argparse.BooleanOptionalAction, default=None,
                    help="hide RAM workers from the Linux OOM killer (default: on for max, needs root)")
    ap.add_argument("--start-method", choices=mp.get_all_start_methods(), default=None,
                    help="multiprocessing start method (default: OS default; Windows/macOS use spawn)")
    ap.add_argument("--no-ram", action="store_true")
    ap.add_argument("--no-io", action="store_true")
    ap.add_argument("--monitor-high-priority", action="store_true")
    ap.add_argument("--alloc-timeout", type=int, default=180, help="max seconds to wait for memory acquisition")
    ap.add_argument("--countdown", type=int, default=5)
    ap.add_argument("--log", default="stress_log.csv")
    ap.add_argument("--report", default="stress_report.txt")
    args = ap.parse_args()
    if sys.version_info < (3, 9):
        sys.exit("Python 3.9 or newer is required.")
    if args.start_method:
        mp.set_start_method(args.start_method, force=True)

    # ---------------------------------------------------------------- detect
    cores = psutil.cpu_count(logical=True) or 1
    phys = psutil.cpu_count(logical=False) or cores
    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()
    swaps = read_swaps()
    zram0 = read_zram()

    prof = {
        "standard": dict(mult=1, pf=0, pairs=0, io=0, kern=0),
        "heavy":    dict(mult=2, pf=2, pairs=max(1, cores // 2), io=0, kern=max(1, cores // 4)),
        "max":      dict(mult=4, pf=4, pairs=cores, io=min(8, max(1, cores // 4)), kern=max(1, cores // 2)),
    }[args.profile]
    is_max = args.profile == "max"

    nice = args.worker_nice if args.worker_nice is not None else (-10 if is_max else 0)
    oom_protect = args.oom_protect if args.oom_protect is not None else is_max
    oom_protect = bool(oom_protect and IS_LINUX)
    escalate = args.escalate if args.escalate is not None else is_max
    max_procs = args.max_procs or max(64, cores * 20)

    workers = args.workers or cores * prof["mult"]
    pf_n, pair_n, kern_n = prof["pf"], prof["pairs"], prof["kern"]
    mem_n = 0 if args.no_ram else (args.mem_workers or max(1, min(16, cores // 2)))

    pct = max(1, min(200, args.ram_percent))
    dyn_swap = 0
    if sys.platform == "darwin" and not args.no_swap:
        # macOS creates swap files on demand, so psutil's "free swap" is ~0.
        # Count up to half of the free disk (max 2x RAM) as potential swap.
        try:
            dyn_swap = int(min(shutil.disk_usage("/").free * 0.5, vm.total * 2))
        except OSError:
            pass
    swap_free = 0 if args.no_swap else sw.free + dyn_swap
    target = max(0, (vm.available + swap_free) * pct // 100 - pf_n * PF_SIZE) if mem_n else 0
    per = target // mem_n if mem_n else 0
    chunk = max(MB, min(64 * MB, per // 4)) if per else MB

    io_n = 0 if args.no_io else prof["io"]
    tmpdir = None
    io_mb = args.io_mb
    if io_n:
        tmpdir = tempfile.mkdtemp(prefix="stress_io_")
        io_mb = int(min(args.io_mb, shutil.disk_usage(tmpdir).free * 0.5 / io_n / MB))
        if io_mb < 8:
            io_n = 0
            shutil.rmtree(tmpdir, ignore_errors=True)
            tmpdir = None

    print("=== System detected ===")
    print(f"OS          : {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"CPU         : {cpu_model()}")
    print(f"Cores       : {cores} logical / {phys} physical")
    print(f"RAM         : {fmt(vm.total)} total, {fmt(vm.available)} available")
    if swaps:
        for s in swaps:
            print(f"Swap        : {s['name']} ({s['type']}) {fmt(s['size'])}, {fmt(s['used'])} used, prio {s['prio']}")
    elif sw.total:
        print(f"Swap        : {fmt(sw.total)} total, {fmt(sw.used)} used")
    else:
        print("Swap        : none")
    for z in zram0:
        print(f"zram        : {z['name']} {fmt(z['disksize'])} algo={active_algo(z['algo'])}")
    if dyn_swap:
        print(f"Swap (macOS): dynamic swap files, counting {fmt(dyn_swap)} of free disk as potential swap")
    print(f"Temp sensor : {'OK (%.0f C now)' % read_cpu_temp() if read_cpu_temp() is not None else 'not available on this OS via psutil - use HWiNFO/Core Temp (Windows) or iStat/Macs Fan Control (macOS); --temp-limit cannot trigger'}")
    print("\n=== Plan ===")
    print(f"Start method: {mp.get_start_method()}" +
          ("  (spawn: each worker is a fresh Python start-up, so ramp-up is slower)" if mp.get_start_method() != "fork" else ""))
    print(f"Profile     : {args.profile}  (escalation {'ON' if escalate else 'off'}, cap {max_procs} processes)")
    print(f"Memory      : target {fmt(target)} = {pct}% of (available {fmt(vm.available)}"
          f"{'' if args.no_swap else ' + free swap/zram ' + fmt(swap_free)}) over {mem_n} workers, "
          f"incompressible data")
    print(f"Processes   : CPU {workers}, RAM {mem_n}, page-fault {pf_n}, pipe pairs {pair_n}, "
          f"syscall/fork {kern_n}, disk I/O {io_n}")
    print(f"Tuning      : worker nice {nice or 'default'}, OOM-protect RAM workers: {oom_protect}")
    print(f"Duration    : {args.duration}s at full load | temp limit {args.temp_limit or 'DISABLED'} C")
    if pct > 100:
        print(f"!! ram-percent {pct}% asks for MORE than exists: expect OOM kills.")
    if is_max:
        print("!! MAX profile can hard-freeze or crash the OS and the kernel may OOM-kill system processes.")
    print("Memory overhead of the worker processes themselves is NOT included in the target.")
    if args.countdown > 0:
        print(f"Save your work / use a VM. Starting in {args.countdown}s - Ctrl+C to cancel.")
        try:
            time.sleep(args.countdown)
        except KeyboardInterrupt:
            print("Cancelled.")
            if tmpdir:
                shutil.rmtree(tmpdir, ignore_errors=True)
            return

    # ----------------------------------------------------------------- run
    stop = mp.Event()
    got = mp.Value("q", 0)
    settled = mp.Value("i", 0)
    procs = []
    before = snapshot()
    stall = StallMonitor()
    reason = "duration reached"
    spawn_ok = True

    stats = dict(cpu=[], ram=[], swap=[], swap_used=[], freq=[], load=[], avail=[], alive=[])
    peak_temp = 0.0
    zram_peak = (0, 0, 0)  # used, orig, compr
    got_peak = 0
    escalations = 0
    ramp = 0.0
    hold = 0.0
    start = time.monotonic()
    runtime = 0.0

    def spawn_batch(n_cpu, n_pf, n_pairs, n_io, n_kern):
        ok = True

        def sp(target_fn, *a):
            nonlocal ok
            if ok:
                ok = spawn(procs, target_fn, *a)

        for _ in range(n_cpu):
            sp(cpu_worker, stop, args.matrix_size, nice)
        for _ in range(n_pf):
            sp(pagefault_worker, stop, nice)
        for _ in range(n_pairs):
            c1, c2 = mp.Pipe()
            sp(pipe_worker, stop, c1, True, nice)
            sp(pipe_worker, stop, c2, False, nice)
        for _ in range(n_io):
            sp(io_worker, stop, io_mb, tmpdir, nice)
        for _ in range(n_kern):
            sp(kernel_worker, stop, nice)
        return ok

    try:
        stall.start()
        expected_settled = 0
        for _ in range(mem_n):
            if spawn(procs, mem_worker, stop, per, chunk, got, settled, nice, oom_protect):
                expected_settled += 1
        spawn_ok = spawn_batch(workers, pf_n, pair_n, io_n, kern_n)
        if not spawn_ok:
            print("\n(process limit reached while starting workers)")

        if args.monitor_high_priority:
            tune_process(-10, oom_protect)  # after spawning so children don't inherit it
        elif oom_protect:
            tune_process(0, True)           # keep the monitor alive so we get a report

        print(f"Running {len(procs)} stress processes. Ctrl+C to stop early.\n")

        recent = deque(maxlen=3)
        hold_start = None
        last_esc = None
        alive = len(procs)

        with open(args.log, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["phase", "elapsed_s", "cpu_percent", "cpu_temp_c", "cpu_freq_mhz",
                        "ram_percent", "ram_available_mb", "swap_percent", "swap_used_mb",
                        "zram_used_mb", "load_1m", "max_stall_ms", "alive_workers",
                        "total_workers", "mem_acquired_mb"])
            while True:
                time.sleep(1)
                now = time.monotonic()
                elapsed = now - start
                max_stall = stall.pop_max()
                recent.append(max_stall)

                cpu = psutil.cpu_percent(interval=None)
                temp = read_cpu_temp()
                freq = read_cpu_freq()
                vmem = psutil.virtual_memory()
                smem = psutil.swap_memory()
                zr = read_zram()
                z_used = sum(z["used"] for z in zr)
                try:
                    load = os.getloadavg()[0]
                except (AttributeError, OSError):
                    load = None
                alive = sum(p.is_alive() for p in procs)
                got_now = got.value
                got_peak = max(got_peak, got_now)

                if hold_start is None and (settled.value >= expected_settled or elapsed >= args.alloc_timeout):
                    hold_start = now
                    ramp = elapsed
                    last_esc = now
                phase = "hold" if hold_start else "ramp"
                hold = (now - hold_start) if hold_start else 0.0

                stats["cpu"].append(cpu)
                stats["ram"].append(vmem.percent)
                stats["swap"].append(smem.percent)
                stats["swap_used"].append(smem.used)
                stats["avail"].append(vmem.available)
                stats["alive"].append(alive)
                if freq:
                    stats["freq"].append(freq)
                if load is not None:
                    stats["load"].append(load)
                if temp is not None:
                    peak_temp = max(peak_temp, temp)
                if z_used > zram_peak[0]:
                    zram_peak = (z_used, sum(z["orig"] for z in zr), sum(z["compr"] for z in zr))

                w.writerow([phase, f"{elapsed:.0f}", cpu,
                            "" if temp is None else f"{temp:.1f}",
                            "" if freq is None else f"{freq:.0f}",
                            vmem.percent, f"{vmem.available / MB:.0f}", smem.percent,
                            f"{smem.used / MB:.0f}", f"{z_used / MB:.0f}",
                            "" if load is None else f"{load:.2f}",
                            f"{max_stall * 1000:.0f}", alive, len(procs), f"{got_now / MB:.0f}"])
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass

                print(f"\r[{phase} {elapsed:5.0f}s] CPU {cpu:5.1f}%  "
                      f"Temp {'%.0f C' % temp if temp is not None else 'n/a':>6}  "
                      f"RAM {vmem.percent:4.1f}%  Swap {smem.percent:4.1f}%  "
                      f"Got {fmt(got_now)}  Stall {max_stall * 1000:5.0f}ms  "
                      f"Procs {alive}/{len(procs)}  ", end="", flush=True)

                if args.temp_limit and temp is not None and temp >= args.temp_limit:
                    reason = f"THERMAL LIMIT hit ({temp:.0f} C >= {args.temp_limit:.0f} C)"
                    break
                if alive == 0:
                    reason = "all workers died (OOM-killed?)"
                    break
                if hold_start and hold >= args.duration:
                    break

                # ---- auto-escalation: OS still responsive? add more load ----
                if (escalate and spawn_ok and hold_start and len(recent) == 3 and max(recent) < 0.3
                        and now - last_esc >= args.escalate_every and len(procs) + cores + 3 <= max_procs):
                    spawn_ok = spawn_batch(cores, 1, 1, 0, 1)
                    escalations += 1
                    last_esc = now
                    recent.clear()
                    stall.pop_max()

    except KeyboardInterrupt:
        reason = "stopped by user"
    finally:
        runtime = time.monotonic() - start
        if hold == 0.0 and ramp == 0.0:
            ramp = runtime
        stop.set()
        stall.halt = True
        for p in procs:
            p.join(timeout=3)
        for p in procs:
            if p.is_alive():
                p.terminate()
        for p in procs:
            if p.is_alive():
                p.join(timeout=1)
                if p.is_alive():
                    p.kill()
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)

        after = snapshot()

        def avg(x):
            return sum(x) / len(x) if x else 0.0

        ctx = dict(
            stall=stall, before=before, after=after, reason=reason, runtime=runtime, ramp=ramp, hold=hold,
            cores=cores, phys=phys, ram_total=vm.total, ram_avail0=vm.available, swap_total=sw.total,
            zram0=zram0, profile=args.profile, nice=nice or "default", oom_protect=oom_protect,
            spawned=len(procs), min_alive=min(stats["alive"]) if stats["alive"] else 0,
            died=len(procs) - (stats["alive"][-1] if stats["alive"] else 0),
            escalations=escalations, target=target, got_peak=got_peak,
            ram_peak=max(stats["ram"], default=0.0), avail_min=min(stats["avail"], default=0),
            swap_peak=max(stats["swap"], default=0.0), swap_used_peak=max(stats["swap_used"], default=0),
            zram_used_peak=zram_peak[0], zram_orig=zram_peak[1], zram_compr=zram_peak[2],
            cpu_avg=avg(stats["cpu"]), cpu_peak=max(stats["cpu"], default=0.0), temp_peak=peak_temp,
            freq_min=min(stats["freq"]) if stats["freq"] else None, freq_avg=avg(stats["freq"]),
            load_peak=max(stats["load"]) if stats["load"] else None, log=args.log,
        )
        report = build_report(ctx)
        print("\n\n" + report)
        try:
            with open(args.report, "w") as rf:
                rf.write(report + "\n")
            print(f"Report saved to: {args.report}")
        except OSError:
            pass


if __name__ == "__main__":
    mp.freeze_support()
    main()
