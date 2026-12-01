"""Whole-output pins for mutation testing (the pca-java AuthorizePinnedTest scheme). Two kinds of group, each hashed and
compared with testdata/base-pinned.tsv:

  fuzz:<mod>.<fn>  one function (or every method of one constructible class) defined in atlas_pca.<mod>, called with a
                   fixed matrix of junk arguments; the projected result or exception (type + message) of every call.
  oracle:<name>    every case of the shared TS-generated base oracles replayed through its Python twin, the WHOLE result pinned
                   (the diff tests compare the reference's projection only); authorize() results are captured in full.

The behaviour itself is held to the TypeScript reference by the diff / vector tests; these pins make any change to any
branch observable, so a mutant that changes an output dies. They run where the mutation job runs (Linux, CPython 3.12,
PYTHONHASHSEED=0 so set order is reproducible) and skip elsewhere. A new or changed group fails with
`PINNED <group> <hash>`: review the change, then copy the line into the file (tab separated)."""
import contextlib
import copy
import ctypes
import dataclasses
import hashlib
import importlib
import json
import math
import os
import pkgutil
import re
import signal
import sys
import threading
import time
import types

import pytest

import atlas_pca

HERE = os.path.dirname(os.path.abspath(__file__))
PLAIN_PINS = os.path.join(HERE, "testdata", "base-pinned.tsv")
NATIVE_PINS = os.path.join(HERE, "testdata", "base-pinned-native.tsv")
# two environments, two pin files. The plain one (ci.yml: no native libraries) is base-pinned.tsv. The mutation job builds every native library
# of the opt-in modules (its env sets each *_REQUIRED flag), and a function that reaches one (abe.setup raises Bls12LibraryMissing without libblst,
# returns random keys with it) has another outcome: there the pins are base-pinned-native.tsv, which has a line for EVERY plain group (one that
# reuses the plain hash where the rows are the same in both environments)
NATIVES = all(os.environ.get(k) == "1" for k in ("PCA_PAIRING_REQUIRED", "PCA_FHE_SEAL_REQUIRED", "ATLAS_PCA_LIBFNDSA_REQUIRED",
                                                 "ATLAS_PCA_LIBLWEOT_REQUIRED", "ATLAS_PCA_LIBPCAZK_REQUIRED"))
PINS = NATIVE_PINS if NATIVES else PLAIN_PINS
ACTIVE = sys.platform.startswith("linux") and sys.version_info[:2] == (3, 12) and os.environ.get("PYTHONHASHSEED") == "0"
pytestmark = pytest.mark.skipif(not ACTIVE, reason="pins are recorded on Linux / CPython 3.12 / PYTHONHASHSEED=0 (the mutation job, and ci.yml without natives)")

# never fuzzed: web adapters and the HTTP server (they bind frameworks / sockets), the package root (re-exports)
# pq_backends: its outcomes depend on which backend an earlier test loaded (differed between the full and the solo run)
SKIP_MODULES = {"django", "fastapi", "server", "__init__", "pq_backends", "_native_smoke"}  # _native_smoke asserts the wheel carries every native library at import
# targets whose outcomes carry a memory address / ctypes handle, a random draw, or depend on which native library an earlier test loaded (the
# full run and the solo run printed different hashes): they cannot be pinned
SKIP_TARGETS = {"a2a_card._key", "frost._sodium", "kem._sodium", "kem._x25519", "kem._x25519_base", "mpc_libcrypto.Libcrypto",
                "mpc_libcrypto.MlKem768", "mpc_libcrypto._import_libctx", "mpc_libcrypto.lib", "progress._setkey",
                "wallet_population.randomized_response", "zk._groth16_verify", "zk_native.verify",
                "durable_state._proc_start_of"}  # the last reads /proc of the runner (a start time that differs per run)
SKIP_NAME = re.compile(r"mutmut|ǁ|^(serve|main|run_server)")


def _load_pins(path=None):
    path = path or PINS
    if not os.path.exists(path):
        return {}
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line and not line.startswith("#"):
                g, h = line.split("\t")
                out[g] = h
    return out


_ADDR = re.compile(r"0x[0-9a-fA-F]+")
_MUT = re.compile(r"x_(\w+?)__mutmut_(?:orig|\d+)")
_ARITY = re.compile(r"[\w.<>]+\(\) (takes|missing|got)")


_TMP = re.compile(r"/tmp/pytest-of-[^/]+/pytest-\d+/[^/\s'\"]+")
_ROOTS = sorted({os.path.dirname(os.path.dirname(os.path.abspath(atlas_pca.__file__))), HERE}, key=len, reverse=True)


def _msg(s):
    """Text without what differs between a plain and a mutmut-trampolined run: addresses, function names in Python's own
    arity errors, the checkout / mutants / temporary directories."""
    for r in _ROOTS:
        s = s.replace(r, "<root>")
    return _ARITY.sub(r"f() \1", _MUT.sub(r"\1", _ADDR.sub("0x?", _TMP.sub("<tmp>", s))))


def P(v, depth=0):
    """A JSON-able, address-free projection of any value."""
    if depth > 8:
        return "<deep>"
    if v is None or isinstance(v, (bool, int, str)):
        return _msg(v) if isinstance(v, str) else v
    if isinstance(v, float):
        return repr(v) if (math.isnan(v) or math.isinf(v) or v == 0) else v
    if isinstance(v, ctypes.CDLL):
        return "<CDLL>"  # its vars carry the dlopen handle (an address), the resolved path and whichever functions earlier tests cached: differ per run
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {"$b": bytes(v).hex()}
    if isinstance(v, dict):
        return {"$d": sorted(([json.dumps(P(k, depth + 1), sort_keys=True), P(x, depth + 1)] for k, x in v.items()), key=lambda kv: kv[0])}
    if isinstance(v, (list, tuple)):
        return [P(x, depth + 1) for x in v]
    if isinstance(v, (set, frozenset)):
        return {"$s": sorted(json.dumps(P(x, depth + 1), sort_keys=True) for x in v)}
    if isinstance(v, BaseException):
        return {"$e": type(v).__name__, "m": _msg(str(v)), "code": P(getattr(v, "code", None), depth + 1)}
    if isinstance(v, (types.FunctionType, types.MethodType, types.BuiltinFunctionType, type, types.ModuleType)) or callable(v) and not hasattr(v, "__dict__"):
        return "<callable>"
    if dataclasses.is_dataclass(v):
        return {"$t": type(v).__name__, "f": {f.name: P(getattr(v, f.name, None), depth + 1) for f in dataclasses.fields(v)}}
    if hasattr(v, "__dict__"):
        return {"$t": type(v).__name__, "f": {k: P(x, depth + 1) for k, x in sorted(vars(v).items()) if not callable(x) or hasattr(x, "__dict__")}}
    if hasattr(v, "__slots__"):
        return {"$t": type(v).__name__, "f": {k: P(getattr(v, k, None), depth + 1) for k in v.__slots__ if isinstance(k, str)}}
    return "<%s>" % type(v).__name__


# Per-case memory cap. One case (a fuzzed call, up to 100x the time budget when it times out) must not be able to take the runner: while it
# runs, RLIMIT_AS is its address space at entry plus MEM_CAP_MB. Normal cases peak well under 1 GB above entry (the whole stats run sits at
# 3.5-4.7 GB in total, mostly the imported modules), so 2 GB is clear headroom. An over-allocation is its own failure kind (never a pinned
# outcome, never a timeout): the test fails with a `::error::` line naming the group.
# shortcut: native (ctypes) allocations that abort instead of returning NULL are not caught; the conftest mutant cap has the same limit.
MEM_CAP_MB = int(os.environ.get("PCA_PIN_CASE_MEM_MB", "2048"))


class _OverCap(BaseException):  # not Exception: a fail-closed catch in the SDK must not turn it into a refusal row
    pass


@contextlib.contextmanager
def _mem_cap():
    import resource
    with open("/proc/self/status") as f:
        vm = next(int(line.split()[1]) for line in f if line.startswith("VmSize:")) * 1024
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    cap = vm + MEM_CAP_MB * 1024 * 1024
    if soft != resource.RLIM_INFINITY and soft < cap:
        yield  # an outer, tighter cap (the mutant run's) already holds
        return
    resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))


def _over_cap_fail(group):
    pytest.fail("::error::pin %s exceeded the %d MB per-case memory cap (over-allocation, not a timeout and not a pinned outcome)"
                % (group, MEM_CAP_MB), pytrace=False)


class _Timeout(BaseException):  # not Exception: the SDK's fail-closed catches would turn it into a refusal row ("pack: timeout")
    pass


def _on_alarm(_sig, _frame):
    raise _Timeout("timeout")


_NONDET = []


def _call(fn, args, limit=0.5, runs=2):
    """Run fn(*args) `runs` times on fresh copies; the projected outcome, '<nondeterministic>' when the runs differ."""
    outs = []
    for _ in range(runs):
        r = _once(fn, args, limit)
        for mult in (10, 100):
            if r == ["timeout"]:
                # a slow runner, not a hang: a timeout is pinned only when it repeats at 100x the limit (50 s). A cubic target on a 64-item
                # grid (agent_native.check_caution_monotone) finishes in a few seconds, so its pin flipped between runner speeds at 0.5 s / 5 s
                try:
                    r = _once(fn, args, limit * mult)
                except _OverCap:
                    # already past the time budget and still growing: it never finishes, like the reference on the same input (a 2**64 range
                    # walk). A case that was within budget and then over-allocates is not caught here and stays its own failure
                    r = ["timeout"]
        outs.append(json.dumps(r, sort_keys=True))
    if len(set(outs)) == 1:
        return outs[0]
    _NONDET.append([o[:300] for o in outs])  # the two differing outcomes, shown by _check's failure text
    return '"<nondeterministic>"'


def _once(fn, args, limit):
    main = threading.current_thread() is threading.main_thread()
    a = copy.deepcopy(args)
    if main:
        signal.setitimer(signal.ITIMER_REAL, limit)
    try:
        with _mem_cap():
            r = fn(*a)
        if isinstance(r, contextlib._GeneratorContextManager):
            # a @contextmanager generator refuses a wrong-arity call only on entering it under mutmut's lazy generator trampoline (at the call
            # in the plain run): entering inside this try records the same outcome in both modes (the arity text is normalised by _msg)
            with r:
                pass
            r = "<context entered and exited>"
        r = ["ok", P(r)]
    except _Timeout:
        r = ["timeout"]
    except MemoryError:
        if main:
            signal.setitimer(signal.ITIMER_REAL, 0)
        raise _OverCap()
    except (KeyboardInterrupt, RecursionError):
        raise  # a crash is never a pinned outcome: under a mutant it must surface as a run error (conftest.py), not a kill
    except BaseException as e:  # noqa: BLE001 - the refusal (type and text) is what is pinned
        if main:
            signal.setitimer(signal.ITIMER_REAL, 0)  # disarm before serialising: P(e) runs in the except handler, where a fired ITIMER_REAL (wall-clock, so it trips under heavy parallel load) would escape uncaught
        r = ["raise", P(e)]
    finally:
        if main:
            signal.setitimer(signal.ITIMER_REAL, 0)
    return r


V = [None, True, False, 0, 1, -1, 2 ** 64, 1.5, -0.0, float("nan"), float("inf"), "", "x", "1", "a.b.c", "AAAA", "L1",
     "-----BEGIN CERTIFICATE-----\nAQI=\n-----END CERTIFICATE-----", b"", b"\x00\x01", bytes(64), [], [None], ["x", 1], {},
     {"v": 1}, {"v": 1, "kind": "x", "id": "x", "sig": "AAAA", "alg": "ed25519"}, [{}]]


def _arg_sets():
    n = len(V)
    out = [()] + [(v,) for v in V]
    for a, step in ((2, 1), (3, 2), (4, 4)):
        for i in range(0, n, step):
            out.append(tuple(V[(i + 7 * j) % n] for j in range(a)))
    return out


ARGS = _arg_sets()
METHOD_ARGS = [()] + [(v,) for v in V] + [(V[i], V[(i + 7) % len(V)]) for i in range(0, len(V), 2)]


class _Frozen:
    """Constant clocks, a scratch working directory and every atlas_pca module's globals restored afterwards (a fuzzed
    setter must not leak into later calls or tests)."""

    def __init__(self, tmp):
        self.tmp = tmp

    def __enter__(self):
        del _NONDET[:]
        self.saved_time = (time.time, time.time_ns, time.monotonic, time.monotonic_ns, time.perf_counter)
        time.time = lambda: 1_800_000_000.0
        time.time_ns = lambda: 1_800_000_000_000_000_000
        time.monotonic = lambda: 1000.0
        time.monotonic_ns = lambda: 1_000_000_000_000
        time.perf_counter = lambda: 1000.0
        self.cwd = os.getcwd()
        # the new-thread stack size is process-wide: goal_kernel._set_big_stack (fuzzed here) sets 512 MiB and never restores it, so every
        # later target's threads each reserved 512 MiB of address space, which the per-case RLIMIT_AS cap refuses after 3 threads
        # ("can't start new thread" in store_conformance_runner._parallel / profiles._race)
        self.stack = threading.stack_size()
        os.chdir(self.tmp)
        self.old = signal.signal(signal.SIGALRM, _on_alarm) if threading.current_thread() is threading.main_thread() else None
        self.globals = []
        for m in list(sys.modules.values()):
            if getattr(m, "__name__", "").startswith("atlas_pca"):
                d = vars(m)
                snap = {}
                for k, x in d.items():
                    if isinstance(x, dict):
                        snap[k] = (x, dict(x))
                    elif isinstance(x, list):
                        snap[k] = (x, list(x))
                    elif isinstance(x, set):
                        snap[k] = (x, set(x))
                self.globals.append((d, dict(d), snap))
        return self

    def __exit__(self, *_exc):
        (time.time, time.time_ns, time.monotonic, time.monotonic_ns, time.perf_counter) = self.saved_time
        os.chdir(self.cwd)
        threading.stack_size(self.stack)
        if self.old is not None:
            signal.signal(signal.SIGALRM, self.old)
        for d, before, snap in self.globals:
            for k in [k for k in d if k not in before]:
                del d[k]
            d.update(before)
            for k, (obj, content) in snap.items():
                if isinstance(obj, dict):
                    obj.clear(); obj.update(content)
                elif isinstance(obj, list):
                    obj[:] = content
                else:
                    obj.clear(); obj.update(content)
        return False


def _modules():
    return sorted(m.name for m in pkgutil.iter_modules(atlas_pca.__path__) if m.name not in SKIP_MODULES)


def _own(mod):
    fns, classes = [], []
    for name, obj in sorted(vars(mod).items()):
        if SKIP_NAME.search(name) or getattr(obj, "__module__", None) != mod.__name__:
            continue
        if isinstance(obj, types.FunctionType):
            fns.append((name, obj))
        elif isinstance(obj, type) and not issubclass(obj, BaseException):
            classes.append((name, obj))
    return fns, classes


def _targets():
    out = []
    for m in _modules():
        fns, classes = _own(importlib.import_module("atlas_pca." + m))
        out += ["%s.%s" % (m, n) for n, _ in fns] + ["%s.%s" % (m, n) for n, _ in classes]
    return [t for t in out if t not in SKIP_TARGETS]


def _fuzz(target):
    """One function's (or one class's) outcomes over the junk matrix: a mutant re-runs only the groups that reach it."""
    modname, name = target.split(".", 1)
    obj = getattr(importlib.import_module("atlas_pca." + modname), name)
    rows = []
    if isinstance(obj, types.FunctionType):
        for args in ARGS:
            rows.append([len(args), _call(obj, args)])
            if '"timeout"' in rows[-1][1]:
                break  # a call that hangs on junk: the rest of its matrix would take minutes
        if any(out == '"<nondeterministic>"' for _, out in rows):
            # it draws randomness: two runs of a low-entropy output (a 1-byte token) agree 1 time in 256 and flipped the pin,
            # so each agreeing row is re-checked over 8 runs (a 1-byte collision then has odds 2^-56)
            # shortcut: class methods keep 2 runs; extend this re-check to them if a randomized method's pin ever flips
            rows = [[n, out if out == '"<nondeterministic>"' or '"timeout"' in out else _call(obj, ARGS[i], runs=8)]
                    for i, (n, out) in enumerate(rows)]
        return rows
    cls, made = obj, None
    for args in METHOD_ARGS[:12]:
        try:
            cls(*copy.deepcopy(args))
        except BaseException as e:  # noqa: BLE001
            if isinstance(e, (KeyboardInterrupt, MemoryError, RecursionError)):
                raise
            rows.append(["init", json.dumps(P(e), sort_keys=True)])
            continue
        made = args
        break
    if made is None:
        return rows
    for mname in sorted(n for n in dir(cls) if not n.startswith("__") and not SKIP_NAME.search(n)):
        if not callable(getattr(cls, mname, None)):
            continue
        for margs in METHOD_ARGS:
            def call(*a, _m=mname):
                return getattr(cls(*copy.deepcopy(made)), _m)(*a)
            rows.append([mname, len(margs), _call(call, margs)])
            if '"timeout"' in rows[-1][2]:
                break
    return rows


def _digest(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def _check(group, rows):
    h = _digest(rows)
    want = _load_pins().get(group)
    if want != h:
        pytest.fail("PINNED\t%s\t%s  (%d rows; was %s)\nrows: %s\ndiffering runs: %s"
                    % (group, h, len(rows), want, json.dumps(rows, sort_keys=True), json.dumps(_NONDET)))


TARGETS = _targets() if ACTIVE else []  # importing every module needs the optional dependencies


@pytest.mark.parametrize("target", TARGETS)
def test_fuzz_pinned(target, tmp_path):
    try:
        with _Frozen(str(tmp_path)):
            rows = _fuzz(target)
    except _OverCap:
        _over_cap_fail("fuzz:" + target)
    _check("fuzz:" + target, rows)


# mesh is not pinned: every mesh result (MeshVerdict ok/reason/hop, a reason string or None, a bool, the effective-authority
# map) is exactly what test_base_mesh_diff already compares with the reference, and replaying its 16,431 cases cost ~11 min
# per mutant that reached it (shard 6 of 41916404655 ran out of time).
ORACLES = ["actionregistry", "actions", "approval", "argprov", "authorize", "caveatlang", "provgate", "sigstore", "undo"]
ORACLE_LIMIT = 300.0  # s per case: only for a hang. The slowest reference case takes ~2 s plain, far longer under mutmut's stats tracing


def _oracle_fns():
    out = []
    for name in ORACLES:
        out += [(name, fn) for fn in sorted(importlib.import_module("test_base_%s_diff" % name).MAP)]
    return out


ORACLE_FNS = _oracle_fns() if ACTIVE else []


def _oracle_rows(name, fn):
    """One reference function's cases, each run ONCE (the reference is deterministic; the pin itself catches a flip). A group
    per function so a mutant re-runs only the groups that reach it; the first timeout fails at once (a hung mutant)."""
    import base_oracle

    t = importlib.import_module("test_base_%s_diff" % name)
    rows = []
    captured = []
    z = getattr(t, "Z", None)
    real = getattr(z, "authorize", None) if name == "authorize" else None
    if real is not None:
        def recording(*a, **k):
            r = real(*a, **k)
            captured.append(P(r))
            return r
        z.authorize = recording
    try:
        call = t.MAP[fn][0] if isinstance(t.MAP[fn], tuple) else t.MAP[fn]
        for c in t.CASES.get(fn, []):
            del captured[:]
            out = _call(call, tuple(base_oracle.dec(c["args"])), limit=ORACLE_LIMIT, runs=1)
            if out == '["timeout"]':
                pytest.fail("oracle case %s %s ran over %s s (a hang)" % (fn, c["name"], ORACLE_LIMIT))
            rows.append([fn, c["name"], out, list(captured)])
    finally:
        if real is not None:
            z.authorize = real
    return rows


@pytest.mark.parametrize("name,fn", ORACLE_FNS)
def test_oracle_pinned(name, fn, tmp_path):
    try:
        with _Frozen(str(tmp_path)):
            rows = _oracle_rows(name, fn)
    except _OverCap:
        _over_cap_fail("oracle:%s.%s" % (name, fn))
    if rows:
        _check("oracle:%s.%s" % (name, fn), rows)


def test_timeout_is_not_swallowed_by_a_fail_closed_catch():
    assert not issubclass(_Timeout, Exception)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="RLIMIT_AS")
def test_memory_cap_kills_an_over_allocating_case_and_names_it():
    """Test of the guard: a case allocating far past the cap must surface as _OverCap and as a named `::error::` failure, and the
    limit must be lifted again afterwards (so a guard that never fires, or never lets go, cannot pass)."""
    import resource
    before = resource.getrlimit(resource.RLIMIT_AS)
    with pytest.raises(_OverCap):
        _once(lambda: bytearray((MEM_CAP_MB + 1024) * 1024 * 1024), (), 30.0)  # virtual only: the allocation is refused, not made
    assert resource.getrlimit(resource.RLIMIT_AS) == before
    with pytest.raises(pytest.fail.Exception, match=r"^::error::pin fuzz:x\.y exceeded"):
        _over_cap_fail("fuzz:x.y")
    assert _once(lambda: bytearray(1 << 20)[:1], (), 30.0) == ["ok", {"$b": "00"}]
    # a case within its time budget that over-allocates is a failure, not a timeout
    with pytest.raises(_OverCap):
        _call(lambda: bytearray((MEM_CAP_MB + 1024) * 1024 * 1024), (), runs=1)
    # a case that already timed out and then over-allocates on the longer re-run never finishes: pinned as a timeout
    state = {"n": 0}

    def slow_then_grow():
        state["n"] += 1
        if state["n"] == 1:
            time.sleep(1.0)
        return bytearray((MEM_CAP_MB + 1024) * 1024 * 1024)
    assert _call(slow_then_grow, (), limit=0.05, runs=1) == '["timeout"]'


def test_no_stale_pins():
    groups = {"fuzz:" + t for t in TARGETS} | {"oracle:%s.%s" % nf for nf in ORACLE_FNS}
    assert not (set(_load_pins()) - groups), sorted(set(_load_pins()) - groups)


@pytest.mark.skipif(not NATIVES, reason="the native pins are checked where the native libraries are built")
def test_native_pins_cover_every_plain_pin():
    """Until base-pinned-native.tsv is filled (the NEWPIN lines of the mutation job) this fails, naming what is missing: never a silent skip."""
    missing = sorted(set(_load_pins(PLAIN_PINS)) - set(_load_pins(NATIVE_PINS)))
    assert not missing, "%d plain pin(s) without a native pin, e.g. %s" % (len(missing), missing[:10])
