#!/usr/bin/env bash
# mutmut-prepare.sh: the mutmut config + mutants every mutation job starts from (the stats job and each shard MUST end up with
# the same setup.cfg, or mutmut's config fingerprint differs and a shard re-collects the stats it downloaded).
#  - mutmut runs the tests from mutants/: the corpus they read sits next to them, and EVERY top-level test module (a test
#    file missing from also_copy never runs against the mutants: 57 were)
#  - the mutants are generated here, before any memory cap (libcst parsing the biggest modules hit MemoryError under it)
set -euo pipefail
python - <<'PY'
import glob, re
s = open("setup.cfg").read()
listed = set(re.findall(r"^\s+(\S+)$", s.split("also_copy=", 1)[1].split("do_not_mutate=", 1)[0], re.M))
extra = ["conformance"] + sorted(f for f in glob.glob("*.py") if f not in listed and f != "setup.py")  # every top-level module: the tests and the helpers they import
print("also_copy +", extra)
s = s.replace("also_copy=\n", "also_copy=\n" + "".join(f"    {f}\n" for f in extra), 1)
open("setup.cfg", "w").write(s)
PY
# --config-only: just the setup.cfg edit above (a shard that unpacks the stats job's prepared mutants/ needs the same config, nothing else)
[ "${1:-}" = --config-only ] && exit 0
# -u: mutmut prints each file as its worker starts it, so a run that dies names the file it was on
PCA_SCRIPTS="$(cd "$(dirname "$0")" && pwd)" python -u - <<'PY'
import glob, os, re, sys
from multiprocessing import set_start_method
from mutmut.__main__ import create_mutants
from mutmut.mutation import file_mutation as fm
sys.path.insert(0, os.environ["PCA_SCRIPTS"])
import mutmut_extra  # the statement / guard / decorated-function mutants mutmut itself never makes
import mutmut.__main__ as mutmut_main
own = (fm.deep_replace, fm.render_and_collect_line_spans)
mutmut_extra.install()
mine = (fm.deep_replace, fm.render_and_collect_line_spans)
# the path-sharing deep_replace and the recording render must give exactly what mutmut's own give (code and line index), and
# the chunked syntax check must pass that code and, with one def line broken (same length), fail at that line: every source file under 8 KB,
# with every class split into members (CHUNK_LINES 0) so that path is exercised too
small = sorted(f for f in glob.glob("atlas_pca/**/*.py", recursive=True) if os.path.getsize(f) < 8192)
chunk, mutmut_extra.CHUNK_LINES = mutmut_extra.CHUNK_LINES, 0
for f in small:
    src = open(f, encoding="utf-8").read()
    fm.deep_replace, fm.render_and_collect_line_spans = own
    want = fm.mutate_file_contents(f, src)
    fm.deep_replace, fm.render_and_collect_line_spans = mine
    got = fm.mutate_file_contents(f, src)
    if (got.code, got.line_span_by_function_name) != (want.code, want.line_span_by_function_name):
        sys.exit(f"mutmut_extra renders {f} differently from mutmut 3.8.1")
    mutmut_main.ast.parse(got.code)
    lines = got.code.split("\n")
    bad = max((i for i, x in enumerate(lines) if re.match(r"\s*(async\s+)?def \w+__mutmut_\d+\(", x)), default=None)  # a mutant copy's def line
    if bad is None:
        continue
    body = lines[bad].lstrip()
    lines[bad] = lines[bad][:len(lines[bad]) - len(body)] + "'" + " " * (len(body) - 1)  # an unterminated string, same length (the recorded layout still applies)
    try:
        mutmut_main.ast.parse("\n".join(lines))
        sys.exit(f"the chunked syntax check passed {f} with line {bad + 1} broken")
    except SyntaxError as e:
        if e.lineno != bad + 1:
            sys.exit(f"the chunked syntax check put the error broken in at line {bad + 1} of {f} at line {e.lineno}")
mutmut_extra.CHUNK_LINES = chunk
print(f"mutmut_extra: same mutants and line index as mutmut's, chunked syntax check right, on {len(small)} files", flush=True)
from mutmut.utils.file_utils import copy_also_copy_files, copy_src_dir, setup_source_paths
set_start_method("fork", force=True)  # importing mutmut already set a context
os.makedirs("mutants", exist_ok=True)
copy_src_dir(); copy_also_copy_files(); setup_source_paths()
# one worker: two forked libcst workers over the biggest modules exhausted the 16 GB runner, which then lost its runner ("shutdown signal")
print("pre-generated:", create_mutants(1))
PY
# every data directory the tests read next to their own __file__ must have been copied into mutants/ whole (mutmut copies only what also_copy
# lists: test-data was missing, so test_aggsig_kat and every other corpus reader died collecting against the mutants). A new top-level
# directory fails here until it is in also_copy or IGNORED with the reason no test reads it.
python - <<'PY'
import os, sys
IGNORED = {"atlas_pca": "the mutated source", "mutants": "the output", "__pycache__": "bytecode",
           "examples": "sample server, no test reads files from it", "native": "C sources built by the natives job, the tests load the built libraries from env paths",
           "packages": "the flagship layout (fetch --layout); from mutants/ base_oracle.flagship_path reads the same files through $MONO, and fails under CI if absent"}
def files(d):
    return sorted(os.path.relpath(os.path.join(r, f), d) for r, _, fs in os.walk(d) for f in fs if "__pycache__" not in r)
bad = []
for d in sorted(os.listdir(".")):
    if not os.path.isdir(d) or d.startswith(".") or d.endswith(".egg-info") or d in IGNORED or not files(d):
        continue
    if files(d) != (files("mutants/" + d) if os.path.isdir("mutants/" + d) else None):
        bad.append(d)
if bad or not os.path.isdir("mutants/test-data") or not os.path.isdir("mutants/testdata"):
    sys.exit(f"::error::data directories missing or incomplete in mutants/ (add them to setup.cfg also_copy): {bad}")
print("data directories copied whole into mutants/")
PY
# every shipped source file, subdirectories included, must have mutants, except one mutmut cannot mutate: mutmut mutates only
# function bodies, so a module of imports, a docstring and data assignments (no def, class, lambda or module-level logic) has none.
# Module-level logic outside any function is unmutatable, so it is a failure unless listed in SCRIPT with why no suite runs it.
python - <<'PY'
import ast, glob, os, sys
SCRIPT = {"atlas_pca/_native_smoke.py": "packaging smoke script run against an installed platform wheel (python -m), never imported by the suite"}
def nothing_to_mutate(src):
    t = ast.parse(src)
    if any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)) for n in ast.walk(t)):
        return False
    doc = lambda n: isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)
    return all(isinstance(n, (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign)) or doc(n) for n in t.body)
# self-test (negative controls): only import/docstring/data modules are exempt
for src, want in [("", True), ('"""d"""\nimport os\nX = {"a": 1}\nY: int = 2\n', True), ("def f():\n    return 1\n", False),
                  ("class C:\n    x = 1\n", False), ("F = lambda: 1\n", False), ("import os\nif os.name:\n    X = 1\n", False),
                  ("import os\nassert os.sep\n", False), ("import os\nos.getcwd()\n", False)]:
    if nothing_to_mutate(src) != want:
        sys.exit(f"::error::mutation plan self-test: {src!r} classified {'exempt' if not want else 'mutatable'}")
files = sorted(glob.glob("atlas_pca/**/*.py", recursive=True))
for f, why in SCRIPT.items():
    if f not in files or "__mutmut_" in open("mutants/" + f, encoding="utf-8").read() or not why:
        sys.exit(f"::error::stale SCRIPT exemption {f}: it is gone or now has mutants")
exempt = {f for f in files if f in SCRIPT or nothing_to_mutate(open(f, encoding="utf-8").read())}
bad = [f for f in files if f not in exempt and (not os.path.exists("mutants/" + f) or "__mutmut_" not in open("mutants/" + f, encoding="utf-8").read())]
if bad or len(exempt) == len(files):
    sys.exit(f"::error::source files with no mutants (the shards would not run): {bad or 'no mutatable source files found'}")
print(f"mutation plan covers all {len(files) - len(exempt)} mutatable source files; nothing to mutate in {sorted(exempt)}")
PY
# every native library the natives job built must exist and load from the mutants' copy of the source: a module whose library is missing
# skips its tests, so its mutants would be untested (or, as for the FN-DSA producer cases, run against the wrong backend)
python - <<'PY'
import os, sys
sys.path.insert(0, "mutants")
bad = [f"{k}={v}" for k, v in sorted(os.environ.items())
       if (k.startswith("ATLAS_PCA_LIB") or k in ("PCA_BLST_LIB", "PCA_LIBCRYPTO", "PCA_WASMTIME_HOST_BIN")) and not k.endswith("_REQUIRED") and not os.path.isfile(v)]
if bad or not os.environ.get("ATLAS_PCA_LIBFNDSA"):
    sys.exit(f"::error::native libraries missing (natives job env not exported?): {bad or 'ATLAS_PCA_LIBFNDSA unset'}")
from atlas_pca import fndsa_native
if not fndsa_native.available():
    sys.exit("::error::libfndsa does not load from mutants/")
print("native libraries present; libfndsa loads from mutants/")
PY
