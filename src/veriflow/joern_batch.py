"""Several packaged profile queries against one shared CPG in one Joern JVM; discovery only."""

import hashlib
import re
from pathlib import Path
from uuid import uuid4

from veriflow import joern, joern_cpg, joern_profiles
from veriflow.domain import VeriFlowError

HEADER = "@main def exec(cpgFile: String, outFile: String) = {"
BATCH_LANGUAGES = {"java", "python", "javascript", "typescript", "go", "c", "cpp"}
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
NAME = re.compile(r"q[0-9]{1,3}")


def batchable(binding):
    """A packaged-shape query with no hook: its body can run as a function of the batch."""
    if binding.hooks or binding.language not in BATCH_LANGUAGES:
        return False
    text = joern_profiles.read_query(binding).decode("utf-8")
    lines = text.rstrip().splitlines()
    return bool(lines) and lines[0].strip() == HEADER and lines[-1].strip() == "}"


def script(queries):
    """One script: load the CPG once, then run each query body as its own function.

    Each body keeps its text; a local no-op importCpg shadows the console one, so the CPG is
    not loaded again. A query that throws writes only its error class, and the others go on.
    """
    parts = [
        "@main def exec(cpgFile: String, outDir: String) = {",
        "  importCpg(cpgFile)",
    ]
    names = []
    for position, raw in enumerate(queries):
        lines = raw.decode("utf-8").rstrip().splitlines()
        name = f"q{position}"
        names.append(name)
        parts += [
            f"  def {name}(cpgFile: String, outFile: String): Any = {{",
            "    def importCpg(path: String): Unit = ()",
            *("  " + line for line in lines[1:-1]),
            "  }",
        ]
    runs = ", ".join(f'("{name}", {name} _)' for name in names)
    parts += [
        f"  for ((name, run) <- Seq[(String, (String, String) => Any)]({runs})) {{",
        '    try run(cpgFile, s"$outDir/$name.json")',
        "    catch {",
        "      case error: Throwable =>",
        "        java.nio.file.Files.writeString(",
        '          java.nio.file.Path.of(s"$outDir/$name.error"), error.getClass.getName)',
        "    }",
        "  }",
        "}",
        "",
    ]
    return "\n".join(parts)


def run_batch(store, home, cpg, cpg_sha256, bindings, timeout, heap_mb):
    """Run the bindings' queries in one JVM against a published shared CPG.

    Returns binding name -> precomputed output for discover, for each query that produced
    one; a query that failed or wrote nothing is left out, so its profile runs on its own.
    """
    home = Path(home).resolve(strict=True)
    if not (home / "lib" / f"io.joern.joern-cli-{joern.VERSION}.jar").is_file():
        raise VeriFlowError("Expected pinned Joern version layout not found")
    if joern_cpg.file_sha256(Path(cpg)) != cpg_sha256:
        raise VeriFlowError("Shared CPG changed before the batch")
    queries = [joern_profiles.read_query(binding) for binding in bindings]
    text = script(queries)
    root = store.root / "scans" / f"batch-{uuid4()}"
    out = root / "out"
    out.mkdir(parents=True, mode=0o700)
    (root / "batch.sc").write_text(text)
    batch_sha256 = hashlib.sha256(text.encode()).hexdigest()
    try:
        joern.stage(
            [
                str(home / "joern"),
                f"-J-Xmx{joern_cpg.heap_flag(heap_mb)}",
                "--script",
                str(root / "batch.sc"),
                "--param",
                f"cpgFile={cpg}",
                "--param",
                f"outDir={out}",
            ],
            root,
            "batch_analyze",
            min(3600, timeout * len(bindings)),
        )
    except VeriFlowError:
        # Each profile then runs its own analyze; the batch is only a faster path.
        return {}, {"batch_sha256": batch_sha256, "state": "failed", "root": str(root)}
    if joern_cpg.file_sha256(Path(cpg)) != cpg_sha256:
        raise VeriFlowError("Shared CPG changed during the batch")
    outputs, failed = {}, []
    for position, (binding, raw) in enumerate(zip(bindings, queries, strict=True)):
        path = out / f"q{position}.json"
        if not path.is_file() or path.stat().st_size > MAX_OUTPUT_BYTES:
            failed.append(binding.name)
            continue
        outputs[binding.name] = {
            "path": str(path),
            "query_sha256": hashlib.sha256(raw).hexdigest(),
            "cpg_sha256": cpg_sha256,
            "batch_sha256": batch_sha256,
            "batch_root": str(root),
        }
    return outputs, {
        "batch_sha256": batch_sha256,
        "state": "completed",
        "root": str(root),
        "profiles": [b.name for b in bindings],
        "fell_back": failed,
    }
