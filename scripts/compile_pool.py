"""One bounded pool for the compiler processes of all targets.

A single clang++ call with many sources compiles them one after another, so a
target built alone (sanitizer builds) kept one core busy for minutes. Every
target now hands its files to this pool: at most one compiler per CPU thread
runs, no matter how many targets are built. Each file is compiled with the same
flags as before, so the objects (and the linked program) stay the same.
"""
import os
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, FIRST_EXCEPTION, wait
from pathlib import Path

# Driver options that only matter for linking (unused-argument warnings with -c).
LINK_ONLY = frozenset({"-s", "-static", "-static-libstdc++", "-municode"})

# Threads start on first use. Only compiler processes run here: a pool task never
# waits for another one, so target threads blocking on their files cannot deadlock.
_POOL = ThreadPoolExecutor(max_workers=os.cpu_count() or 1, thread_name_prefix="compile")


def run_all(commands, root, env=None):
    """Runs the commands in the pool and returns their results in the given order.

    If one fails, commands that have not started are dropped, running ones are
    awaited (nothing writes objects afterwards), and the first failure in the
    given order is raised."""
    futures = [_POOL.submit(subprocess.run, command, check=True, capture_output=True,
                            cwd=root, env=env) for command in commands]
    wait(futures, return_when=FIRST_EXCEPTION)
    if any(f.done() and f.exception() for f in futures):
        for future in futures:
            future.cancel()
        wait(futures)
        raise next(f.exception() for f in futures if not f.cancelled() and f.exception())
    return [future.result() for future in futures]


def object_names(sources, suffix):
    """Object file name per source; refuses two sources that would share one."""
    names = [Path(source).stem + suffix for source in sources]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise ValueError("sources with the same file name: " + ", ".join(duplicates))
    return names


def largest_first(sources, root):
    """Indices of the sources, largest file first: a long compile that starts
    last would leave the other cores idle at the end."""
    return sorted(range(len(sources)), key=lambda i: -(Path(root) / sources[i]).stat().st_size)


def compile_sources(command, sources, obj_dir, root):
    """Compiles the .cpp entries of `sources` with the flags of the link command
    `command`. Returns the link inputs (objects in place of the sources, other
    entries unchanged) and the compiler's stderr per file, both in source order."""
    shutil.rmtree(obj_dir, ignore_errors=True)
    obj_dir.mkdir(parents=True)
    cpp = [source for source in sources if source.endswith(".cpp")]
    objects = dict(zip(cpp, (str(obj_dir / name) for name in object_names(cpp, ".o"))))
    flags = [arg for arg in command if arg not in LINK_ONLY]
    order = largest_first(cpp, root)
    results = run_all([flags + ["-c", cpp[i], "-o", objects[cpp[i]]] for i in order], root)
    stderr = dict(zip(order, (r.stderr for r in results)))
    return [objects.get(source, source) for source in sources], [stderr[i] for i in range(len(cpp))]
