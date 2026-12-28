"""Functional test for a fork-enabled, unique-filename DMTCP build."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"

# Both user threads must be held while the checkpoint and writer stay live.
APP = """
import os, threading, time
def write(value):
    while True:
        os.write(1, value)
        time.sleep(.002)
threading.Thread(target=write, args=(b'a',)).start()
write(b'b')
"""

# Hold the first writer at publication until the next deadline has passed.
# Only this test process preloads the shim.
HOLD_RENAME = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <unistd.h>
int rename(const char *src, const char *dest) {
    int (*forward)(const char *, const char *) = dlsym(RTLD_NEXT, "rename");
    if (!forward) _exit(98);
    size_t len = strlen(dest);
    if (len >= 6 && !strcmp(dest + len - 6, ".dmtcp")) {
        static const char reached[] = "WINDOW_TEST_WRITER_READY\n";
        if (write(2, reached, sizeof(reached) - 1) < 0) _exit(99);
        for (int i = 0; i < 5000 && access("hold", F_OK) == 0; ++i)
            usleep(2000);
    }
    return forward(src, dest);
}
"""


def wait_for(proc, predicate):
    limit = time.monotonic() + 15
    while not predicate():
        if proc.poll() is not None or time.monotonic() >= limit:
            raise RuntimeError(f"Process stopped or timed out: {proc.returncode}")
        time.sleep(.002)


def run(root):
    log, progress = root / "trace", root / "progress"
    port = root / "port"
    env = {k: v for k, v in os.environ.items() if not k.startswith("DMTCP_")}
    env.update(DMTCP_EXPERIMENT_WINDOW_MS="100", DMTCP_EXPERIMENT_CHECKPOINTS="3",
               DMTCP_INCREMENTAL_CHECKPOINT="3", DMTCP_EXPERIMENT_METRICS="1")
    shim = root / "hold.so"
    subprocess.run(["cc", "-shared", "-fPIC", "-x", "c", "-", "-o", shim, "-ldl"],
                   text=True, input=HOLD_RENAME, check=True)
    (root / "hold").touch()

    def launch(binary, *args):
        with progress.open("wb") as out, log.open("wb") as err:
            return subprocess.Popen([BIN / binary, "--new-coordinator", "-p", "0",
                                     "--port-file", port, *args], cwd=root, env=env,
                                    stdout=out, stderr=err)

    def running():
        start = progress.stat().st_size
        time.sleep(.18)
        assert set(progress.read_bytes()[start:]) == set(b"ab")

    def event(name, gen):
        lines = log.read_text().splitlines(keepends=True)
        return next((list(map(int, line.split()[2:])) for line in lines
                     if line.startswith(f"{name} {gen} ") and line.endswith("\n")), None)

    proc = launch("dmtcp_launch", "--no-gzip", "--ckptdir", root,
                  "--enable-unique-checkpoint-filenames", "--with-plugin", shim,
                  sys.executable, "-c", APP)
    try:
        wait_for(proc, lambda: set(progress.read_bytes()) == set(b"ab"))
        deadline = 0
        for gen in (1, 2, 3):
            if gen > 1:
                wait_for(proc, lambda: event("DMTCP_WINDOW_STOP", gen))
                stopped, = event("DMTCP_WINDOW_STOP", gen)
                assert stopped >= deadline
                count = progress.stat().st_size
                assert set(progress.read_bytes()[before:]) == set(b"ab")
                if gen == 2:
                    wait_for(proc, lambda: "WINDOW_TEST_WRITER_READY" in log.read_text())
                    assert not list(root.rglob("*.dmtcp"))
                    (root / "hold").unlink()
                wait_for(proc, lambda: log.read_text().count("kind=writer") == gen - 1)
                time.sleep(.12)
                assert progress.stat().st_size == count
            before = progress.stat().st_size
            request = time.monotonic_ns()
            subprocess.run([BIN / "dmtcp_command", "-p", port.read_text().strip(), "-bc"],
                           cwd=root, check=True, timeout=12)
            wait_for(proc, lambda: event("DMTCP_WINDOW", gen))
            thaw, deadline = event("DMTCP_WINDOW", gen)
            stopped, = event("DMTCP_WINDOW_STOP", gen)
            assert (stopped <= request if gen > 1 else request <= stopped)
            assert max(stopped, request) < thaw
            assert deadline == (thaw + 100_000_000 if gen < 3 else 0)
        wait_for(proc, lambda: log.read_text().count("kind=writer") == 3)
        running()
        assert log.read_text().count("DMTCP_WINDOW_STOP ") == 3
        assert log.read_text().count("image_kind=delta") == 2
    finally:
        proc.kill()
        proc.wait(timeout=10)

    # Restore an intermediate generation. A stale deadline would suspend it
    # permanently without a controller after the first 100 ms.
    delta = sorted(root.rglob("*.dmtcp.delta"))[0]
    expanded = root / "expanded.dmtcp"
    subprocess.run([sys.executable, ROOT / "util/dmtcp_expand_delta.py", delta, expanded],
                   cwd=root, check=True, timeout=15)
    proc = launch("dmtcp_restart", expanded)
    try:
        wait_for(proc, lambda: progress.stat().st_size > 10)
        time.sleep(.2)
        running()
        assert "DMTCP_WINDOW" not in log.read_text()
    finally:
        proc.kill()
        proc.wait(timeout=10)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        try:
            run(root)
        except Exception:
            print((root / "trace").read_text()[-3000:], file=sys.stderr)
            raise
    print("window hold, delayed publication, final release and DL3 restart passed")
