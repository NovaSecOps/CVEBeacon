"""Block network and scheduler access before test collection."""

import os
from pathlib import Path
from shutil import which
import socket
import sys
import tempfile


def blocked(*args, **kwargs):
    raise AssertionError("deterministic tests must not access the network")


def guard_scheduler(directory):
    """Intercept even bound runners and commands with their own system PATH."""
    commands = {"crontab", "systemctl", "schtasks", "loginctl"}
    root = Path(directory)
    temporary = root.parent.resolve()

    def check(event, args):
        if event not in ("subprocess.Popen", "os.exec", "os.posix_spawn"):
            return
        executable, argv, *cwd, env = args
        if executable is None:  # Windows passes a command line.
            executable = argv.split('"')[1] if argv.startswith('"') else argv.split()[0]
        program = os.fsdecode(executable)
        name = os.path.basename(program).lower().removesuffix(".exe")
        if name not in commands:
            return
        base = os.fsdecode(cwd[0] if cwd and cwd[0] else "")
        path = os.pathsep.join(os.path.join(base, p) for p in os.get_exec_path(env))
        target = os.path.join(base, program) if os.path.dirname(program) else which(program, path=path)
        # Windows can select a system executable before searching PATH.
        if target and (os.name != "nt" or os.path.isabs(program)):
            resolved = Path(target).resolve()
            if resolved.is_relative_to(temporary) and resolved.parent != root.resolve():
                return
        (root / "blocked").write_text(name, encoding="utf-8")
        raise AssertionError(f"offline tests must use a fake scheduler for {name}")

    sys.addaudithook(check)
    return commands


if __name__ == "__main__":
    socket.socket.connect = blocked
    socket.socket.connect_ex = blocked
    socket.getaddrinfo = blocked
    import pytest

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        commands = guard_scheduler(directory)
        # Python children inherit the hook. Shell children find the blockers on PATH.
        (root / "sitecustomize.py").write_text(
            f"import runpy\nrunpy.run_path({__file__!r})['guard_scheduler']({directory!r})\n",
            encoding="utf-8",
        )
        if os.name == "posix":
            for name in commands:
                script = root / name
                script.write_text(
                    '#!/bin/sh\necho "${0##*/}" > "${0%/*}/blocked"\necho "scheduler blocked: $0" >&2\nexit 1\n',
                    encoding="utf-8", newline="\n",
                )
                script.chmod(0o700)
        for key in ("PATH", "PYTHONPATH"):
            os.environ[key] = directory + (os.pathsep + os.environ[key] if os.environ.get(key) else "")

        @pytest.hookimpl(wrapper=True)
        def pytest_runtest_makereport(item, call):
            # A child or the dashboard may have caught or ignored the failure.
            report = yield
            marker = root / "blocked"
            if os.path.isfile(marker):
                name = marker.read_text(encoding="utf-8").strip()
                marker.unlink()
                report.outcome = "failed"
                report.longrepr = f"offline tests must use a fake scheduler for {name}\n{report.longrepr or ''}"
            return report

        raise SystemExit(pytest.main(sys.argv[1:], plugins=[sys.modules[__name__]]))
