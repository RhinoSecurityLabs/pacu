#!/usr/bin/env python3
"""Shell-less runtime bootstrap for Pacu inside a distroless container.

Pacu is an interactive AWS exploitation CLI (``python -m pacu``).  Two of
its behaviours break a shell-less, non-root (65532:65532), TTY-less
container:

1.  Its SQLAlchemy/SQLite session store lives in
    ``$XDG_DATA_HOME/pacu/sqlite.db``.  Pacu only creates the
    ``pacu_session`` table (and the rest of the schema) when the database
    file is absent.  If a partial or empty file exists, the first
    ``migrations()`` call fails with
    ``sqlite3.OperationalError: no such table: pacu_session``.
    This wrapper validates every candidate database and deletes the
    broken ones so Pacu performs its own first-run schema creation.

2.  When no session exists Pacu asks for a session name via ``input()``
    and the REPL then blocks on ``input()`` again.  Without a TTY that
    raises ``EOFError`` and the container exits with code 1.  We run Pacu
    as a child process whose stdin is a pipe owned by this wrapper,
    pre-seed it with a default session name and keep the pipe open
    forever, so ``input()`` blocks instead of hitting EOF.

No shell, no TTY, and no root privileges are required at any point.
"""

import os
import select
import signal
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

LOG_PREFIX = '[dg_bootstrap]'
SESSION_TABLE = 'pacu_session'
DEFAULT_SESSION_INPUT = b'default\n'


def log(message):
    try:
        print(f'{LOG_PREFIX} {message}', file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass


def _home():
    return Path(os.environ.get('HOME') or '/tmp')


def _data_root():
    xdg = os.environ.get('XDG_DATA_HOME')
    if xdg:
        return Path(xdg)
    return _home() / '.local' / 'share'


def _pacu_data_dirs():
    candidates = [
        _data_root() / 'pacu',
        _home() / '.local' / 'share' / 'pacu',
        _home() / '.pacu',
        Path('/tmp/.local/share/pacu'),
        Path('/tmp/.pacu'),
    ]
    unique = []
    for candidate in candidates:
        if candidate not in unique:
            unique.append(candidate)
    return unique


def ensure_directories():
    for value in (
        os.environ.get('HOME'),
        os.environ.get('TMPDIR') or '/tmp',
        os.environ.get('XDG_DATA_HOME'),
        os.environ.get('XDG_CONFIG_HOME'),
        os.environ.get('XDG_CACHE_HOME'),
    ):
        if not value:
            continue
        try:
            Path(value).mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            log(f'could not create directory {value}: {exc}')
    for directory in _pacu_data_dirs():
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            log(f'could not create directory {directory}: {exc}')


def _iter_database_files(base):
    patterns = ('*.db', '*.sqlite', '*.sqlite3',
                '*/*.db', '*/*.sqlite', '*/*.sqlite3')
    for pattern in patterns:
        try:
            matches = sorted(base.glob(pattern))
        except OSError:
            continue
        for match in matches:
            yield match


def is_usable_database(path):
    """True when *path* is a SQLite file that already has the Pacu schema."""
    try:
        if not path.is_file() or path.stat().st_size < 512:
            return False
        connection = sqlite3.connect(str(path), timeout=1)
        try:
            rows = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                (SESSION_TABLE,),
            ).fetchall()
        finally:
            connection.close()
        return bool(rows)
    except (sqlite3.Error, OSError, ValueError) as exc:
        log(f'treating {path} as unusable pacu database: {exc}')
        return False


def sanitise_databases():
    """Drop half-initialised databases so Pacu builds its own schema."""
    for base in _pacu_data_dirs():
        if not base.is_dir():
            continue
        for path in list(_iter_database_files(base)):
            if is_usable_database(path):
                log(f'keeping existing pacu database {path}')
                continue
            for suffix in ('', '-wal', '-shm', '-journal'):
                target = Path(str(path) + suffix)
                try:
                    if target.exists():
                        target.unlink()
                        log(f'removed unusable pacu database file {target}')
                except OSError as exc:
                    log(f'could not remove {target}: {exc}')


def _child_command():
    python = sys.executable or '/app/venv/bin/python'
    if not Path(python).exists():
        python = '/app/venv/bin/python'
    return [python, '-u', '-m', 'pacu']


def _seed_stdin(proc):
    """Answer Pacu's first-run session prompt, forwarding piped input if any."""
    payload = b''
    try:
        try:
            ready, _, _ = select.select([sys.stdin], [], [], 0.3)
        except (OSError, ValueError, TypeError):
            ready = []
        if ready:
            payload = os.read(sys.stdin.fileno(), 4096)
    except (OSError, ValueError, AttributeError, TypeError) as exc:
        log(f'could not probe stdin: {exc}')
        payload = b''

    if not payload:
        payload = DEFAULT_SESSION_INPUT

    try:
        proc.stdin.write(payload)
        proc.stdin.flush()
        log('seeded pacu stdin with the default session name')
    except (BrokenPipeError, OSError, ValueError) as exc:
        log(f'could not write to pacu stdin: {exc}')


def _relay_stdin(proc):
    try:
        fd = sys.stdin.fileno()
    except (AttributeError, OSError, ValueError, TypeError):
        return
    while True:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            return
        if not chunk:
            # Never close proc.stdin: doing so would make Pacu's REPL hit
            # EOFError and exit with a traceback.
            return
        try:
            proc.stdin.write(chunk)
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            return


def main():
    ensure_directories()
    try:
        sanitise_databases()
    except Exception as exc:  # keep the container alive, but say what happened
        log(f'database sanitisation failed: {exc!r}')

    command = _child_command()
    log('launching: ' + ' '.join(command))

    try:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=None,
            stderr=None,
        )
    except OSError as exc:
        log(f'failed to launch pacu: {exc}')
        return 1

    def _forward(signum, _frame):
        try:
            proc.send_signal(signum)
        except (ProcessLookupError, OSError):
            pass

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT):
        try:
            signal.signal(sig, _forward)
        except (OSError, ValueError):
            pass

    _seed_stdin(proc)
    threading.Thread(
        target=_relay_stdin,
        args=(proc,),
        daemon=True,
        name='stdin-relay',
    ).start()

    returncode = 0
    while True:
        try:
            returncode = proc.wait()
            break
        except KeyboardInterrupt:
            continue

    if returncode < 0:
        returncode = 128 - returncode

    log(f'pacu exited with code {returncode}')
    return returncode


if __name__ == '__main__':
    sys.exit(main())
