"""Pre-apply `.gzf` snapshot backup and safe Ghidra transaction context manager.

Before any mutating pass runs on a live Ghidra program, ``backup_program``
exports the program's SAVED database state to a packed ``.gzf`` file so the
change can always be undone even after saving.  ``guarded_transaction`` wraps
``startTransaction`` / ``endTransaction`` with ``commit = False`` by default
and checks the return value when owning the outermost transaction (never
committing unconditionally on an escaping exception).
"""
from __future__ import annotations

import os
import time
from contextlib import contextmanager

_backed = {}  # program name -> saved version of its newest snapshot


def _program_of(obj):
    """Return the Ghidra Program behind *obj* (a Program or DTM), else None."""
    if hasattr(obj, 'getDomainFile'):
        return obj
    getter = getattr(obj, 'getProgram', None)
    prog = getter() if callable(getter) else None
    return prog if prog is not None and hasattr(prog, 'getDomainFile') else None


def check_target(cp):
    """Refuse to write when ``$CLVR_PROGRAM`` / ``$BGS_PROGRAM`` names a
    different program than *cp*."""
    want = os.environ.get('CLVR_PROGRAM') or os.environ.get('BGS_PROGRAM')
    prog = _program_of(cp)
    if want and prog is not None and str(prog.getName()) != want:
        raise RuntimeError(
            'target mismatch: expected program %s but this transaction is on %s'
            % (want, prog.getName()))


def backup_program(cp, label, monitor=None):
    """Snapshot the program's SAVED state to a packed ``.gzf`` before a write.

    Set ``CLVR_BACKUP=skip`` (or ``BGS_BACKUP=skip``) to disable.
    Directory: ``$CLVR_BACKUP_DIR`` or ``$BGS_BACKUP_DIR`` (default
    ``~/.bgs_backups``).  Test fakes without ``getDomainFile`` are skipped.
    Returns the ``.gzf`` path when written, else ``None``.
    """
    if (os.environ.get('CLVR_BACKUP', '').lower() == 'skip'
            or os.environ.get('BGS_BACKUP', '').lower() == 'skip'):
        return None
    prog = _program_of(cp)
    if prog is None:
        return None
    name = str(prog.getName())
    df = prog.getDomainFile()
    if df is None:
        return None
    if hasattr(prog, 'isChanged') and prog.isChanged():
        if name in _backed:
            return None
        raise RuntimeError(
            '%s has unsaved changes; save first so the .gzf backup captures '
            'them (or set CLVR_BACKUP=skip)' % name)
    version = df.getLatestVersion() if hasattr(df, 'getLatestVersion') else 0
    if _backed.get(name) == version:
        return None
    directory = (
        os.environ.get('CLVR_BACKUP_DIR')
        or os.environ.get('BGS_BACKUP_DIR')
        or os.path.join(os.path.expanduser('~'), '.bgs_backups'))
    os.makedirs(directory, exist_ok=True)
    safe = ''.join(ch if ch.isalnum() or ch in '._-' else '_' for ch in str(label))[:60]
    path = os.path.join(
        directory, '%s.%s.%s.gzf' % (name, time.strftime('%Y%m%d-%H%M%S'), safe))
    from java.io import File
    if monitor is None:
        from ghidra.util.task import TaskMonitor
        monitor = TaskMonitor.DUMMY
    df.packFile(File(path), monitor)
    _backed[name] = version
    print('BACKUP: %s (undo: import this .gzf over the program)' % path)
    return path


@contextmanager
def guarded_transaction(cp, label: str, apply: bool = True, monitor=None):
    """Open a Ghidra transaction on *cp* when *apply* is True.

    Takes a ``.gzf`` pre-apply backup (unless skipped or already snapshotted at
    the current saved version), rolls back if an exception escapes the body,
    and verifies the commit return value when owning the outermost transaction.
    """
    if not apply:
        yield None
        return
    check_target(cp)
    backup_program(cp, label, monitor=monitor)
    had_parent = (
        hasattr(cp, 'getCurrentTransactionInfo')
        and cp.getCurrentTransactionInfo() is not None)
    tx = cp.startTransaction(label)
    commit = False
    try:
        yield tx
        commit = True
    finally:
        committed = cp.endTransaction(tx, commit)
        if commit and not had_parent and committed is False:
            raise RuntimeError('transaction %r did not commit' % (label,))
