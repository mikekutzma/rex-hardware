import contextlib
import fcntl

from .core import alias, runtime


@contextlib.contextmanager
def marker(name, purpose, exclusive=False):
    with (runtime() / f"{alias(name)}.{purpose}.lock").open("a") as f:
        if exclusive:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise OSError(f"another {purpose} owns {name}") from None
        yield f


def tool_active(f):
    try:
        fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    fcntl.flock(f, fcntl.LOCK_UN)
    return False
