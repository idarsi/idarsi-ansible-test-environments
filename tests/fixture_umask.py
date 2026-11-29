"""Keep in-process CLI tests from exporting process policy to other fixtures."""

from functools import wraps
import os


def current_umask():
    previous = os.umask(0o077)
    os.umask(previous)
    return previous


def preserve_umask(function):
    """Restore the caller after the test, not during the production entrypoint."""
    @wraps(function)
    def wrapped(*args, **kwargs):
        previous = current_umask()
        try:
            return function(*args, **kwargs)
        finally:
            os.umask(previous)
    return wrapped
