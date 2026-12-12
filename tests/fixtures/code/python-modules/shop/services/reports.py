"""A service a view calls, which calls a helper in a third module."""
from ..dao import shell


def export(kind):
    return shell.run_report(f"reports/{kind}.sh")
