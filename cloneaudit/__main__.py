"""Lets `python -m cloneaudit` behave like the console script."""

from cloneaudit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
