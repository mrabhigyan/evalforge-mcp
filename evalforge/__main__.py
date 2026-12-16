"""Allow `python -m evalforge <command>` invocation."""

from evalforge.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
