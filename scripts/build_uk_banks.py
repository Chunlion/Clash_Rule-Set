"""Backward-compatible entry point for the general rule-set builder."""

from build_rules import *  # noqa: F401,F403
from build_rules import main


if __name__ == "__main__":
    main()
