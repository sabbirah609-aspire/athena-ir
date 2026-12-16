"""Minimal CLI entry point."""

from __future__ import annotations

import argparse

from athena_ir.demo import main as demo_main


def main() -> None:
    parser = argparse.ArgumentParser(prog="athena-ir")
    parser.add_argument("command", nargs="?", default="demo", choices=["demo"])
    args = parser.parse_args()
    if args.command == "demo":
        demo_main()


if __name__ == "__main__":
    main()
