"""CLI entry point: python -m sentinel [--once|--selftest] [--mock|--live]."""

import argparse
import logging
import sys

from .agent import SentinelAgent


def main() -> int:
    ap = argparse.ArgumentParser(prog="sentinel", description="Sentinel Agent — 7-layer self-defending security agent")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--mock", action="store_true", help="force mock mode (default)")
    mode.add_argument("--live", action="store_true", help="live mode (needs API credentials)")
    ap.add_argument("--once", action="store_true", help="run a single cycle and exit")
    ap.add_argument("--selftest", action="store_true", help="mock cycle + vendor health checks")
    ap.add_argument("--config", default="config/sentinel.json")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s", datefmt="%H:%M:%S")

    agent = SentinelAgent(config_path=args.config)
    if args.live:
        agent.cfg["mode"] = "live"
        agent.mock = False
    if args.mock:
        agent.cfg["mode"] = "mock"
        agent.mock = True

    if args.selftest:
        return agent.selftest()
    if args.once:
        agent.run_cycle()
        return 0
    agent.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
