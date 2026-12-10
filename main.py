"""CLI entrypoint for launching NetSentinel Hybrid NIDS."""

from __future__ import annotations

import argparse
import os
import sys
import uvicorn

from netsentinel.app import create_app


def main() -> None:
    parser = argparse.ArgumentParser(description="NetSentinel Hybrid NIDS")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    args = parser.parse_args()

    if args.host not in {"127.0.0.1", "localhost", "::1"} and not os.environ.get("NETSENTINEL_API_TOKEN"):
        print(
            "[WARNING] Binding to a non-loopback address without NETSENTINEL_API_TOKEN set. "
            "Set NETSENTINEL_API_TOKEN and NETSENTINEL_ALLOWED_HOSTS before exposing NetSentinel.",
            file=sys.stderr,
        )

    app = create_app()
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
