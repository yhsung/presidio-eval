from __future__ import annotations

import argparse
from pathlib import Path
from typing import Optional

import uvicorn

from .app import create_app
from .config import load_settings


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Presidio Stage-2 NER sidecar")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--config", type=Path, default=None)
    args = parser.parse_args(argv)

    settings = load_settings(args.config)
    app = create_app(settings)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
