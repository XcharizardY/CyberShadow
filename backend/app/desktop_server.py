"""Launch the loopback-only API used by the bundled Windows desktop client."""

import argparse
import os

import uvicorn


def main() -> None:
    """Serve the local API on the private loopback interface only."""
    parser = argparse.ArgumentParser(description="CyberShadow desktop API")
    parser.add_argument("--port", type=int, required=True)
    arguments = parser.parse_args()
    uvicorn.run("app.main:app", host="127.0.0.1", port=arguments.port, log_level="warning")


if __name__ == "__main__":
    main()
