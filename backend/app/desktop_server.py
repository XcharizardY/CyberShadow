"""Launch the API and built React client for the loopback-only Windows desktop shell."""

import argparse
import os

import uvicorn


def main() -> None:
    """Serve the desktop UI and API on the private loopback interface only."""
    parser = argparse.ArgumentParser(description="CyberShadow desktop API")
    parser.add_argument("--port", type=int, required=True)
    arguments = parser.parse_args()
    os.environ.setdefault("CYBERSHADOW_FRONTEND_DIST", os.path.join(os.path.dirname(__file__), "frontend"))
    uvicorn.run("app.main:app", host="127.0.0.1", port=arguments.port, log_level="warning")


if __name__ == "__main__":
    main()
