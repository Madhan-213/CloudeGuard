"""Launch the dashboard or write a pair of reports without a browser."""
import argparse
import os
from pathlib import Path
import threading
import webbrowser

import uvicorn
from fastapi import HTTPException


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Enable AWS in the UI, or use AWS for --export")
    parser.add_argument("--region", help="EC2 region, e.g. ap-south-1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true", help="Open the dashboard in a browser")
    parser.add_argument("--export", type=Path, metavar="FOLDER", help="Run once and write JSON and HTML")
    args = parser.parse_args()
    os.environ["CLOUDGUARD_LIVE"] = "1" if args.live else "0"
    if args.region:
        os.environ["AWS_REGION"] = args.region

    from .main import Scan, app, render, scan

    if args.export:
        args.export.mkdir(parents=True, exist_ok=True)
        try:
            report = scan(Scan(mode="aws" if args.live else "demo"))
        except HTTPException as exc:
            parser.exit(1, exc.detail + "\n")
        for fmt in ("html", "json"):
            path = args.export / f"cloudguard-{report['mode']}-{report['id'][:8]}.{fmt}"
            path.write_text(render(report, fmt), encoding="utf-8")
            print(path.resolve())
        print(len(report["findings"]), "findings,", len(report["warnings"]), "coverage warnings")
        if report["warnings"]:
            parser.exit(2, "Incomplete audit. Review the coverage warnings.\n")
        return

    url = f"http://127.0.0.1:{args.port}"
    print(f"CloudGuard dashboard: {url}  (Ctrl+C to stop)", flush=True)
    if args.open:
        threading.Timer(1.2, webbrowser.open, args=(url,)).start()
    uvicorn.run(app, host="127.0.0.1", port=args.port, proxy_headers=False)


if __name__ == "__main__":
    main()
