# SPDX-License-Identifier: Apache-2.0
"""chimera-morph: control the Chimera VPN app from the command line."""
import argparse
import json
import os
import sys
import time

from . import Chimera, ChimeraError, __version__


def main() -> int:
    parser = argparse.ArgumentParser(prog="chimera-morph", description="Control the Chimera VPN app.",
                                     epilog="status, on, off, logs and restore talk to a running app: put the private address it printed in CHIMERA_URL.")
    parser.add_argument("--version", action="version", version=f"chimera-morph {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="start the app, connect, and stay on until Ctrl+C")
    run.add_argument("app", help="path of the chimera program")
    run.add_argument("profile", help="path of the .conf file")
    on = commands.add_parser("on", help="turn the VPN on")
    on.add_argument("profile", help="path of the .conf file")
    for name, text in (("off", "turn the VPN off"), ("status", "show the status as JSON"), ("logs", "show recent log lines"),
                       ("restore", "bring the internet back after the app crashed")):
        commands.add_parser(name, help=text)
    args = parser.parse_args()
    try:
        if args.command == "run":
            with Chimera.launch(args.app) as vpn:
                vpn.connect(args.profile)
                vpn.wait_healthy()
                print("VPN on. Press Ctrl+C to turn it off.", flush=True)
                try:
                    while True:
                        time.sleep(3600)
                except KeyboardInterrupt:
                    print("Turning the VPN off.")
            return 0
        address = os.environ.get("CHIMERA_URL")
        if not address:
            parser.error("set CHIMERA_URL to the private address the app printed")
        vpn = Chimera(address)
        if args.command == "on":
            vpn.connect(args.profile)
            vpn.wait_healthy()
            print("VPN on")
        elif args.command == "off":
            vpn.disconnect()
            print("VPN off")
        elif args.command == "restore":
            vpn.restore_internet()
            print("Internet restored")
        elif args.command == "logs":
            print("\n".join(vpn.logs()))
        else:
            print(json.dumps(vpn.status(), indent=2))
    except (ChimeraError, OSError, ValueError) as e:
        print(f"chimera-morph: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
