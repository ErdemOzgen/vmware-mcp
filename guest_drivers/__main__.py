import argparse
from pathlib import Path

from vmcontrol.errors import Fault

from .service import serve


def main():
    parser = argparse.ArgumentParser(description="Run only inside an enrolled interactive VMware guest")
    parser.add_argument("--enrolled-guest", required=True, type=Path)
    try:
        serve(parser.parse_args().enrolled_guest)
    except Fault as exc:
        parser.exit(2, exc.message + "\n")
    except Exception:  # noqa: BLE001 - prevent provider details from reaching the client
        parser.exit(
            2, "Guest service stopped. Check local VMware identity, enrollment, private files and TLS.\n"
        )


if __name__ == "__main__":
    main()
