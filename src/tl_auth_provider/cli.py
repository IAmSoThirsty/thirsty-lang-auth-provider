"""Bootstrap the owned lab and start a loopback-only service."""
import argparse
import logging
import sqlite3
import sys
import time

from .core import LIMIT, Denial, Gate, connection, decode, init, registration, wire
from .http import Loopback


def main(argv=None):
    parser = argparse.ArgumentParser(description="Thirsty-Lang loopback OAuth fixture")
    parser.add_argument("--runtime",default="thirsty")
    commands = parser.add_subparsers(dest="command",required=True)
    commands.add_parser("contract")
    setup = commands.add_parser("init")
    setup.add_argument("--workspace",required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--workspace",required=True)
    serve.add_argument("--port",type=int,default=0)
    serve.add_argument("--fixture-time",type=int)
    args = parser.parse_args(argv)
    # OAuthLib DEBUG can include credentials and tokens. The fixture suppresses it.
    logging.getLogger("oauthlib").disabled = True
    logging.getLogger("oauthlib").setLevel(logging.CRITICAL)
    try:
        if args.command == "init":
            raw = sys.stdin.buffer.read(LIMIT+1)
            if len(raw) > LIMIT:
                raise Denial("invalid_bootstrap",400)
            init(args.workspace,decode(raw))
            result = {"ok":True}
        elif args.command == "contract":
            result = registration()
        else:
            if not 0 <= args.port <= 65535 or (args.fixture_time is not None and not 0 <= args.fixture_time <= 2**32):
                raise Denial("invalid_request",400)
            connection(args.workspace).close()
            clock = time.time if args.fixture_time is None else lambda: args.fixture_time
            with Loopback(args.workspace,Gate(args.runtime),args.port,clock) as server:
                print(wire({"origin":server.origin,"callback":server.callback}).decode(),flush=True)
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    pass
            return 0
        print(wire(result).decode())
        return 0
    except Denial as err:
        code = err.code
    except (ValueError,UnicodeError,RecursionError):
        code = "invalid_request"
    except (OSError,sqlite3.Error):
        code = "fixture_unavailable"
    print(wire({"error":code}).decode())
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
