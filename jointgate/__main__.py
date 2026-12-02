"""产业协作联调网关的本机管理、服务和认证呼叫入口。"""

import argparse
import os
from pathlib import Path
import secrets
import sqlite3
import sys

from . import files, recovery
from .execution import worker
from .gateway import ACTIONS, LOCAL_ACTIONS, Gateway
from .network import service, trust
from .store import Database
from .values import Refusal, json_bytes


def database(command):
    command.add_argument("--db", type=Path, required=True)
    command.add_argument("--key", type=Path, required=True)


def credentials(command):
    command.add_argument("--ca", type=Path, required=True)
    command.add_argument("--cert", type=Path, required=True)
    command.add_argument("--tls-key", type=Path, required=True)
    command.add_argument("--port", type=int, required=True)


def with_output(command):
    command.add_argument("--output", type=Path)


def parser():
    top = argparse.ArgumentParser(description="产业协作联调网关")
    modes = top.add_subparsers(dest="mode", required=True)
    modes.add_parser("demo")
    create = modes.add_parser("init")
    create.add_argument("db", type=Path)
    create = modes.add_parser("create-key")
    create.add_argument("file", type=Path)
    fingerprints = modes.add_parser("fingerprint")
    fingerprints.add_argument("certificate", type=Path)
    server = modes.add_parser("serve")
    database(server)
    credentials(server)
    call = modes.add_parser("call")
    credentials(call)
    call.add_argument("action", choices=sorted(ACTIONS))
    call.add_argument("reference")
    call.add_argument("body", type=Path)
    with_output(call)
    admin = modes.add_parser("local")
    database(admin)
    admin.add_argument("action", choices=sorted(LOCAL_ACTIONS))
    admin.add_argument("--body", type=Path)
    with_output(admin)
    run = modes.add_parser("work")
    database(run)
    run.add_argument("worker")
    run.add_argument("--limit", type=int, default=1)
    run.add_argument("--bench")
    for command in ("freeze", "verify-copy", "attest-copy"):
        copy = modes.add_parser(command)
        database(copy)
        copy.add_argument("copy", type=Path)
        copy.add_argument("manifest", type=Path)
    return top


def use_output(args, value):
    if args.output is not None:
        return {"output": str(files.save_json(args.output, value)), "ok": value.get("ok", True),
                "valid": value.get("valid", True)}
    return value


def serve(gateway, args):
    summary = gateway.local("inspect", {})
    if not summary["ok"]:
        return summary
    context = trust.server(args.ca, args.cert, args.tls_key)
    with service.GatewayServer(gateway, context, args.port) as daemon:
        print(f"127.0.0.1:{daemon.port}", flush=True)
        daemon.serve_forever(poll_interval=0.1)
    return {"ok": True}


def run(args):
    if args.mode == "demo":
        from .demo import demo
        return demo()
    if args.mode == "init":
        ledger = Database(args.db)
        ledger.initialize()
        return {"db": str(ledger.path)}
    if args.mode == "create-key":
        return {"output": str(files.save(args.file, secrets.token_bytes(32)))}
    if args.mode == "fingerprint":
        return {"fingerprint": trust.read_fingerprint(args.certificate)}
    if args.mode == "call":
        config = trust.client(args.ca, args.cert, args.tls_key)
        value = service.Connection(config, args.port).call(args.action, args.reference, files.load_json(args.body))
        return use_output(args, value)
    gate = Gateway(Database(args.db), files.load(args.key, 32, private=True))
    if args.mode == "serve":
        return serve(gate, args)
    if args.mode == "local":
        return use_output(args, gate.local(args.action, files.load_json(args.body) if args.body else {}))
    if args.mode == "work":
        return worker.drain(gate, args.worker, args.limit, args.bench)
    if args.mode == "verify-copy":
        return recovery.confirm(gate, args.copy, files.load_json(args.manifest))
    if args.mode == "attest-copy":
        result = recovery.attest(gate, args.copy)
        return {"output": str(files.save_json(args.manifest, result))}
    if args.manifest.exists() or args.manifest.is_symlink():
        from .values import refuse
        refuse("exists", "签章清单输出位置已被占用")
    result = recovery.freeze(gate, args.copy)
    return {"output": str(files.save_json(args.manifest, result))}


def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)
    try:
        result = run(args)
        print(json_bytes(result).decode("utf-8"))
        return 0 if result.get("ok", True) and result.get("valid", True) else 3
    except KeyboardInterrupt:
        return 130
    except Refusal as error:
        print(json_bytes({"error": error.code, "detail": error.detail}).decode("utf-8"), file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as error:
        print(f"本机联调入口未完成（{type(error).__name__}）", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
