import argparse
import os
import sys

import common_io as io
import security  # noqa: F401


def approve_message(envelope, supervisor_id, found):
    raise NotImplementedError("approve_message")


def run_approve(args):
    if not os.path.isfile(args.input_file):
        raise io.UsageError("input file not found")
    found = {"order_id": ""}
    try:
        try:
            envelope = io.read_json(args.input_file)
        except OSError as exc:
            raise io.UsageError("cannot read the input file: %s" % exc)
        except ValueError:
            raise io.Reject("INVALID_FORMAT")
        outgoing = approve_message(envelope, args.id, found)
    except io.Reject as exc:
        if os.path.isfile(args.output_file):
            os.remove(args.output_file)
        io.write_result(args.result_file, "REJECTED", found["order_id"], exc.reason)
        io.write_log("Supervisor", "approve", found["order_id"], "REJECTED", exc.reason)
        return 1
    io.write_json(args.output_file, outgoing)
    io.write_result(args.result_file, "APPROVED", found["order_id"], "")
    io.write_log("Supervisor", "approve", found["order_id"], "APPROVED", "")
    return 0


def run_reject(args):
    if not os.path.isfile(args.input_file):
        raise io.UsageError("input file not found")
    io.write_result(args.result_file, "REJECTED", "", "")
    io.write_log("Supervisor", "reject", "", "REJECTED", "")
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="supervisor.py")
    commands = parser.add_subparsers(dest="command", required=True)
    approve = commands.add_parser("approve")
    approve.add_argument("input_file")
    approve.add_argument("output_file")
    approve.add_argument("result_file")
    approve.add_argument("--id", required=True)
    reject = commands.add_parser("reject")
    reject.add_argument("input_file")
    reject.add_argument("result_file")
    reject.add_argument("--id", required=True)
    args = parser.parse_args(argv)
    try:
        return run_approve(args) if args.command == "approve" else run_reject(args)
    except io.UsageError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
