import argparse
import sys

import common_io as io
import security


def create_message(order, supervisor_id):
    if not isinstance(order, dict):
        raise io.UsageError("order must be a JSON object")
    employee_id = order.get("employee_id")
    private_key = security.load_private_key("employee", employee_id)
    supervisor_key = security.load_public_key("supervisor", supervisor_id)
    signature = security.sign(private_key, order)
    inner = {"order": order, "employee_signature": signature}
    return security.seal(inner, supervisor_key)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="employee.py")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("input_file")
    create.add_argument("output_file")
    create.add_argument("--to", default="S01")
    args = parser.parse_args(argv)
    try:
        try:
            order = io.read_json(args.input_file)
        except (OSError, ValueError) as exc:
            raise io.UsageError("cannot read the order file: %s" % exc)
        envelope = create_message(order, args.to)
    except (io.UsageError, io.Reject) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    io.write_json(args.output_file, envelope)
    order_id = order.get("order_id", "") if isinstance(order, dict) else ""
    io.write_log("Employee", "create", order_id if isinstance(order_id, str) else "", "CREATED", "")
    return 0


if __name__ == "__main__":
    sys.exit(main())
