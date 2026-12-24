"""Create or check a private device identity without printing its full serial."""
import argparse
from pathlib import Path

from unixnu import identity
from unixnu.util import Error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    create = commands.add_parser('create')
    create.add_argument('alias')
    create.add_argument('--model-number', default='MCB05')
    create.add_argument('--region-info', default='CH/A')
    check = commands.add_parser('check')
    check.add_argument('alias')
    check.add_argument('--adt', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        if args.action == 'create':
            values = identity.create(root, args.alias, args.model_number, args.region_info)
        else:
            values = identity.load(root, args.alias)
            if args.adt:
                identity.verify(args.adt.read_bytes(), values)
                print('ADT identity verified')
        print(f"{args.alias}: model={values['model_number']}{values['region_info']} "
              f"serial=***{values['device_serial'][-4:]}")
    except (Error, OSError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
