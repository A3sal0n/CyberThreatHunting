#!/usr/bin/env python3

#Copyright (C) 2018  Leonardo Mokarzel Falcon
#
#This program is free software: you can redistribute it and/or modify
#it under the terms of the GNU General Public License as published by
#the Free Software Foundation, either version 3 of the License, or
#(at your option) any later version.
#
#This program is distributed in the hope that it will be useful,
#but WITHOUT ANY WARRANTY; without even the implied warranty of
#MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#GNU General Public License for more details.
#
#You should have received a copy of the GNU General Public License
#along with this program.  If not, see <http://www.gnu.org/licenses/>

import argparse
import json
import sys
from datetime import datetime

from lib.domains import load_top_domains, registered_domain
from lib.lookalikes import LookalikeFinder


def read_lines(path):
    try:
        with open(path, encoding='utf-8-sig') as f:
            return [line.strip() for line in f if line.strip()]
    except (OSError, UnicodeError) as e:
        sys.exit(f'The file {path} cannot be read: {e}')


def main(argv=None):
    start_time = datetime.now()

    parser = argparse.ArgumentParser(description='Find domains that imitate well-known domains or your own ones')
    parser.add_argument('-t', '--tdist', required=True, choices=['domains'], help='type of data to analyze')
    parser.add_argument('-i', '--ifile', required=True, help='input file with one domain per line')
    parser.add_argument('-o', '--ofile', required=True, help='output file, with one JSON object per line')
    parser.add_argument('-b', '--brands', help='file with your own domains, one per line, to look for imitations of them')
    args = parser.parse_args(argv)

    hosts = sorted({line.lower() for line in read_lines(args.ifile)})
    own_domains = read_lines(args.brands) if args.brands else []
    invalid = [domain for domain in own_domains if not registered_domain(domain)]
    if invalid:
        sys.exit(f'The file {args.brands} contains invalid domains: {", ".join(invalid)}')

    finder = LookalikeFinder(load_top_domains(), own_domains)
    res = [match for host in hosts for match in finder.find(host)]

    if res:
        try:
            with open(args.ofile, 'w', encoding='utf-8') as f:
                for item in res:
                    f.write(json.dumps(item) + '\n')
        except OSError as e:
            sys.exit(f'The output file cannot be created: {e}')
        suspicious = len({match['domain'] for match in res})
        print(f'{suspicious} of {len(hosts)} domains are suspicious and have been saved to the file {args.ofile}')
    else:
        print('No suspicious entries were found, so no output file was written')

    print(f'Time elapsed: {datetime.now() - start_time}')


if __name__ == "__main__":
    main()
