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

from lib.damerau_levenshtein import DamerauLevenshtein


def main(argv=None):
    start_time = datetime.now()

    parser = argparse.ArgumentParser(description='Find domains with names very close to well-known domains')
    parser.add_argument('-t', '--tdist', required=True, choices=['domains'], help='type of data to analyze')
    parser.add_argument('-i', '--ifile', required=True, help='input file with one domain per line')
    parser.add_argument('-o', '--ofile', required=True, help='output file, with one JSON object per line')
    args = parser.parse_args(argv)

    try:
        with open(args.ifile, encoding='utf-8-sig') as f:
            items = f.read().splitlines()
    except OSError as e:
        sys.exit(f'The input file cannot be opened: {e}')

    res = DamerauLevenshtein(items).calc_distance_domains()

    if res:
        try:
            with open(args.ofile, 'w', encoding='utf-8') as f:
                for item in res:
                    f.write(json.dumps(item) + '\n')
        except OSError as e:
            sys.exit(f'The output file cannot be created: {e}')
        print(f'{len(res)} suspicious entries have been saved to the file {args.ofile}')
    else:
        print('No suspicious entries were found, so no output file was written')

    print(f'Time elapsed: {datetime.now() - start_time}')


if __name__ == "__main__":
    main()
