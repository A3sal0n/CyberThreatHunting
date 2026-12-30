#Copyright (C) 2026  Leonardo Mokarzel Falcon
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

"""Output of results, shared by the hunting scripts."""

import sys


def write_lines(path, lines):
    try:
        with open(path, 'w', encoding='utf-8') as f:
            for line in lines:
                f.write(line + '\n')
    except OSError as e:
        sys.exit(f'The output file cannot be created: {e}')
