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

"""Functions to work with Bro/Zeek logs."""

import gzip
import ipaddress
import json
import re
import zlib
from datetime import datetime, timezone

ESCAPED = re.compile(r'\\\\|(?:\\x[0-9a-fA-F]{2})+')


def read_lines(path):
    """Read one by one the lines of a text file, which can be compressed with gzip"""
    with open(path, 'rb') as f:
        compressed = f.read(2) == b'\x1f\x8b'
    # Bytes that are not valid text are kept in the same way as Zeek does, e.g. \\xff
    with (gzip.open if compressed else open)(path, 'rt', encoding='utf-8', errors='backslashreplace') as f:
        try:
            yield from f
        except (EOFError, zlib.error, gzip.BadGzipFile) as e:
            raise ValueError(f'the compressed file is damaged or incomplete ({e})') from None


def load_records(path):
    """Read one by one the records in a Bro/Zeek log, in JSON or tab-separated format.

    The log can be compressed with gzip. Fields without a value are not included
    in the records.
    """
    header = TsvHeader()
    for number, line in enumerate(read_lines(path), 1):
        line = line.rstrip('\n')
        if not line.strip():
            continue
        try:
            if line.startswith('#'):
                header.read(line)
                continue
            record = header.parse(line) if header.fields else json.loads(line)
            if not isinstance(record, dict):
                raise ValueError
        except (ValueError, IndexError):
            raise ValueError(f'line {number} is not valid. The file must be a Bro/Zeek log in JSON format, or '
                             'in tab-separated format including the header') from None
        yield record


class TsvHeader:
    """Parser for the tab-separated logs, which are described by the lines starting with #"""

    def __init__(self):
        self.separator = '\t'
        self.set_separator = ','
        self.empty = '(empty)'
        self.unset = '-'
        self.fields = []
        self.types = []

    def read(self, line):
        if line.startswith('#separator '):
            self.separator = unescape(line.split(' ', 1)[1])
            return
        name, *values = line[1:].split(self.separator)
        if name == 'set_separator':
            self.set_separator = values[0]
        elif name == 'empty_field':
            self.empty = values[0]
        elif name == 'unset_field':
            self.unset = values[0]
        elif name == 'fields':
            self.fields = values
        elif name == 'types':
            self.types = values

    def parse(self, line):
        values = line.split(self.separator)
        if not len(values) == len(self.fields) == len(self.types):
            raise ValueError
        return {field: self.convert(value, kind)
                for field, value, kind in zip(self.fields, values, self.types) if value != self.unset}

    def convert(self, value, kind):
        if '[' in kind:  # e.g. vector[interval]
            if value == self.empty:
                return []
            kind = kind[kind.index('[') + 1:-1]
            return [self.convert(v, kind) for v in value.split(self.set_separator) if v != self.unset]
        if kind in ('time', 'interval', 'double'):
            return float(value)
        if kind in ('count', 'int', 'port'):
            return int(value)
        if kind == 'bool':
            return value == 'T'
        return '' if value == self.empty else unescape(value)


def unescape(text):
    """Decode the characters that Zeek writes as hexadecimal codes, e.g. \\x09"""
    if '\\' not in text:
        return text
    return ESCAPED.sub(lambda match: '\\' if match[0] == '\\\\' else
                       bytes.fromhex(match[0].replace('\\x', '')).decode('utf-8', 'backslashreplace'), text)


def is_internal(destination):
    """Return whether the destination is an address that does not belong to the Internet"""
    try:
        address = ipaddress.ip_address(destination)
    except ValueError:
        return False
    return address.is_multicast or not address.is_global


def parse_time(value):
    """Convert to seconds any of the time formats supported by Zeek"""
    if isinstance(value, str):
        time = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return (time if time.tzinfo else time.replace(tzinfo=timezone.utc)).timestamp()
    # Seconds, or milliseconds if the number is too high
    return value / 1000 if value > 1e11 else value


def format_time(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec='seconds')
