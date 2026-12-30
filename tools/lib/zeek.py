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

import ipaddress
import json
from datetime import datetime, timezone


def load_records(path):
    """Read one by one the records in a Bro/Zeek log, which must be in JSON format"""
    with open(path, encoding='utf-8') as f:
        for number, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                record = None
            if not isinstance(record, dict):
                raise ValueError(f'line {number} is not a JSON record. Bro/Zeek logs must be in JSON format')
            yield record


def is_internal(destination):
    """Return whether the destination is an address that does not belong to the Internet"""
    try:
        address = ipaddress.ip_address(destination)
    except ValueError:
        return False
    return address.is_multicast or not address.is_global


def parse_time(value):
    """Convert to seconds any of the time formats supported by Zeek in JSON logs"""
    if isinstance(value, str):
        time = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return (time if time.tzinfo else time.replace(tzinfo=timezone.utc)).timestamp()
    # Seconds, or milliseconds if the number is too high
    return value / 1000 if value > 1e11 else value


def format_time(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec='seconds')
