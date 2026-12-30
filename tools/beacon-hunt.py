#!/usr/bin/env python3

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

import argparse
import ipaddress
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from statistics import median
from urllib.parse import urlsplit

from lib.zeek import load_records

# Connections that start within this number of seconds of the previous one are
# considered part of the same event, e.g. a beacon that needs two requests
BURST_SECONDS = 1


def main(argv=None):
    start_time = datetime.now()

    parser = argparse.ArgumentParser(description='Find clients that connect to a destination at regular intervals')
    parser.add_argument('-i', '--ifile', required=True, help='Zeek conn, http or ssl log in JSON format')
    parser.add_argument('-o', '--ofile', required=True, help='output file, with one JSON object per line')
    parser.add_argument('-m', '--min-connections', type=int, default=20,
                        help='minimum number of connections to a destination (default: %(default)s)')
    parser.add_argument('-s', '--min-score', type=float, default=0.7,
                        help='minimum regularity, from 0 to 1 (default: %(default)s)')
    parser.add_argument('--internal', action='store_true', help='include the connections to internal addresses')
    args = parser.parse_args(argv)
    if args.min_connections < 3:
        parser.error('--min-connections must be at least 3')
    if not 0 <= args.min_score <= 1:
        parser.error('--min-score must be from 0 to 1')

    try:
        connections = group_connections(load_records(args.ifile), args.internal)
    except (OSError, ValueError) as e:
        sys.exit(f'The input file cannot be read: {e}')

    if not connections:
        sys.exit('The input file does not contain any relevant connections')

    beacons = find_beacons(connections, args.min_connections, args.min_score)

    if beacons:
        try:
            with open(args.ofile, 'w', encoding='utf-8') as f:
                for beacon in beacons:
                    f.write(json.dumps(beacon) + '\n')
        except OSError as e:
            sys.exit(f'The output file cannot be created: {e}')
        print(f'{len(beacons)} possible beacons have been saved to the file {args.ofile}')
    else:
        print('No beacons were found, so no output file was written')

    print(f'Time elapsed: {datetime.now() - start_time}')


def group_connections(records, internal=False):
    """Return the time and the bytes sent of the connections between each client and destination"""
    connections = defaultdict(list)
    for record in records:
        client = record.get('id.orig_h')
        destination = get_destination(record)
        if client and destination and 'ts' in record and (internal or not is_internal(destination)):
            key = client, destination, record.get('id.resp_p'), record.get('proto', 'tcp')
            connections[key].append((parse_time(record['ts']), record.get('orig_bytes')))
    return connections


def get_destination(record):
    """Return the host name in a HTTP or SSL log, if there is one, or the destination address"""
    host = record.get('host') or record.get('server_name')
    if host:
        try:
            # The Host header can include a port
            return urlsplit(f'//{host}').hostname or host
        except ValueError:
            return host
    return record.get('id.resp_h')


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


def get_events(times):
    """Return the sorted times, keeping only the first one of each burst"""
    times = sorted(times)
    return times[:1] + [time for previous, time in zip(times, times[1:]) if time - previous > BURST_SECONDS]


def get_regularity(events):
    """Return the median interval between events, and a score of how regular the intervals are.

    The score is 1 if all the intervals are equal, and close to 0 if they are very
    different. It uses medians so that it tolerates some missed or additional events.
    """
    intervals = [time - previous for previous, time in zip(events, events[1:])]
    interval = median(intervals)
    deviation = median(abs(i - interval) for i in intervals)
    return interval, max(0, 1 - deviation / interval)


def find_beacons(connections, min_connections, min_score):
    clients = defaultdict(set)
    for client, destination, _, _ in connections:
        clients[destination].add(client)

    beacons = []
    for (client, destination, port, proto), details in connections.items():
        events = get_events(time for time, _ in details)
        if len(events) < min_connections:
            continue
        interval, score = get_regularity(events)
        if score >= min_score:
            beacons.append({
                'client': client,
                'destination': destination,
                'port': port,
                'proto': proto,
                'score': round(score, 3),
                'interval_seconds': round(interval, 1),
                'connections': len(details),
                'bytes_sent': sum(sent or 0 for _, sent in details),
                'clients_of_destination': len(clients[destination]),
                'first_seen': format_time(events[0]),
                'last_seen': format_time(events[-1]),
            })
    return sorted(beacons, key=lambda b: (-b['score'], -b['connections'], b['client'], b['destination']))


def format_time(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec='seconds')


if __name__ == "__main__":
    main()
