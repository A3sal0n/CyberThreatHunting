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
import json
import sys
from collections import defaultdict
from datetime import datetime

from lib.output import write_lines
from lib.zeek import is_internal, load_records

# Clients with less traffic than this in the baseline don't have a reliable ratio
MIN_BASELINE_BYTES = 100_000


class Traffic:
    def __init__(self):
        self.sent = 0
        self.received = 0
        self.connections = 0

    def add(self, sent, received):
        self.sent += sent
        self.received += received
        self.connections += 1

    @property
    def total(self):
        return self.sent + self.received

    @property
    def pcr(self):
        """Producer-Consumer Ratio, from -1 (only receives data) to 1 (only sends data)"""
        return (self.sent - self.received) / self.total if self.total else 0


def main(argv=None):
    start_time = datetime.now()

    parser = argparse.ArgumentParser(
        description='Find clients that send much more data than they receive, using the Producer-Consumer Ratio (PCR)')
    parser.add_argument('-i', '--ifile', required=True, help='Zeek conn log in JSON format')
    parser.add_argument('-o', '--ofile', required=True, help='output file, with one JSON object per line')
    parser.add_argument('-b', '--baseline', help='Zeek conn log of a previous period, to find changes in the PCR')
    parser.add_argument('-p', '--min-pcr', type=float, default=0.4,
                        help='minimum PCR, from -1 to 1 (default: %(default)s)')
    parser.add_argument('-c', '--min-change', type=float, default=0.4,
                        help='minimum increase of the PCR over the baseline (default: %(default)s)')
    parser.add_argument('-m', '--min-sent', type=float, default=10,
                        help='minimum of megabytes sent (default: %(default)s)')
    parser.add_argument('--internal', action='store_true', help='include the connections to internal addresses')
    args = parser.parse_args(argv)
    if not -1 <= args.min_pcr <= 1:
        parser.error('--min-pcr must be from -1 to 1')
    if not 0 < args.min_change <= 2:
        parser.error('--min-change must be greater than 0 and not greater than 2')
    if args.min_sent < 0:
        parser.error('--min-sent must not be negative')

    destinations, clients = read_traffic(args.ifile, args.internal)
    old_destinations, old_clients = read_traffic(args.baseline, args.internal) if args.baseline else (None, {})

    min_bytes = args.min_sent * 1_000_000
    res = find_uploads(destinations, old_destinations, args.min_pcr, min_bytes)
    res += find_clients(clients, old_clients, args.min_pcr, args.min_change, min_bytes,
                        {(r['client'], r['port'], r['proto']) for r in res})

    if res:
        write_lines(args.ofile, map(json.dumps, res))
        print(f'{len(res)} results have been saved to the file {args.ofile}')
    else:
        print('No suspicious traffic was found, so no output file was written')

    print(f'Time elapsed: {datetime.now() - start_time}')


def read_traffic(path, internal=False):
    """Return the traffic between each client and destination, and the total of each client.

    Both are separated by port and protocol, because the normal ratio depends on
    the service. Only the connections started by the client are considered.
    """
    destinations = defaultdict(Traffic)
    clients = defaultdict(Traffic)
    try:
        for record in load_records(path):
            client = record.get('id.orig_h')
            destination = record.get('id.resp_h')
            sent = get_bytes(record, 'orig')
            received = get_bytes(record, 'resp')
            if not client or not destination or not sent + received:
                continue
            if internal or not is_internal(destination):
                service = record.get('id.resp_p'), record.get('proto')
                destinations[client, destination, *service].add(sent, received)
                clients[client, *service].add(sent, received)
    except (OSError, ValueError) as e:
        sys.exit(f'The file {path} cannot be read: {e}')
    if not clients:
        sys.exit(f'The file {path} does not contain any relevant connections')
    return destinations, clients


def get_bytes(record, side):
    """Return the application bytes sent by one side of a connection.

    Zeek calculates them from the TCP sequence numbers, which can produce huge
    wrong values, so they are limited to the size of the IP packets seen.
    """
    size = record.get(f'{side}_bytes') or 0
    ip_size = record.get(f'{side}_ip_bytes')
    return size if ip_size is None else min(size, ip_size)


def find_uploads(destinations, baseline, min_pcr, min_bytes):
    """Return the destinations that received much more data than they sent.

    If there is a baseline, the results include the bytes sent before to the same
    destination, to tell the new uploads from the usual ones.
    """
    clients = defaultdict(set)
    for client, destination, _, _ in destinations:
        clients[destination].add(client)
    res = []
    for key, traffic in destinations.items():
        if traffic.sent < min_bytes or traffic.pcr < min_pcr:
            continue
        client, destination, port, proto = key
        result = {'type': 'upload', 'client': client, 'destination': destination, 'port': port, 'proto': proto,
                  **describe(traffic), 'clients_of_destination': len(clients[destination])}
        if baseline is not None:
            result['baseline_bytes_sent'] = baseline[key].sent if key in baseline else 0
        res.append(result)
    return sorted(res, key=lambda r: -r['bytes_sent'])


def find_clients(clients, baseline, min_pcr, min_change, min_bytes, reported):
    """Return the clients whose total ratio is high or has increased.

    A high ratio is only reported if none of the destinations was, which happens
    if the data is distributed among several of them.
    """
    res = []
    for key, traffic in clients.items():
        if traffic.sent < min_bytes:
            continue
        client, port, proto = key
        result = {'client': client, 'port': port, 'proto': proto, **describe(traffic)}
        previous = baseline.get(key)
        if previous and previous.total >= MIN_BASELINE_BYTES and traffic.pcr - previous.pcr >= min_change:
            res.append({'type': 'change', **result, 'baseline_pcr': round(previous.pcr, 3)})
        elif traffic.pcr >= min_pcr and key not in reported:
            res.append({'type': 'client', **result})
    return sorted(res, key=lambda r: -r['bytes_sent'])


def describe(traffic):
    return {
        'pcr': round(traffic.pcr, 3),
        'bytes_sent': traffic.sent,
        'bytes_received': traffic.received,
        'connections': traffic.connections,
    }


if __name__ == "__main__":
    main()
