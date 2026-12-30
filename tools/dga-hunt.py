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
import csv
import json
import math
import sys
from collections import Counter, defaultdict
from datetime import datetime

from scapy.all import DNS, DNSQR, TCP, UDP, PcapReader
from scapy.error import Scapy_Exception

import lib.gib_detect_train as gib
from lib.domains import load_top_domains, registered_domain
from lib.zeek import load_records

NXDOMAIN = 3


def main(argv=None):
    start_time = datetime.now()

    parser = argparse.ArgumentParser(description='Find randomly generated domains, typically used by malware')
    parser.add_argument('-s', '--source', required=True, choices=['csv', 'pcap', 'zeek'], help='type of input file')
    parser.add_argument('-i', '--ifile', required=True,
                        help='packet capture, Zeek DNS log in JSON format, or CSV file with the domains in the first column')
    parser.add_argument('-o', '--ofile', required=True, help='output file, with one domain per line')
    parser.add_argument('-c', '--clients',
                        help='output file for the clients with many failed lookups, with one JSON object per line')
    parser.add_argument('-m', '--min-failed', type=int, default=10,
                        help='number of different nonexistent domains for a client to be reported (default: %(default)s)')
    args = parser.parse_args(argv)
    if args.min_failed < 1:
        parser.error('--min-failed must be at least 1')
    if args.clients and args.source == 'csv':
        parser.error('--clients needs a packet capture or a Zeek log, because CSV files have no clients')

    try:
        lookups = Counter(READERS[args.source](args.ifile))
    except (OSError, ValueError, Scapy_Exception) as e:
        sys.exit(f'The input file cannot be read: {e}')

    domains = registered_domains(name for name, _ in lookups)
    if not domains:
        sys.exit('The input file does not contain any valid domains')

    print('Training Markov model')
    model_mat, threshold = gib.train()

    res = find_bad_domains(set(load_top_domains()), domains, model_mat, threshold)

    if res:
        write_lines(args.ofile, res)
        print(f'{len(res)} of {len(domains)} domains are suspicious and have been saved to the file {args.ofile}')
    else:
        print(f'None of the {len(domains)} domains are suspicious, so no output file was written')

    if args.source != 'csv':
        clients = find_failing_clients(lookups, set(res), args.min_failed)
        for client in clients:
            print('{client} looked up {failed_domains} different domains that do not exist, '
                  '{suspicious_domains} of them suspicious'.format_map(client))
        if not clients:
            print(f'No client looked up {args.min_failed} or more different domains that do not exist')
        elif args.clients:
            write_lines(args.clients, map(json.dumps, clients))
            print(f'The clients have been saved to the file {args.clients}')

    print(f'Time elapsed: {datetime.now() - start_time}')


def write_lines(path, lines):
    try:
        with open(path, 'w', encoding='utf-8') as f:
            for line in lines:
                f.write(line + '\n')
    except OSError as e:
        sys.exit(f'The output file cannot be created: {e}')


def registered_domains(names):
    """Return the registered domains of a list of host names, ignoring the invalid ones"""
    return {registered_domain(name) for name in set(names)} - {''}


# The functions below read an input file and return, for each DNS lookup, the name
# and the address of the client if the domain does not exist, or None otherwise


def read_csv(path):
    with open(path, encoding='utf-8-sig', newline='') as f:
        for row in csv.reader(f):
            if row:
                # A header, if there is one, is ignored later because it is not a valid domain
                yield row[0], None


def read_pcap(path):
    with PcapReader(path) as packets:
        for pkt in packets:
            if pkt.haslayer(DNSQR):
                yield pkt[DNSQR].qname.decode('utf-8', 'replace'), get_failed_client(pkt)


def get_failed_client(pkt):
    dns = pkt.getlayer(DNS)
    if dns is None or dns.qr != 1 or dns.rcode != NXDOMAIN:
        return None
    # Ignore the responses quoted in ICMP errors, which are sent in the opposite direction
    transport = dns.underlayer
    if type(transport) not in (UDP, TCP):
        return None
    return transport.underlayer.dst


def read_zeek(path):
    for record in load_records(path):
        if record.get('query'):
            yield record['query'], record.get('id.orig_h') if record.get('rcode') == NXDOMAIN else None


READERS = {'csv': read_csv, 'pcap': read_pcap, 'zeek': read_zeek}


def find_failing_clients(lookups, suspicious, min_failed):
    """Return the clients that looked up many different domains that do not exist.

    Only registered domains are counted, so many failed lookups under the same
    domain, for example due to a wrong DNS search suffix, are not reported.
    """
    failed = defaultdict(Counter)
    for (name, client), count in lookups.items():
        domain = registered_domain(name) if client else ''
        if domain:
            failed[client][domain] += count
    clients = [{
        'client': client,
        'failed_lookups': sum(domains.values()),
        'failed_domains': len(domains),
        'suspicious_domains': len(suspicious & domains.keys()),
        'examples': sorted(domains)[:5],
    } for client, domains in failed.items() if len(domains) >= min_failed]
    return sorted(clients, key=lambda c: (-c['failed_domains'], c['client']))


def entropy(s):
    """Calculates the Shannon entropy of a string"""
    length = len(s)
    return -sum(n / length * math.log2(n / length) for n in Counter(s).values())


def find_bad_domains(topd, domains, model_mat, threshold):
    return sorted(domain for domain in domains
                  if domain not in topd
                  and entropy(domain) > 3
                  and gib.avg_transition_prob(domain, model_mat) < threshold)


if __name__ == "__main__":
    main()
