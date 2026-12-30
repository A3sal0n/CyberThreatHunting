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
from collections import Counter, defaultdict
from datetime import datetime

from scapy.all import DNS, DNSQR, TCP, UDP, PcapReader
from scapy.error import Scapy_Exception
from scapy.layers.dns import dnsqtypes

from lib.domains import load_top_domains, registered_domain
from lib.output import write_lines
from lib.zeek import load_records


class Lookups:
    def __init__(self):
        self.subdomains = set()
        self.count = 0
        self.types = Counter()


def main(argv=None):
    start_time = datetime.now()

    parser = argparse.ArgumentParser(description='Find DNS tunnels, which hide data in the names of subdomains')
    parser.add_argument('-s', '--source', required=True, choices=['pcap', 'zeek'], help='type of input file')
    parser.add_argument('-i', '--ifile', required=True, help='packet capture, or Zeek DNS log in JSON format')
    parser.add_argument('-o', '--ofile', required=True, help='output file, with one JSON object per line')
    parser.add_argument('-m', '--min-subdomains', type=int, default=100,
                        help='minimum number of different subdomains looked up by a client (default: %(default)s)')
    parser.add_argument('-l', '--min-length', type=float, default=18,
                        help='minimum average length of the subdomains (default: %(default)s)')
    parser.add_argument('--popular', action='store_true', help='include popular domains')
    args = parser.parse_args(argv)
    if args.min_subdomains < 1:
        parser.error('--min-subdomains must be at least 1')

    try:
        lookups = group_lookups(READERS[args.source](args.ifile))
    except (OSError, ValueError, Scapy_Exception) as e:
        sys.exit(f'The input file cannot be read: {e}')

    if not lookups:
        sys.exit('The input file does not contain any lookups of subdomains')

    res = find_tunnels(lookups, args.min_subdomains, args.min_length)
    if not args.popular:
        popular = set(load_top_domains())
        ignored = {r['domain'] for r in res if r['domain'] in popular}
        res = [r for r in res if r['domain'] not in ignored]
        if ignored:
            print(f'Popular domains ignored, use --popular to include them: {", ".join(sorted(ignored))}')

    if res:
        write_lines(args.ofile, map(json.dumps, res))
        print(f'{len(res)} possible DNS tunnels have been saved to the file {args.ofile}')
    else:
        print('No DNS tunnels were found, so no output file was written')

    print(f'Time elapsed: {datetime.now() - start_time}')


# The functions below read an input file and return, for each DNS lookup, the
# address of the client, the name and the type of record


def read_pcap(path):
    with PcapReader(path) as packets:
        for pkt in packets:
            dns = pkt.getlayer(DNS)
            # Ignore responses, and the lookups quoted in ICMP errors
            if dns is None or dns.qr != 0 or type(dns.underlayer) not in (UDP, TCP) or not pkt.haslayer(DNSQR):
                continue
            question = pkt[DNSQR]
            yield (dns.underlayer.underlayer.src, question.qname.decode('utf-8', 'replace'),
                   dnsqtypes.get(question.qtype, str(question.qtype)))


def read_zeek(path):
    for record in load_records(path):
        if record.get('id.orig_h') and record.get('query'):
            yield record['id.orig_h'], record['query'], record.get('qtype_name', 'unknown')


READERS = {'pcap': read_pcap, 'zeek': read_zeek}


def group_lookups(lookups):
    """Return the lookups of subdomains by each client in each registered domain"""
    groups = defaultdict(Lookups)
    for client, name, record_type in lookups:
        name = name.rstrip('.').lower()
        domain = registered_domain(name)
        if domain and name != domain:
            group = groups[client, domain]
            group.subdomains.add(name[:-len(domain) - 1])
            group.count += 1
            group.types[record_type] += 1
    return groups


def find_tunnels(lookups, min_subdomains, min_length):
    """Return the domains with many long subdomains, starting with the ones that can hide more data"""
    res = []
    for (client, domain), group in lookups.items():
        total_length = sum(map(len, group.subdomains))
        length = total_length / len(group.subdomains)
        if len(group.subdomains) >= min_subdomains and length >= min_length:
            res.append({
                'client': client,
                'domain': domain,
                'subdomains': len(group.subdomains),
                'average_length': round(length, 1),
                'total_length': total_length,
                'lookups': group.count,
                'record_types': dict(group.types.most_common()),
                'example': min(group.subdomains),
            })
    return sorted(res, key=lambda r: -r['total_length'])


if __name__ == "__main__":
    main()
