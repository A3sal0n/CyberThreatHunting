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
import math
import sys
from collections import Counter
from datetime import datetime

from scapy.all import DNSQR, PcapReader
from scapy.error import Scapy_Exception

import lib.gib_detect_train as gib
from lib.domains import load_top_domains, registered_domain


def main(argv=None):
    start_time = datetime.now()

    parser = argparse.ArgumentParser(description='Find randomly generated domains, typically used by malware')
    parser.add_argument('-s', '--source', required=True, choices=['csv', 'pcap'], help='type of input file')
    parser.add_argument('-i', '--ifile', required=True,
                        help='packet capture, or CSV file with the domains in the first column')
    parser.add_argument('-o', '--ofile', required=True, help='output file, with one domain per line')
    args = parser.parse_args(argv)

    try:
        if args.source == 'csv':
            domains = get_csv_domains(args.ifile)
        else:
            domains = get_pcap_domains(args.ifile)
    except (OSError, Scapy_Exception) as e:
        sys.exit(f'The input file cannot be read: {e}')

    if not domains:
        sys.exit('The input file does not contain any valid domains')

    print('Training Markov model')
    model_mat, threshold = gib.train()

    res = find_bad_domains(load_top_domains(), domains, model_mat, threshold)

    if res:
        try:
            with open(args.ofile, 'w', encoding='utf-8') as f:
                for domain in res:
                    f.write(domain + '\n')
        except OSError as e:
            sys.exit(f'The output file cannot be created: {e}')
        print(f'{len(res)} of {len(domains)} domains are suspicious and have been saved to the file {args.ofile}')
    else:
        print(f'None of the {len(domains)} domains are suspicious, so no output file was written')

    print(f'Time elapsed: {datetime.now() - start_time}')


def registered_domains(names):
    """Return the registered domains of a list of host names, ignoring the invalid ones"""
    return {registered_domain(name) for name in set(names)} - {''}


def get_csv_domains(csv_file):
    with open(csv_file, encoding='utf-8-sig', newline='') as f:
        # A header, if there is one, is ignored because it is not a valid domain
        return registered_domains(row[0] for row in csv.reader(f) if row)


def get_pcap_domains(pcap_file):
    names = set()
    with PcapReader(pcap_file) as packets:
        for pkt in packets:
            if pkt.haslayer(DNSQR):
                names.add(pkt[DNSQR].qname.decode('utf-8', 'replace'))
    return registered_domains(names)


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
