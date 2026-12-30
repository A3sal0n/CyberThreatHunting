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
import math
import sys
from collections import Counter
from datetime import datetime

from sklearn.cluster import KMeans
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import MinMaxScaler

# Value for the fields that are not present in a record. Bro/Zeek leaves out the
# fields without data, e.g. there are no TTLs when the domain does not exist.
MISSING = -1
MAX_CLUSTERS = 4
SEED = 42


def entropy(s):
    """Calculates the Shannon entropy of a string"""
    length = len(s)
    return -sum(n / length * math.log2(n / length) for n in Counter(s).values())


def load_records(ifile):
    """Return the DNS records in a Bro/Zeek log, which must be in JSON format"""
    records = []
    with open(ifile, encoding='utf-8') as f:
        for number, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                record = None
            if not isinstance(record, dict):
                sys.exit(f'Line {number} is not a JSON record. The Bro DNS log must be in JSON format')
            records.append(record)
    return records


def is_relevant(record):
    query = record.get('query', '').rstrip('.').lower()
    return bool(query) and not query.endswith('.local')


def get_features(record):
    query = record['query']
    ttls = record.get('TTLs')
    rtt = record.get('rtt')
    return [
        record.get('id.resp_p', MISSING),
        MISSING if rtt is None else rtt * 1000,
        len(query),
        entropy(query),
        record.get('qclass', MISSING),
        record.get('qtype', MISSING),
        record.get('rcode', MISSING),
        sum(ttls) / len(ttls) if ttls else MISSING,
    ]


def find_outliers(records, contamination):
    """Return the outliers found by the Isolation Forest algorithm"""
    features = MinMaxScaler().fit_transform([get_features(r) for r in records])
    model = IsolationForest(max_samples=min(100, len(records)), contamination=contamination, random_state=SEED)
    return [r for r, label in zip(records, model.fit_predict(features)) if label == -1]


def cluster_records(records):
    """Return the records grouped in clusters by the KMeans algorithm"""
    features = MinMaxScaler().fit_transform([get_features(r) for r in records])
    # There can't be more clusters than distinct observations
    num_clusters = min(len({tuple(row) for row in features}), MAX_CLUSTERS)
    labels = KMeans(n_clusters=num_clusters, n_init=10, random_state=SEED).fit_predict(features)
    return [[r for r, label in zip(records, labels) if label == n] for n in range(num_clusters)]


def contamination_value(text):
    value = float(text)
    if not 0 < value <= 0.5:
        raise argparse.ArgumentTypeError('must be greater than 0 and not greater than 0.5')
    return value


def main(argv=None):
    start_time = datetime.now()

    parser = argparse.ArgumentParser(description='Find outliers in Bro/Zeek DNS logs using Isolation Forest')
    parser.add_argument('-i', '--ifile', required=True, help='Bro/Zeek DNS log in JSON format')
    parser.add_argument('-c', '--cont', type=contamination_value, default=0.1,
                        help='contamination, the expected proportion of outliers (default: %(default)s)')
    args = parser.parse_args(argv)

    try:
        records = [r for r in load_records(args.ifile) if is_relevant(r)]
    except OSError as e:
        sys.exit(f'The input file cannot be opened: {e}')

    if not records:
        sys.exit('The input file does not contain any relevant DNS records')

    outliers = find_outliers(records, args.cont)

    if outliers:
        with open('outliers.json', 'w', encoding='utf-8') as f:
            for record in outliers:
                f.write(json.dumps(record) + '\n')

        with open('kmeans-clusters.json', 'w', encoding='utf-8') as f:
            for number, cluster in enumerate(cluster_records(outliers)):
                f.write(f'#Cluster {number}: {len(cluster)} observations\n')
                for record in cluster:
                    f.write(json.dumps(record) + '\n')

        print(f'{len(outliers)} of {len(records)} records are outliers')
        print('Your results have been saved to the files outliers.json and kmeans-clusters.json')
    else:
        print('No outliers were found, so no output files were written')

    print(f'Time elapsed: {datetime.now() - start_time}')


if __name__ == "__main__":
    main()
