## Collection of custom scripts for hunting

This folder contains a collection of scripts which can be used to hunt for different threats on top of network data.

#### Requirements

The scripts need Python 3 and have been tested with Python 3.11. Install the requirements for all of them using the command below, from this folder:

`pip install -r requirements.txt`

All the scripts work offline. Use the option `-h` to see the parameters of a script.

#### Zeek logs

Several scripts read logs from Zeek (formerly Bro). They accept its default tab-separated format, including the header lines that start with `#`, and the JSON format with one record per line. Logs compressed with gzip (`.log.gz`) are also accepted.

#### Tests

`python -m unittest discover tests`

### Lookalike domains (Damerau Levenshtein Distance)

This script allows detecting domains which imitate well-known domains, or your own ones. This is a common strategy used by attackers to trick users and make them click in phishing emails, or to hide in plain sight the traffic of malware to C&C servers, etc.

#### Usage

`damerau_levenshtein_distance.py -t <domains> -i <input file> -o <output file> [-b <file with your own domains>]`

Example:

`python damerau_levenshtein_distance.py -t domains -i target_domains.csv -o results.txt`

As input the script expects a 1 column list of the target domains to be evaluated. The optional file with your own domains has the same format.

The script detects three techniques:

- `typo`: the name is very similar, e.g. `gooogle.com`. The distance goes from 0 (equal) to 1 (completely different).
- `homograph`: the name looks the same, e.g. `paypa1.com`, `rnicrosoft.com`, or `xn--pple-43d.com`, which is displayed as `аpple.com` with a Cyrillic letter.
- `brand`: the name is part of another domain, e.g. `paypal-login.com` or `paypal.com.example.org`.

Domains are compared with the 10,000 most popular ones. To limit the false positives, only the names of the 1,000 most popular domains are searched for inside other domains, and they must match a whole word. The names of your own domains are found anywhere, e.g. `myacmecorplogin.com` for `acmecorp.com`.

The results need to be reviewed, because legitimate domains can have names similar to popular ones.

Sample input:

`cloudflare.com`

`github.com`

`hello.com`

`gooogle.com`

`linkedin.com`

`faceboook.com`

`gmail.com`

`paypal-login.com`

`random123456789.com`

Sample output:

`{"domain": "faceboook.com", "target": "facebook.com", "technique": "typo", "distance": 0.0769}`

`{"domain": "gooogle.com", "target": "google.com", "technique": "typo", "distance": 0.0909}`

`{"domain": "gooogle.com", "target": "google.cm", "technique": "typo", "distance": 0.1818}`

`{"domain": "paypal-login.com", "target": "paypal.com", "technique": "brand"}`

### Hunting on Bro DNS logs using Isolation Forest

This script allows detecting outliers in Bro DNS logs using the Isolation Forest algorithm as implemented in the Python library [scikit-learn](http://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html). This method does not detect "evil" by default but it can help to identify rare events within a large number of DNS requests. Some of these rare events may be malicious in nature and could be spotted visually by analysts having a good knowledge of the environment they're defending.

#### Requirements

The input must be a DNS log from Zeek (formerly Bro).

#### Usage

`bro-dns-iforest.py -i <Bro DNS file> -c <contamination>`

The script saves the results in two different files: outliers.json and kmeans-clusters.json. The first file contains all the outlier events detected and the second the same events but clustered using the algorithm KMeans.

The user can set the value for the [contamination](http://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html) parameter which can have a direct impact on how many outliers the algorightm will return. In general with higher values of contamination more outliers will be returned. The value must be greater than 0 and not greater than 0.5. The default value is 0.1.

Failed lookups, which have no TTLs, are included in the analysis because a large number of them can be a sign of DGA-enabled malware.

### Hunting for DGA-enabled malware in packet captures or DNS logs

This script allows detecting randomly generated domains which are typically used by DGA-enabled malware. The script takes as input a packet capture of network traffic, a Bro/Zeek DNS log, or a CSV file with the list of domains extracted from DNS logs or other sources.

With packet captures and Zeek logs, the script also reports the clients that looked up many different domains that do not exist. This is typical of DGA-enabled malware, and it can reveal infected hosts even if the domains don't look random.

#### Usage

`dga-hunt.py -s <csv/pcap/zeek> -i <input file> -o <output file> [-c <output file for clients>] [-m <minimum of nonexistent domains>]`

Example:

`python dga-hunt.py -s pcap -i data/capture_win11_dga_locky.pcap -o results.txt -c clients.json`

CSV files must have the domains in the first column. A header is optional.

The script evaluates registered domains, e.g. `google.co.uk` for `www.google.co.uk`, and ignores the ones in a list of popular domains. Some legitimate domains may still be reported, and domains generated from dictionary words are usually not detected by their name.

Clients are reported when they looked up at least 10 different registered domains that do not exist. Use `-m` to change this number, depending on the period covered by your data. If the clients use an internal DNS server, capture the traffic between them and that server. Otherwise, the server will be reported as the client.

### Hunting for beacons in Zeek logs

This script allows detecting clients that connect to the same destination at regular intervals, which is typical of malware waiting for commands from a C&C server. It automates the hunt [Beacon Detection via Intra-Request Time Deltas](../hunts/beacon_detection_via_intra_request_time_deltas.md).

#### Requirements

The input must be a conn, http or ssl log from Zeek (formerly Bro). It should cover several hours, or longer to find slow beacons. With http and ssl logs, connections are grouped by host name instead of address, which helps if the destination is behind a CDN or the clients use a proxy. Only conn logs include the bytes sent.

#### Usage

`beacon-hunt.py -i <Zeek log> -o <output file> [-m <minimum of connections>] [-s <minimum score>] [--internal]`

Example:

`python beacon-hunt.py -i conn.log -o beacons.json`

Sample output:

`{"client": "192.168.1.23", "destination": "203.0.113.20", "port": 443, "proto": "tcp", "score": 0.944, "interval_seconds": 53.9, "connections": 1603, "bytes_sent": 512847, "clients_of_destination": 1, "first_seen": "2025-12-30T00:00:51+00:00", "last_seen": "2025-12-31T00:00:14+00:00"}`

The score goes from 0 (irregular) to 1 (all the intervals are equal). By default, the script reports destinations with a score of at least 0.7 and at least 20 connections, without counting the ones that start within a second of the previous one. Connections to internal addresses are ignored unless the option `--internal` is used.

Many legitimate programs also connect at regular intervals, for example to synchronize the time or to check for updates, so the results need to be reviewed. Destinations contacted by few clients (`clients_of_destination`) are usually more interesting.

### Hunting for data exfiltration with the Producer-Consumer Ratio

This script allows detecting clients that send much more data than they receive, which can be a sign of data exfiltration. It automates the hunt [Producer-Consumer Ratio for Detecting Data Exfiltration](../hunts/analyze_producer_consumer_ratio.md). The ratio (PCR) goes from -1 (only receives data) to 1 (only sends data).

#### Requirements

The input must be a conn log from Zeek (formerly Bro).

#### Usage

`pcr-hunt.py -i <Zeek conn log> -o <output file> [-b <conn log of a previous period>] [-p <minimum PCR>] [-c <minimum change>] [-m <minimum of megabytes sent>] [--internal]`

Example:

`python pcr-hunt.py -i conn-today.log -b conn-yesterday.log -o results.json`

Sample output:

`{"type": "upload", "client": "192.168.1.23", "destination": "203.0.113.20", "port": 443, "proto": "tcp", "pcr": 0.967, "bytes_sent": 240000000, "bytes_received": 4000000, "connections": 20, "clients_of_destination": 1, "baseline_bytes_sent": 0}`

There are three types of results:

- `upload`: the client sent much more data to a destination than it received.
- `client`: the same, but the data was distributed among several destinations.
- `change`: the total PCR of the client for a port is much higher than in the baseline. This requires the option `-b`.

By default, the script reports clients that sent at least 10 MB, with a PCR of at least 0.4 or an increase of at least 0.4. To look for exfiltration over DNS or other slow channels, use a lower minimum, e.g. `-m 1`. Connections to internal addresses are ignored unless the option `--internal` is used, which can help to find data staging.

Backups and file synchronization are also reported. With a baseline, `baseline_bytes_sent` shows if the client was already sending data to the same destination. Only connections started by the client are analyzed, so data downloaded from your servers is not detected.

### Hunting for DNS tunnels

This script allows detecting DNS tunnels, which are used to exfiltrate data or to communicate with a C&C server. They hide the data in the names of subdomains, so a client looks up many different and long subdomains of the same domain.

#### Usage

`dns-tunnel-hunt.py -s <pcap/zeek> -i <input file> -o <output file> [-m <minimum of subdomains>] [-l <minimum average length>] [--popular]`

Example:

`python dns-tunnel-hunt.py -s zeek -i dns.log -o tunnels.json`

The input must be a packet capture, or a DNS log from Zeek (formerly Bro).

Sample output:

`{"client": "192.168.1.23", "domain": "example.org", "subdomains": 500, "average_length": 41.7, "total_length": 20850, "lookups": 500, "record_types": {"TXT": 500}, "example": "00435308ad1c64d77d"}`

By default, the script reports clients that looked up at least 100 different subdomains of a domain, with an average length of at least 18 characters. The total length gives an idea of how much data could have been sent.

Some legitimate services also use long names, for example to look up the reputation of files or to track users, so the results need to be reviewed. Popular domains are ignored, but the script shows which ones, and they can be included with the option `--popular`. Check them if they are dynamic DNS services, because attackers can also use those.
