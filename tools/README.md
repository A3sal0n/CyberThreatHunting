## Collection of custom scripts for hunting

This folder contains a collection of scripts which can be used to hunt for different threats on top of network data.

#### Requirements

The scripts need Python 3 and have been tested with Python 3.11. Install the requirements for all of them using the command below, from this folder:

`pip install -r requirements.txt`

All the scripts work offline. Use the option `-h` to see the parameters of a script.

#### Tests

`python -m unittest discover tests`

### Damerau Levenshtein Distance

This script allows detecting domains which have names that are very close to well-known domains. This is a common strategy used by attackers to trick users and make them click in phishing emails, or to hide in plain sight the traffic of malware to C&C servers, etc.

#### Usage

`damerau_levenshtein_distance.py -t <domains> -i <input file> -o <output file>`

Example:

`python damerau_levenshtein_distance.py -t domains -i target_domains.csv -o results.txt`

As input the script expects a 1 column list of the target domains to be evaluated.

Sample input:

`cloudflare.com`

`github.com`

`hello.com`

`gooogle.com`

`linkedin.com`

`faceboook.com`

`gmail.com`

`random123456789.com`

Sample output:

`{"gooogle.com": {"google.cm": 0.18181818181818182, "google.com": 0.09090909090909091}}`

`{"faceboook.com": {"facebook.com": 0.07692307692307693}}`

### Hunting on Bro DNS logs using Isolation Forest

This script allows detecting outliers in Bro DNS logs using the Isolation Forest algorithm as implemented in the Python library [scikit-learn](http://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html). This method does not detect "evil" by default but it can help to identify rare events within a large number of DNS requests. Some of these rare events may be malicious in nature and could be spotted visually by analysts having a good knowledge of the environment they're defending.

#### Requirements

The Bro (now called Zeek) DNS log records must have JSON format, with one record per line.

#### Usage

`bro-dns-iforest.py -i <Bro DNS file> -c <contamination>`

The script saves the results in two different files: outliers.json and kmeans-clusters.json. The first file contains all the outlier events detected and the second the same events but clustered using the algorithm KMeans.

The user can set the value for the [contamination](http://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html) parameter which can have a direct impact on how many outliers the algorightm will return. In general with higher values of contamination more outliers will be returned. The value must be greater than 0 and not greater than 0.5. The default value is 0.1.

Failed lookups, which have no TTLs, are included in the analysis because a large number of them can be a sign of DGA-enabled malware.

### Hunting for DGA-enabled malware in packet captures or DNS logs

This script allows detecting randomly generated domains which are typically used by DGA-enabled malware. The script takes as input a packet capture of network traffic or a CSV file with the list of domains extracted from DNS logs or other sources.

#### Usage

`dga-hunt.py -s <csv/pcap> -i <input file> -o <output file>`

Example:

`python dga-hunt.py -s pcap -i data/capture_win11_dga_locky.pcap -o results.txt`

CSV files must have the domains in the first column. A header is optional.

The script evaluates registered domains, e.g. `google.co.uk` for `www.google.co.uk`, and ignores the ones in a list of popular domains. Some legitimate domains may still be reported, and domains generated from dictionary words are usually not detected.
