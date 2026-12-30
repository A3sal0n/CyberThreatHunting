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

from collections import defaultdict

from pyxdameraulevenshtein import normalized_damerau_levenshtein_distance

from lib.domains import load_top_domains

MAX_DISTANCE = 0.2


class DamerauLevenshtein:
    def __init__(self, data, top_domains=None):
        if top_domains is None:
            top_domains = load_top_domains(10000)
        self.data = {item.strip().lower() for item in data if item.strip()}
        self.top_domains = top_domains
        self.by_length = defaultdict(list)
        for domain in sorted(top_domains):
            self.by_length[len(domain)].append(domain)

    def candidates(self, item):
        """Yield the top domains whose length is close enough to be a match.

        The distance is at least the difference in length divided by the longest
        length, so all the other domains can be skipped without comparing them.
        """
        for length, domains in self.by_length.items():
            if abs(length - len(item)) < MAX_DISTANCE * max(length, len(item)):
                yield from domains

    def calc_distance_domains(self):
        output = []
        for item in sorted(self.data - self.top_domains):
            matches = {}
            for domain in self.candidates(item):
                dist = normalized_damerau_levenshtein_distance(item, domain)
                if 0 < dist < MAX_DISTANCE:
                    matches[domain] = dist
            if matches:
                output.append({item: matches})
        return output
