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

"""Detection of domains that imitate well-known domains or the user's own ones."""

import re
import unicodedata
from collections import defaultdict
from functools import lru_cache

from pyxdameraulevenshtein import normalized_damerau_levenshtein_distance

from lib.domains import registered_domain

MAX_DISTANCE = 0.2

# The most popular domains are compared by similarity, but only the names of the
# top ones are searched for inside other domains, to limit the false positives
SIMILARITY_DOMAINS = 10000
BRAND_DOMAINS = 1000
MIN_BRAND_LENGTH = 5
# Shorter names of the user's own domains must match a whole word
MIN_SUBSTRING_LENGTH = 4

# Characters of other alphabets that look like Latin letters. Letters with
# accents are not needed here because the accents are removed separately.
CONFUSABLES = str.maketrans({
    # Cyrillic
    'а': 'a', 'в': 'b', 'с': 'c', 'ԁ': 'd', 'е': 'e', 'һ': 'h', 'і': 'i', 'ј': 'j', 'к': 'k', 'ӏ': 'l',
    'м': 'm', 'п': 'n', 'о': 'o', 'р': 'p', 'ԛ': 'q', 'г': 'r', 'ѕ': 's', 'т': 't', 'ѵ': 'v', 'ԝ': 'w',
    'х': 'x', 'у': 'y',
    # Greek
    'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
    # Latin
    'ɑ': 'a', 'đ': 'd', 'ɡ': 'g', 'ħ': 'h', 'ı': 'i', 'ł': 'l', 'ø': 'o',
})


def decode_idn(domain):
    """Decode the internationalized labels of a domain (xn--pple-43d.com -> аpple.com)"""
    labels = []
    for label in domain.split('.'):
        if label.startswith('xn--'):
            try:
                label = label[4:].encode('ascii').decode('punycode')
            except UnicodeError:
                pass
        labels.append(label)
    return '.'.join(labels)


def to_latin(domain):
    """Replace the characters that look like Latin letters with those letters"""
    decomposed = unicodedata.normalize('NFKD', decode_idn(domain).lower())
    return ''.join(c for c in decomposed if not unicodedata.combining(c)).translate(CONFUSABLES)


def skeleton(domain):
    """Return a form of the domain that is the same for the domains that look alike"""
    return to_latin(domain).replace('0', 'o').replace('1', 'l').replace('rn', 'm').replace('vv', 'w')


def brand_name(domain):
    """Return the name of a domain without its public suffix (google.co.uk -> google)"""
    return registered_domain(domain).split('.')[0]


def words(name):
    return [word for word in re.split(r'[.-]', name) if word]


class LookalikeFinder:
    """Finds lookalikes of the domains in `top_domains`, ordered by popularity, and `own_domains`"""

    def __init__(self, top_domains, own_domains=()):
        self.own_domains = {registered_domain(domain) for domain in own_domains} - {''}
        self.known_domains = set(top_domains)

        similarity_domains = top_domains[:SIMILARITY_DOMAINS]
        self.legitimate = self.own_domains | set(similarity_domains)
        self.by_length = defaultdict(list)
        self.by_skeleton = {}
        for domain in [*sorted(self.own_domains), *similarity_domains]:
            self.by_length[len(domain)].append(domain)
            self.by_skeleton.setdefault(skeleton(domain), domain)

        self.own_names = {skeleton(brand_name(domain)): domain for domain in sorted(self.own_domains)}
        self.top_names = {}
        self.top_hosts = set()
        for domain in top_domains[:BRAND_DOMAINS]:
            name = brand_name(domain)
            if len(name) >= MIN_BRAND_LENGTH:
                self.top_names.setdefault(skeleton(name), domain)
                self.top_hosts.add(domain)

    def find(self, host):
        """Return a list with the domains imitated by a host name and how it was detected"""
        domain = registered_domain(host)
        if not domain or domain in self.legitimate:
            return []

        host = host.strip().rstrip('.').lower()
        matches = {}
        homograph = self.by_skeleton.get(skeleton(domain))
        if homograph:
            matches[homograph] = {'technique': 'homograph'}
        else:
            for target, distance in self.typos(to_latin(domain)):
                matches[target] = {'technique': 'typo', 'distance': round(distance, 4)}
        for target in self.brands(host, domain):
            matches.setdefault(target, {'technique': 'brand'})
        return [{'domain': host, 'target': target, **match} for target, match in matches.items()]

    @lru_cache(maxsize=None)
    def typos(self, domain):
        found = []
        for length, targets in self.by_length.items():
            # The distance is at least the difference in length divided by the longest
            # length, so the other domains can be skipped without comparing them
            if abs(length - len(domain)) < MAX_DISTANCE * max(length, len(domain)):
                for target in targets:
                    distance = normalized_damerau_levenshtein_distance(domain, target)
                    if 0 < distance < MAX_DISTANCE:
                        found.append((target, distance))
        return found

    def brands(self, host, domain):
        name = skeleton(domain.split('.')[0])
        subdomain = host[:-len(domain)].rstrip('.')
        full_name = f'{skeleton(subdomain)}.{name}'
        for own_name, target in self.own_names.items():
            if own_name in words(full_name):
                yield target
            elif len(own_name) >= MIN_SUBSTRING_LENGTH and own_name.replace('-', '') in full_name.replace('-', ''):
                yield target

        # Other popular domains, such as the ones for each country, are not lookalikes
        if domain in self.known_domains:
            return
        for word in words(name):
            if word in self.top_names:
                yield self.top_names[word]
        # Look for a complete domain in the subdomain, e.g. paypal.com.example.org
        labels = subdomain.split('.')
        for start in range(len(labels)):
            for end in range(start + 2, len(labels) + 1):
                candidate = '.'.join(labels[start:end])
                if candidate in self.top_hosts:
                    yield candidate
