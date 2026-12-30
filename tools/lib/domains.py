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

"""Helpers for working with domain names, shared by the hunting scripts."""

import sqlite3
from contextlib import closing
from pathlib import Path

import tldextract

TOOLS_DIR = Path(__file__).resolve().parent.parent
TOP_DOMAINS_DB = TOOLS_DIR / 'shared' / 'top_domains.sqlite'

# Use the public suffix list bundled with tldextract, so no network access is needed
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def registered_domain(name):
    """Return the registered domain of a host name (www.google.co.uk -> google.co.uk).

    Returns an empty string if the name has no valid public suffix, which is the
    case for IP addresses, local names and CSV headers.
    """
    return _extract(name.strip().rstrip('.').lower()).top_domain_under_public_suffix


def load_top_domains(limit=None):
    """Return the set of most popular domains, or only the first `limit` of them."""
    query = 'SELECT domain FROM domains ORDER BY rowid LIMIT ?'
    with closing(sqlite3.connect(TOP_DOMAINS_DB)) as con:
        rows = con.execute(query, (-1 if limit is None else limit,))
        return {row[0].lower() for row in rows}
