"""Tests never call OSV.dev/FIRST.org: vulnerability lookups use only the local cache."""
import os

os.environ.setdefault("TRACEMAP_VULN_LOOKUPS", "0")
