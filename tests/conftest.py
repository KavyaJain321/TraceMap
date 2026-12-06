"""Tests never call OSV.dev/FIRST.org or rdap.org: lookups use only local caches or injected fakes."""
import os

os.environ.setdefault("TRACEMAP_VULN_LOOKUPS", "0")
os.environ["TRACEMAP_RDAP"] = "0"
os.environ["TRACEMAP_EDGE_MODEL"] = "0"  # graph uses the fixed confidence rule, not a model trained on local labels
