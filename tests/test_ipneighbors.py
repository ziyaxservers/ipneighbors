import pytest

import ipneighbors as ipn


# --- parse_rapiddns_table --------------------------------------------------

SAMPLE = """
<table id="table" class="table">
  <tr><td>a.example.com</td><td>1.2.3.4</td><td>A</td></tr>
  <tr><td>b.example.com</td><td>1.2.3.4</td><td>A</td></tr>
</table>
"""


def test_parse_rapiddns_table_extracts_rows():
    rows = ipn.parse_rapiddns_table(SAMPLE)
    assert [r[0] for r in rows] == ["a.example.com", "b.example.com"]


def test_parse_rapiddns_table_no_table():
    assert ipn.parse_rapiddns_table("<html>nothing</html>") == []


# --- expand ----------------------------------------------------------------

def test_expand_single_ip():
    assert ipn.expand(["1.2.3.4"], 256) == ["1.2.3.4"]


def test_expand_cidr_and_dedup():
    ips = ipn.expand(["10.0.0.0/30", "10.0.0.1"], 256)
    assert ips == ["10.0.0.1", "10.0.0.2"]


def test_expand_rejects_oversized_cidr():
    with pytest.raises(SystemExit):
        ipn.expand(["10.0.0.0/8"], 256)


# --- from_hackertarget (offline) -------------------------------------------

def test_from_hackertarget_parses_lines(monkeypatch):
    monkeypatch.setattr(ipn, "fetch", lambda url, t: "a.com\nb.com\n")
    assert ipn.from_hackertarget("1.2.3.4", 1.0) == {"a.com", "b.com"}


def test_from_hackertarget_handles_error_text(monkeypatch):
    monkeypatch.setattr(ipn, "fetch", lambda url, t: "error: API count exceeded")
    assert ipn.from_hackertarget("1.2.3.4", 1.0) == set()


# --- lookup ----------------------------------------------------------------

def test_lookup_ptr_only_skips_sources(monkeypatch):
    monkeypatch.setattr(ipn, "ptr", lambda ip: "host.example.com")
    called = {"n": 0}

    def tracker(ip, t):
        called["n"] += 1
        return {"x.com"}

    monkeypatch.setitem(ipn.SOURCES, "rapiddns", tracker)
    rec = ipn.lookup("1.2.3.4", ["rapiddns"], 1.0, passive=False)
    assert rec["ptr"] == "host.example.com"
    assert rec["domains"] == [] and called["n"] == 0


def test_lookup_collects_passive(monkeypatch):
    monkeypatch.setattr(ipn, "ptr", lambda ip: "")
    monkeypatch.setitem(ipn.SOURCES, "rapiddns", lambda ip, t: {"b.com", "a.com"})
    rec = ipn.lookup("1.2.3.4", ["rapiddns"], 1.0, passive=True)
    assert rec["domains"] == ["a.com", "b.com"]


# --- unique_domains --------------------------------------------------------

def test_unique_domains_merges_and_sorts():
    results = [
        {"domains": ["b.com", "a.com"]},
        {"domains": ["a.com", "c.com"]},
        {"domains": []},
    ]
    assert ipn.unique_domains(results) == ["a.com", "b.com", "c.com"]
