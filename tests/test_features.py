import numpy as np

from veilsight import beacon
from veilsight.features import CHANNEL_FEATURES, DNS_FEATURES
from veilsight.textstats import entropy, split_domain


def test_beacon_needs_evidence():
    assert beacon.stats(np.array([1.0, 2.0]), np.array([1, 1]))["beacon_score"] == 0.0


def test_split_domain():
    assert split_domain("a.b.example.com") == ("a.b", "example.com")
    assert split_domain("www.bbc.co.uk") == ("www", "bbc.co.uk")
    assert split_domain("example.com") == ("", "example.com")


def test_entropy():
    assert entropy("aaaa") == 0
    assert entropy("3f9a0c1be7d24658") > 3.5 > entropy("wwwgoogle")


def test_real_tables_have_all_features(real):
    for cap, t in real["by_capture"].items():
        assert set(CHANNEL_FEATURES) <= set(t["channel"].columns), cap
        assert set(DNS_FEATURES) <= set(t["dns"].columns), cap
