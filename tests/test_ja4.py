from veilsight.ja4 import ja4, parse

# Worked example from the FoxIO JA4 technical details (a Chrome ClientHello).
CIPHERS = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
           0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
EXTS = [0x001B, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002D, 0x000D, 0x0005, 0x0023,
        0x0012, 0x002B, 0xFF01, 0x000B, 0x000A, 0x0015]
SIGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]


def test_reference_fingerprint():
    fp = ja4(CIPHERS, EXTS, SIGS, supported_versions=[0x0304, 0x0303], alpn=["h2"])
    assert fp == "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_grease_and_order_are_ignored():
    a = ja4(CIPHERS, EXTS, SIGS, supported_versions=[0x0304], alpn=["h2"])
    b = ja4([0x0A0A] + CIPHERS[::-1], [0x1A1A] + EXTS[::-1], SIGS,
            supported_versions=[0x2A2A, 0x0304], alpn=["h2"])
    assert a == b


def test_no_sni_no_alpn():
    fp = ja4(CIPHERS, [e for e in EXTS if e not in (0, 0x10)], SIGS, version=0x0303, sni=False)
    assert fp.startswith("t12i1514" + "00")
    assert parse(fp)["sni"] is False and parse(fp)["alpn"] == "00"
