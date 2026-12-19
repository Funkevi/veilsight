from veilsight.zeek import read_log

TSV = """#separator \\x09
#set_separator\t,
#empty_field\t(empty)
#unset_field\t-
#path\tconn
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tspl
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tvector[int]
1700000000.5\tCabc\t10.0.0.1\t50000\t1.2.3.4\t443\ttcp\tssl\t0.5\t300\t200\tSF\t517,-1400,64
1700000060.5\tCdef\t10.0.0.1\t50001\t1.2.3.4\t443\ttcp\t-\t-\t-\t-\tS0\t(empty)
"""


def test_tsv(tmp_path):
    p = tmp_path / "conn.log"
    p.write_text(TSV)
    df = read_log(p)
    assert list(df["src"]) == ["10.0.0.1", "10.0.0.1"]
    assert df.loc[0, "spl"] == [517, -1400, 64] and df.loc[1, "spl"] == []
    assert df["orig_bytes"].isna().iloc[1]
    assert df["dport"].iloc[0] == 443


def test_json(tmp_path):
    p = tmp_path / "ssl.log"
    p.write_text('{"ts":1700000000.1,"uid":"C1","id.orig_h":"10.0.0.2","id.resp_h":"5.6.7.8",'
                 '"id.resp_p":443,"server_name":"x.example","ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1","established":true}\n')
    df = read_log(p)
    assert df.loc[0, "dst"] == "5.6.7.8" and bool(df.loc[0, "established"])
