import pytest

from veilsight import pipeline, samples


@pytest.fixture(scope="session")
def real():
    """Real Zeek logs (samples/ctu): train on 3 normal machines + TrickBot, Emotet and Dridex infections,
    test on 2 other normal machines + a different TrickBot and a different Emotet infection."""
    t = {n: pipeline.extract(samples.ROOT / n) for n in samples.TRAIN + samples.TEST}
    for n, d in t.items():
        for k in d:
            d[k]["capture"] = n
    stack = lambda names: {k: pipeline.pd.concat([t[n][k] for n in names], ignore_index=True)  # noqa: E731
                           for k in pipeline.KINDS}
    return {"train": stack(samples.TRAIN), "test": stack(samples.TEST), "by_capture": t}
