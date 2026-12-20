"""One-command demo on real traffic (see veilsight/demo.py).

    python scripts/demo.py [--open] [--out DIR]
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from veilsight.demo import main  # noqa: E402

if __name__ == "__main__":
    main()
