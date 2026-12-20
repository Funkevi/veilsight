"""Entry point for the packaged desktop app (veilsight.exe).

veilsight.exe                     opens the app
veilsight.exe --selftest DIR      runs the full real-data demo without a window, log in DIR/selftest.log
"""
import multiprocessing
import sys
from pathlib import Path


def selftest(out: Path) -> int:
    import traceback
    import warnings
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "selftest.log", "w", encoding="utf-8") as log:
        sys.stdout = sys.stderr = log
        try:
            warnings.simplefilter("ignore")
            from veilsight import demo
            from veilsight.explain import Explainer  # noqa: F401
            report = demo.run(out / "demo")
            import shap  # noqa: F401
            print(f"SELFTEST OK shap={shap.__version__} report={report}")
            return 0
        except Exception:
            traceback.print_exc()
            print("SELFTEST FAILED")
            return 1


if __name__ == "__main__":
    multiprocessing.freeze_support()
    if len(sys.argv) >= 3 and sys.argv[1] == "--selftest":
        sys.exit(selftest(Path(sys.argv[2])))
    from veilsight.gui import main
    main()
