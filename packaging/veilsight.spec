# Build: pyinstaller packaging/veilsight.spec --distpath dist --workpath build
from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules, collect_data_files

root = Path(SPECPATH).parent
datas = [(str(root / "samples" / "ctu"), "samples/ctu"),
         (str(root / "configs"), "configs"),
         (str(root / "packaging" / "veilsight.png"), "packaging")]
datas += collect_data_files("shap")
hidden = collect_submodules("sklearn.ensemble") + collect_submodules("sklearn.tree") + ["sklearn.utils._typedefs",
          "sklearn.neighbors._partition_nodes", "scipy.special.cython_special", "shap.explainers._tree"]

a = Analysis([str(root / "packaging" / "app.py")], pathex=[str(root)], datas=datas, hiddenimports=hidden,
             excludes=["torch", "tensorflow", "IPython", "jupyter", "notebook", "pytest", "PyQt5", "PySide6"],
             noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="veilsight", icon=str(root / "packaging" / "veilsight.ico"),
          console=False, upx=False)
coll = COLLECT(exe, a.binaries, a.datas, name="veilsight", upx=False)
