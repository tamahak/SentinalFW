"""Build script: compile the Cython black box, then freeze with PyInstaller.

Usage (on Windows 11, with python + a C compiler + optional Rust toolchain):

    pip install cython pyinstaller
    python build.py

Produces:
    dist/sentinel-agent/sentinel-agent.exe   (frozen app, black box as .pyd)
"""

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

def run(cmd: list[str]) -> None:
    print(">", " ".join(cmd))
    subprocess.check_call(cmd)

def cythonize_blackbox() -> bool:
    try:
        from Cython.Build import cythonize  # type: ignore
    except ImportError:
        print("[!] Cython not installed — shipping Python fallback engine instead.")
        return False
    pyx = ROOT / "src" / "sentinel" / "core" / "blackbox.pyx"
    cythonize([str(pyx)], language_level="3", compiler_directives={"boundscheck": False})
    print("[+] blackbox.pyx -> native extension")
    return True

def build_rust_helper() -> None:
    if shutil.which("cargo") is None:
        print("[!] cargo not found — skipping Rust integrity helper (Python fallback used).")
        return
    subprocess.check_call(["cargo", "build", "--release"],
                          cwd=ROOT / "rust" / "sentinel-integrity")
    print("[+] sentinel-integrity.exe built")

def freeze(compiled: bool) -> None:
    cmd = [sys.executable, "-m", "PyInstaller",
           "--name", "sentinel-agent",
           "--onefile", "--console",
           "--paths", str(ROOT / "src")]
    if compiled:
        # keep the Python mirror out of the production build
        cmd += ["--exclude-module", "sentinel.core.engine_fallback"]
    cmd.append(str(ROOT / "src" / "sentinel" / "__main__.py"))
    run(cmd)
    print("[+] dist/sentinel-agent/sentinel-agent.exe ready")

if __name__ == "__main__":
    compiled = cythonize_blackbox()
    build_rust_helper()
    freeze(compiled)
