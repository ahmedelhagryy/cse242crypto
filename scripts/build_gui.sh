#!/usr/bin/env bash
# Build a standalone desktop binary for the optional GUI with PyInstaller.
#
# PyInstaller is deliberately NOT a project dependency, and this script never
# installs anything.  If it is missing, the script prints the exact command to
# run and exits non-zero.
#
# A frozen binary runs ONLY on the operating system (and CPU architecture) it
# was built on; PyInstaller does not cross-compile.  Build once per target OS.
#
# Usage:
#   scripts/build_gui.sh              # uses ./.venv/bin/python
#   PYTHON=/path/to/python scripts/build_gui.sh
#
# Outputs (both git-ignored): ./build/ and ./dist/cse242crypto-gui

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

python="${PYTHON:-$root/.venv/bin/python}"

if [ ! -x "$python" ]; then
    echo "error: interpreter not found or not executable: $python" >&2
    echo "       create the virtual environment first (see README.md) or set PYTHON=/path/to/python" >&2
    exit 1
fi

if ! "$python" -c "import PyInstaller" >/dev/null 2>&1; then
    cat >&2 <<EOF
error: PyInstaller is not installed for this interpreter:
       $python

PyInstaller is optional and is not a project dependency.  Install it into the
same virtual environment, then run this script again:

    $python -m pip install pyinstaller

Nothing was installed and nothing was built.  A binary produced by this script
runs only on the operating system it was built on.
EOF
    exit 1
fi

version="$("$python" -c 'import PyInstaller; print(PyInstaller.__version__)')"
echo "using $python (PyInstaller $version)"

"$python" -m PyInstaller \
    --noconfirm \
    --clean \
    --onefile \
    --windowed \
    --name cse242crypto-gui \
    --paths "$root" \
    --distpath "$root/dist" \
    --workpath "$root/build/pyinstaller" \
    --specpath "$root/build" \
    "$root/gui/__main__.py"

echo
echo "binary: $root/dist/cse242crypto-gui"
echo "note: this binary runs only on the OS and CPU architecture it was built on."
