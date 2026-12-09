#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if command -v latexmk >/dev/null 2>&1; then
  make pdf
elif command -v pdflatex >/dev/null 2>&1 && command -v bibtex >/dev/null 2>&1; then
  make fallback-pdf
else
  echo "No LaTeX compiler found. Install latexmk or pdflatex+bibtex, then run ./build.sh." >&2
  exit 127
fi
