#!/usr/bin/env bash
# Build a Persian XeLaTeX document from this folder.
# Usage: ./run.sh [file.tex]   (default: template.tex)
# Requires: xelatex + xepersian (Debian/Ubuntu: texlive-xetex texlive-lang-arabic texlive-latex-extra)
# Fonts come from ./fonts, so no system font is needed.
set -euo pipefail
cd "$(dirname "$0")"

TEX="${1:-template.tex}"
NAME="${TEX%.tex}"

command -v xelatex >/dev/null || { echo "xelatex not found. Install texlive-xetex."; exit 1; }
kpsewhich xepersian.sty >/dev/null || { echo "xepersian not found. Install texlive-lang-arabic."; exit 1; }
[ -f "$TEX" ] || { echo "File not found: $TEX"; exit 1; }

# Two passes so the table of contents and page references resolve.
for _ in 1 2; do
  xelatex -interaction=nonstopmode -halt-on-error "$NAME.tex" >/dev/null 2>&1 \
    || { echo "Build failed. Last lines of $NAME.log:"; tail -n 30 "$NAME.log"; exit 1; }
done

rm -f "$NAME".{aux,log,out,toc,lof,lot,bbl,blg} missfont.log
echo "Built $NAME.pdf"
