LATEXMK ?= latexmk
PDFLATEX ?= pdflatex
MAIN := main
BUILD_DIR := build

.PHONY: all pdf clean distclean check

all: pdf

pdf:
	$(LATEXMK) -pdf -interaction=nonstopmode -halt-on-error -outdir=$(BUILD_DIR) $(MAIN).tex

fallback-pdf:
	mkdir -p $(BUILD_DIR)
	$(PDFLATEX) -interaction=nonstopmode -halt-on-error -output-directory=$(BUILD_DIR) $(MAIN).tex
	bibtex $(BUILD_DIR)/$(MAIN)
	$(PDFLATEX) -interaction=nonstopmode -halt-on-error -output-directory=$(BUILD_DIR) $(MAIN).tex
	$(PDFLATEX) -interaction=nonstopmode -halt-on-error -output-directory=$(BUILD_DIR) $(MAIN).tex

check:
	grep -R "TODO\|TBD" -n main.tex sections references.bib || true

clean:
	rm -rf $(BUILD_DIR)/*.aux $(BUILD_DIR)/*.bbl $(BUILD_DIR)/*.blg $(BUILD_DIR)/*.fls $(BUILD_DIR)/*.fdb_latexmk $(BUILD_DIR)/*.log $(BUILD_DIR)/*.out $(BUILD_DIR)/*.toc $(BUILD_DIR)/*.run.xml $(BUILD_DIR)/*.bcf

distclean:
	rm -rf $(BUILD_DIR)
