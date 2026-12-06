# HC640 paper (IACR ePrint draft)

`hc640.tex` is the source; `hc640.pdf` is the compiled draft (9 pages).

```sh
cd paper && pdflatex hc640.tex && pdflatex hc640.tex
```

Before submitting:
- Fill in the author, affiliation, contact and repository URL (shown in red in the PDF).
- Write the acknowledgements, including the AI-assistance disclosure.
- References verified against publisher, DBLP, IACR, NIST and RFC Editor records (November 2026). FIPS 205, Frodo (CCS 2016) and Lean 4 (CADE 2021) entries were added in December 2026: check them the same way. Re-check page numbers if the venue requires them.
- Re-measure the performance numbers on the machine you'll report, or keep them as stated (Intel Xeon VM, ±20%).
