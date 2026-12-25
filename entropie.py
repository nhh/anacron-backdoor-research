#!/usr/bin/env python3
"""Sucht in Quelltext nach Zeichenketten mit hoher Entropie.

  python entropie.py datei.c [weitere Dateien] [--schwelle 4.5] [--laenge 20]

Bei .patch- und .diff-Dateien werden nur die neu hinzugefügten Zeilen geprüft.
Die Dateien werden nur gelesen, nie ausgeführt.
"""
import argparse
import math
import re
from collections import Counter


def entropie(text):
    """Shannon-Entropie in Bit pro Zeichen."""
    n = len(text)
    return -sum(k / n * math.log2(k / n) for k in Counter(text).values())


def zeilen(pfad):
    ist_patch = pfad.endswith((".patch", ".diff"))
    datei, nr = pfad, 0
    with open(pfad, encoding="utf-8", errors="replace") as f:
        for i, zeile in enumerate(f, 1):
            if not ist_patch:
                yield datei, i, zeile
            elif zeile.startswith("+++ "):
                datei = zeile[4:].strip().removeprefix("b/")
            elif zeile.startswith("@@"):
                nr = int(re.search(r"\+(\d+)", zeile)[1]) - 1
            elif zeile.startswith("+"):
                nr += 1
                yield datei, nr, zeile[1:]
            elif zeile.startswith(" "):
                nr += 1


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dateien", nargs="+")
    ap.add_argument("--schwelle", type=float, default=4.5, help="Bit pro Zeichen")
    ap.add_argument("--laenge", type=int, default=20, help="Mindestlänge")
    a = ap.parse_args()

    # Zusammenhängende Zeichen aus dem Base64-Alphabet (beide Varianten)
    wort = re.compile(r"[A-Za-z0-9+/_=-]{%d,}" % a.laenge)
    funde = []
    for pfad in a.dateien:
        for datei, nr, zeile in zeilen(pfad):
            for treffer in wort.findall(zeile):
                h = entropie(treffer)
                if h >= a.schwelle:
                    funde.append((h, datei, nr, treffer))
    for h, datei, nr, treffer in sorted(funde, reverse=True):
        print(f"{h:.2f}  {datei}:{nr}  {treffer}")
    print(f"{len(funde)} Funde")


if __name__ == "__main__":
    main()
