#!/usr/bin/env python3
"""Sucht die unbekannte Payload des anacron-Backdoors (CVE-2026-159651).

Gesucht: 4096 Bytes mit dem SHA-256 aus ZIEL. Pakete werden nur gestreamt und
im Speicher gelesen, nie installiert, entpackt abgelegt oder ausgeführt.
Benötigt Python >= 3.14 (zstd in der Standardbibliothek), sonst nichts.

  python -I suche.py selbsttest
  python -I suche.py lookup
  python -I suche.py plan
  python -I suche.py scan --max-minuten 60 --max-gb 20
  python -I suche.py scan --paket anacron
  python -I suche.py scan --snapshot 20260601T000000Z

Der Fortschritt steht in suche.db; ein erneuter Aufruf setzt dort fort.
"""
import argparse, base64, bz2, gzip, hashlib, http.client, io, json, lzma, os
import sqlite3, sys, tarfile, threading, time, urllib.error, urllib.request, zlib
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

ZIEL = bytes.fromhex("d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d")
BLOCK = 4096
CHUNK = 256 * BLOCK
MAX_INNEN = 32 * 1024 * 1024      # Obergrenze für entpackte innere Archive
REPO = "https://github.com/nhh/anacron-backdoor-research"
# Jede Anfrage sagt, wer hier warum sucht. Die Kontaktadresse kommt aus der
# Umgebungsvariable SCAN_KONTAKT und steht absichtlich nicht im Repository.
KONTAKT = os.environ.get("SCAN_KONTAKT", "").strip()
UA = {"User-Agent": "anacron-payload-search/1.0 (security research: searching packages "
                    f"for the CVE-2026-159651 payload; +{REPO}{'; ' + KONTAKT if KONTAKT else ''})"}
if KONTAKT:
    UA["From"] = KONTAKT          # RFC 9110, Abschnitt 10.1.2
MARKER = {
    "tmp-pfad": b"/tmp/anacron-",
    "schluessel-base64": b"AAAAAAABKCDX8ts7Ik86X",
    "schluessel-hex": ZIEL.hex().encode(),
    "schluessel-binaer": ZIEL,
}
UEBERLAPP = max(map(len, MARKER.values())) - 1
DB = Path(__file__).resolve().parent / "suche.db"


# ---------- Inhalt prüfen ----------
def ist_ziel(b, ziel):
    return hashlib.sha256(b).digest() == ziel


def pruefe_rest(b, ziel):
    """Kürzere Daten: der Angreifer könnte sie erst beim Ablegen auffüllen."""
    if not b:
        return False
    for basis in {b, b.rstrip(b"\r\n")}:
        for fuell in (b"\0", b"\n", b" "):
            if ist_ziel(basis.ljust(BLOCK, fuell), ziel):
                return True
    return False


def pruefe_strom(lies, ziel):
    """Liefert Trefferarten; prüft jeden 4096-Byte-Block, das Dateiende und Marker."""
    funde, ende, anfang, gesamt = set(), b"", b"", 0
    while True:
        teil = lies(CHUNK)
        while teil and len(teil) % BLOCK:          # auf Blockgrenze auffüllen
            mehr = lies(BLOCK - len(teil) % BLOCK)
            if not mehr:
                break
            teil += mehr
        if not teil:
            break
        if gesamt == 0:
            anfang = teil[:6]
        gesamt += len(teil)
        for i in range(0, len(teil) - BLOCK + 1, BLOCK):
            if ist_ziel(teil[i:i + BLOCK], ziel):
                funde.add("PAYLOAD")
        rest = len(teil) % BLOCK
        if rest and pruefe_rest(teil[-rest:], ziel):
            funde.add("PAYLOAD")
        fenster = ende[-UEBERLAPP:] + teil
        for name, m in MARKER.items():
            if m in fenster:
                funde.add(name)
        ende = (ende + teil)[-BLOCK:]
    if gesamt > BLOCK and ist_ziel(ende, ziel):
        funde.add("PAYLOAD")
    return funde, anfang


def entpacke(b):
    if b[:2] == b"\x1f\x8b":
        f = gzip.GzipFile(fileobj=io.BytesIO(b))
    elif b[:6] == b"\xfd7zXZ\0":
        f = lzma.LZMAFile(io.BytesIO(b))
    elif b[:3] == b"BZh":
        f = bz2.BZ2File(io.BytesIO(b))
    else:
        return None
    try:
        return f.read(MAX_INNEN)
    except (OSError, EOFError, lzma.LZMAError, zlib.error, ValueError):
        return None


def pruefe_datei(f, groesse, ziel):
    kopf = f.read(6)
    gepackt = kopf[:2] == b"\x1f\x8b" or kopf == b"\xfd7zXZ\0" or kopf[:3] == b"BZh"
    if gepackt and groesse <= MAX_INNEN:
        roh = kopf + f.read()
        funde, _ = pruefe_strom(io.BytesIO(roh).read, ziel)
        innen = entpacke(roh)
        if innen:
            funde |= pruefe_strom(io.BytesIO(innen).read, ziel)[0]
            if innen[257:262] == b"ustar":         # Tar: Dateien liegen auf 512er-Grenzen
                for i in range(0, len(innen) - BLOCK + 1, 512):
                    if ist_ziel(innen[i:i + BLOCK], ziel):
                        funde.add("PAYLOAD")
        return funde
    puffer = [kopf]

    def lies(n):
        if puffer:
            k = puffer.pop()
            return k + f.read(n - len(k)) if k else b""
        return f.read(n)
    return pruefe_strom(lies, ziel)[0]


# ---------- .deb lesen (ar + tar) ----------
class HashLeser:
    def __init__(self, f):
        self.f, self.h, self.n = f, hashlib.sha256(), 0

    def read(self, n):
        teile = []
        while n > 0:
            b = self.f.read(min(n, 1 << 20))
            if not b:
                break
            self.h.update(b)
            self.n += len(b)
            n -= len(b)
            teile.append(b)
        return b"".join(teile)


class Ausschnitt:
    def __init__(self, f, n):
        self.f, self.rest = f, n

    def read(self, n=-1):
        n = self.rest if n is None or n < 0 else min(n, self.rest)
        b = self.f.read(n)
        self.rest -= len(b)
        return b


def scanne_deb(strom, ziel=ZIEL):
    """Rückgabe: (Liste (Pfad, Art), Anzahl Dateien, sha256, Bytes)"""
    r = HashLeser(strom)
    if r.read(8) != b"!<arch>\n":
        raise ValueError("kein ar-Archiv")
    treffer, anzahl, daten_gesehen = [], 0, False
    while True:
        k = r.read(60)
        if len(k) < 60:
            break
        name = k[:16].decode("ascii", "replace").strip().rstrip("/")
        groesse = int(k[48:58])
        teil = Ausschnitt(r, groesse)
        if name.startswith(("control.tar", "data.tar")):
            endung = name.partition(".tar")[2].lstrip(".")
            if endung not in ("", "gz", "xz", "bz2", "zst"):
                raise ValueError("unbekannte Kompression: " + name)
            with tarfile.open(fileobj=teil, mode="r|" + endung) as t:
                for m in t:
                    if m.isreg() and m.size:
                        anzahl += 1
                        for art in pruefe_datei(t.extractfile(m), m.size, ziel):
                            treffer.append((name.split(".")[0] + ":" + m.name, art))
            daten_gesehen |= name.startswith("data.tar")
        while teil.read(1 << 20):
            pass
        if groesse % 2:
            r.read(1)
    if not daten_gesehen:
        raise ValueError("data.tar fehlt")
    return treffer, anzahl, r.h.hexdigest(), r.n


# ---------- Netz ----------
lokal = threading.local()


def oeffne(url):
    """GET mit wiederverwendeter Verbindung je Thread."""
    u = urlsplit(url)
    c = getattr(lokal, "c", None)
    if c is None or lokal.host != u.netloc:
        c = lokal.c = http.client.HTTPSConnection(u.netloc, timeout=60)
        lokal.host = u.netloc
    c.request("GET", u.path, headers=UA)
    a = c.getresponse()
    if a.status in (301, 302, 303, 307, 308):
        ort = urljoin(url, a.headers["Location"])
        a.read()
        return urllib.request.urlopen(urllib.request.Request(ort, headers=UA), timeout=60)
    if a.status != 200:
        a.read()
        raise OSError(f"HTTP {a.status}")
    return a


def schliesse():
    if getattr(lokal, "c", None):
        lokal.c.close()
        lokal.c = None


def paketliste(basis, suite, bereich, arch):
    url = f"{basis}/dists/{suite}/{bereich}/binary-{arch}/Packages.xz"
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as a:
        text = lzma.decompress(a.read()).decode("utf-8", "replace")
    pakete = []
    for absatz in text.split("\n\n"):
        d = dict(z.split(": ", 1) for z in absatz.split("\n") if ": " in z and z[0] != " ")
        if "Filename" in d:
            pakete.append((d["Package"], d["Version"], d["Filename"], int(d["Size"]), d["SHA256"]))
    return pakete


def auswahl(a):
    basis = (f"https://snapshot.debian.org/archive/debian/{a.snapshot}"
             if a.snapshot else "https://deb.debian.org/debian")
    pakete = paketliste(basis, a.suite, a.bereich, a.arch)
    gesamt = len(pakete)
    if a.paket:
        pakete = [p for p in pakete if p[0] in a.paket]
    elif a.vergleich:
        # Pakete, die unverändert schon in der älteren Suite liegen, zurückstellen
        alt = {p[4] for p in paketliste("https://deb.debian.org/debian",
                                        a.vergleich, a.bereich, a.arch)}
        pakete = [p for p in pakete if p[4] not in alt]
    pakete.sort(key=lambda p: p[3])
    return basis, pakete, gesamt


# ---------- Befehle ----------
def lookup(_):
    h = ZIEL.hex()
    quellen = {
        "Software Heritage (Quellcode-Archiv)":
            f"https://archive.softwareheritage.org/api/1/content/sha256:{h}/",
        "CIRCL hashlookup (bekannte Dateien, u. a. Linux-Pakete)":
            f"https://hashlookup.circl.lu/lookup/sha256/{h}",
    }
    for name, url in quellen.items():
        try:
            req = urllib.request.Request(url, headers=UA | {"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=40) as a:
                print(f"TREFFER  {name}\n{json.dumps(json.load(a), indent=2)[:3000]}")
        except urllib.error.HTTPError as e:
            print(f"{'nicht bekannt' if e.code == 404 else f'FEHLER HTTP {e.code}'}  {name}")
        except Exception as e:
            print(f"FEHLER  {name}: {e}")


def db_auf():
    db = sqlite3.connect(DB)
    db.execute("CREATE TABLE IF NOT EXISTS geprueft(sha TEXT PRIMARY KEY, paket, version, dateien INT, bytes INT)")
    db.execute("CREATE TABLE IF NOT EXISTS treffer(url, pfad, art, UNIQUE(url, pfad, art))")
    return db


def plan(a):
    _, pakete, gesamt = auswahl(a)
    fertig = {z[0] for z in db_auf().execute("SELECT sha FROM geprueft")}
    offen = [p for p in pakete if p[4] not in fertig]
    print(f"{gesamt} Pakete in der Liste, {len(pakete)} ausgewählt, {len(offen)} noch offen")
    print(f"Offener Download: {sum(p[3] for p in offen) / 1e9:.1f} GB")
    for mb in (0.1, 1, 10, 100):
        k = [p for p in offen if p[3] <= mb * 1e6]
        print(f"  bis {mb:>5} MB je Paket: {len(k):>6} Pakete, {sum(p[3] for p in k) / 1e9:6.1f} GB")


def scan(a):
    if not KONTAKT:
        print("Hinweis: SCAN_KONTAKT ist nicht gesetzt, Anfragen nennen nur das Repository.")
    db = db_auf()
    basis, pakete, _ = auswahl(a)
    fertig = {z[0] for z in db.execute("SELECT sha FROM geprueft")}
    offen = [p for p in pakete if a.paket or p[4] not in fertig]
    if not offen:
        print("Nichts zu prüfen.")
        return 0
    start, budget = time.time(), a.max_gb * 1e9
    n = dateien = menge = fehler = payload = 0

    def arbeite(p):
        url = f"{basis}/{quote(p[2])}"
        for versuch in range(3):
            try:
                erg = scanne_deb(oeffne(url))
                if erg[2] != p[4]:
                    raise ValueError("SHA-256 des Pakets stimmt nicht mit dem Index überein")
                return p, url, erg, None
            except Exception as e:
                schliesse()
                letzter = f"{type(e).__name__}: {e}"
                time.sleep(2 ** versuch)
        return p, url, None, letzter

    quelle, laufend, meldung = iter(offen), set(), start
    with ThreadPoolExecutor(a.jobs) as pool:
        while True:
            while len(laufend) < a.jobs * 2 and time.time() - start < a.max_minuten * 60:
                p = next(quelle, None)
                if p is None or budget < p[3]:
                    quelle = iter(())
                    break
                budget -= p[3]
                laufend.add(pool.submit(arbeite, p))
            if not laufend:
                break
            fertige, laufend = wait(laufend, return_when=FIRST_COMPLETED)
            for f in fertige:
                p, url, erg, err = f.result()
                if err:
                    fehler += 1
                    print(f"FEHLER {p[0]}: {err}")
                    continue
                n += 1
                dateien += erg[1]
                menge += erg[3]
                for pfad, art in erg[0]:
                    payload += art == "PAYLOAD"
                    print(f"{'!!! PAYLOAD' if art == 'PAYLOAD' else 'Marker ' + art}: {url} -> {pfad}")
                    db.execute("INSERT OR IGNORE INTO treffer VALUES(?,?,?)", (url, pfad, art))
                db.execute("INSERT OR REPLACE INTO geprueft VALUES(?,?,?,?,?)",
                           (p[4], p[0], p[1], erg[1], erg[3]))
                db.commit()
            if time.time() - meldung > 15:
                meldung = time.time()
                print(f"  ... {n}/{len(offen)} Pakete, {menge / 1e6:.0f} MB", flush=True)
    s = time.time() - start
    print(f"\n{n} Pakete, {dateien} Dateien, {menge / 1e6:.0f} MB in {s:.0f} s "
          f"({n / s:.1f} Pakete/s, {menge / 1e6 / s:.1f} MB/s)")
    print(f"Payload-Treffer: {payload} | Fehler: {fehler} | noch offen: {len(offen) - n}")
    return 0


def selbsttest(_):
    payload = b"echo harmlos".ljust(BLOCK, b"\0")
    ziel = hashlib.sha256(payload).digest()
    innen = io.BytesIO()
    with tarfile.open(fileobj=innen, mode="w") as t:
        for name, b in (("x", b"abc"), ("versteckt", payload)):
            i = tarfile.TarInfo(name)
            i.size = len(b)
            t.addfile(i, io.BytesIO(b))
    faelle = {
        "exakt": (payload, True),
        "ohne-auffuellung": (b"echo harmlos\n", True),
        "block-in-grosser-datei": (b"A" * BLOCK * 300 + payload + b"B" * 77, True),
        "am-dateiende": (b"C" * 5001 + payload, True),
        "gzip": (gzip.compress(payload), True),
        "tar.gz": (gzip.compress(innen.getvalue()), True),
        "negativ": (b"D" * 9000, False),
        "gzip-daten-kaputt": (gzip.compress(b"")[:10] + b"\xff" * 50, False),
        "leer-gzip-kaputt": (b"\x1f\x8b" + b"kaputt" * 9, False),
    }

    def tarball(inhalt, modus):
        o = io.BytesIO()
        with tarfile.open(fileobj=o, mode=modus) as t:
            for name, b in inhalt.items():
                i = tarfile.TarInfo(name)
                i.size = len(b)
                t.addfile(i, io.BytesIO(b))
        return o.getvalue()

    ok = True
    for komp in ("xz", "gz", "zst"):
        deb = b"!<arch>\n"
        for name, b in (("debian-binary", b"2.0\n"),
                        ("control.tar." + komp, tarball({"postinst": b"touch /tmp/anacron-abc"}, "w:" + komp)),
                        ("data.tar." + komp, tarball({k: v[0] for k, v in faelle.items()}, "w:" + komp))):
            deb += f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(b):<10}`\n".encode() + b + b"\n" * (len(b) % 2)
        treffer, _, sha, _ = scanne_deb(io.BytesIO(deb), ziel)
        gefunden = {p.split(":")[1] for p, art in treffer if art == "PAYLOAD"}
        for name, (_, soll) in faelle.items():
            gut = (name in gefunden) == soll
            ok &= gut
            print(f"{'ok    ' if gut else 'FEHLER'} {komp}: {name}")
        gut = ("control:postinst", "tmp-pfad") in treffer and sha == hashlib.sha256(deb).hexdigest()
        ok &= gut
        print(f"{'ok    ' if gut else 'FEHLER'} {komp}: Marker im postinst, Paket-Hash")
    key = base64.urlsafe_b64decode("AAAAAAABKCDX8ts7Ik86X-Q2VTTTxku_iT9TKb6r1pjTxl-5OWTQHS91c3Ivc2Jpbi9hbmFjcm9u")
    gut = key[8:40] == ZIEL
    ok &= gut
    print(f"{'ok    ' if gut else 'FEHLER'} ZIEL entspricht dem Schlüssel im Backdoor")
    return 0 if ok else 1


def main():
    sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="befehl", required=True)
    sub.add_parser("selbsttest").set_defaults(f=selbsttest)
    sub.add_parser("lookup").set_defaults(f=lookup)
    for name, f in (("plan", plan), ("scan", scan)):
        s = sub.add_parser(name)
        s.set_defaults(f=f)
        s.add_argument("--suite", default="sid")
        s.add_argument("--bereich", default="main")
        s.add_argument("--arch", default="amd64")
        s.add_argument("--snapshot", help="Zeitstempel für snapshot.debian.org, z. B. 20260601T000000Z")
        s.add_argument("--vergleich", default="trixie",
                       help="unveränderte Pakete dieser Suite überspringen ('' = alles prüfen)")
        s.add_argument("--paket", action="append", help="nur dieses Paket (mehrfach möglich)")
        s.add_argument("--jobs", type=int, default=6)
        s.add_argument("--max-minuten", type=float, default=60)
        s.add_argument("--max-gb", type=float, default=20)
    a = ap.parse_args()
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
