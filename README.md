# anacron backdoor research (CVE-2026-159651)

Searching public package archives for the still unknown payload of the anacron
backdoor, plus notes on how the backdoor works and how it could have been caught.

## You found this link in your server logs?

Hello, and sorry for the noise. The requests come from [`suche.py`](suche.py), a
small script that looks for one specific file.

- **What it does:** downloads package indexes and `.deb` files over HTTPS, reads
  them in memory and compares hashes. Two public hash databases are queried once.
- **What it does not do:** no exploitation, no probing for vulnerabilities, no
  logins, and nothing from the packages is installed or executed.
- **Load:** at most 6 parallel connections by default. Every package is fetched
  once; finished packages are remembered and skipped.
- **How to recognise it:** the `User-Agent` starts with `anacron-payload-search/`.
- **Want it to stop?** Write to the address in the `From` header or open an issue.

## What we are looking for

| Property | Value |
|---|---|
| Size | 4096 bytes |
| SHA-256 | `d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d` |
| Place at trigger time | `/tmp/anacron-XXXXXXX` |

If you have a file with this hash, please do not run it. Preserve it and contact
your distribution's security team.

## The backdoor in short

The backdoor was found and disclosed by **Google Security**, see the
[oss-security post](https://www.openwall.com/lists/oss-security/2026/12/24/12).
The following is our own reading of the
[commit](https://salsa.debian.org/debian/anacron/-/commit/2ae4c0027845700e4ac8a9031c1804a0b318c8eb);
we did not run it.

1. **Key inside an error message.** `env_hash_line()` starts with an empty buffer,
   which raises "invalid hash information". That message is written into the very
   buffer being parsed, so the loop goes on to read the "example" hash in it and
   loads it as the real key.
2. **Predictable meeting point.** The name `/tmp/anacron-XXXXXXX` comes from
   `srandom(start_sec)`, so it depends only on the start time.
3. **Hidden job.** If the file is exactly 4096 bytes, `check_hash_env()` overwrites
   the list sentinel `sen_job_rec` with a real job. The logging loops were changed
   to stop before the sentinel.
4. **Handshake.** `message_id_header()` also requires that another process was
   holding a lock on the file.
5. **Execution.** Hashing leaves the file content in `data`. `jr->command=data`
   then turns it into a shell command, normally run as root.
6. **Silence.** `xinit()` / `xreset()` lower the log mask while this happens.

It is a local privilege escalation for whoever holds the payload, not a remote
entry point. Who is behind it is unknown. A name in a commit proves nothing, so
please do not harass anyone.

## Am I affected?

Affected are versions 2.3-46 to 2.3-53, including Ubuntu's 2.3-50ubuntu1. Debian
fixed it in 2.3-53.1. Debian 12 and 13 ship older, unaffected versions. See the
[Debian security tracker](https://security-tracker.debian.org/tracker/source-package/anacron).

```sh
# Backdoor key in the installed binary? 1 or more means affected
grep -c 'AAAAAAABKCDX8ts7Ik86X' /usr/sbin/anacron

# Payload waiting, not triggered yet
sudo find /tmp -maxdepth 1 -name 'anacron-*' -size 4096c -exec sha256sum {} +

# Payload already triggered: anacron appends to the file, so size and hash change
# (reported by Shmulik Cohen, Apiiro, on oss-security)
sudo grep -laF 'Message-ID:1_LbOyJPOl_kNlU008ZLv4k_Uym-q9aY08ZfuTlk0B0=' /tmp/anacron-*
```

No match is not an all-clear: the attacker owns the file and can delete it.

## Could static analysis have caught it?

It would at least have pointed at the right line. [`entropie.py`](entropie.py)
lists strings with high Shannon entropy. On the whole patch (threshold 4.5 bits
per character, 20 characters or longer) it reports three places:

| Bits | Place | What it is |
|---|---|---|
| 6.00 | `base64.c:50` | Base64 alphabet, harmless |
| 5.95 | `runjob.c:39` | alphabet for the predictable temp file names |
| 5.08 | `readtab.c:67` | the error message with the backdoor key |

`detect-secrets`, run on `main.c`, `readtab.c` and `runjob.c`, reports exactly one
line: the key. A person still has to ask the right question. "It is just an example
hash" sounds plausible. "Who reads this error message?" does not have a good answer.

## Search status

As of 25 December 2026: **payload not found.**

| Check | Result |
|---|---|
| Software Heritage, by SHA-256 | unknown |
| CIRCL hashlookup, by SHA-256 | unknown |
| Positive control: anacron 2.3-53 from snapshot.debian.org | backdoor key detected |
| 53,099 packages from Debian sid (`main`, `amd64`), about 2.26 million files, 7.5 GB | no match |

The selection consists of the 63,735 sid packages that are not already in trixie
in identical form. They are scanned from smallest to largest, so everything up to
about 1 MB is done (83 % of the selection by count). The remaining 10,636 larger
packages, 142.5 GB, have **not** been scanned.

The scan also looks for the path `/tmp/anacron-` and for the backdoor key as Base64,
hex and raw bytes. Among the scanned sid packages only anacron itself contains any
of them: the fixed version 2.3-53.1 still uses that path for its normal temporary
files. So there is no sign so far of a second package that drops the payload. A path
or key that is assembled at run time or encrypted would not show up.

### Limits

- The search finds the payload as a plain file, padded, at 4096-byte block
  boundaries, or inside one layer of gzip, xz or bzip2. It cannot find a payload that is
  encrypted, split up or downloaded later. That would need dynamic analysis:
  installing packages in throwaway VMs and watching `/tmp`.
- That the payload was ever shipped in a package is only a hypothesis. An attacker
  may just as well have copied it to the target by hand.

## Running it

Needs Python 3.14 or newer, no other dependencies. Script output is in German.

```sh
python -I suche.py selbsttest     # self-test with synthetic packages
python -I suche.py lookup         # query the hash databases
python -I suche.py plan           # how much is left to download
SCAN_KONTAKT=you@example.org python -I suche.py scan --max-gb 7.5 --max-minuten 120

python -I entropie.py commit.patch
```

Please set `SCAN_KONTAKT` to your own address so that operators can reach you.
