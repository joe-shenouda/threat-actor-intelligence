# -*- coding: utf-8 -*-
"""Publish the Threat Actor platform to the live site.

The site is static and lives on DreamHost shared hosting at
https://www.shenouda.nl/threat-actor/ . This script uploads the two files the
page needs and then verifies the result by fetching them back and comparing
digests.

Credentials come from the environment - never from this repository:
    SHENOUDA_FTP_HOST    e.g. ftp.shenouda.nl
    SHENOUDA_FTP_USER    the FTP user
    SHENOUDA_FTP_PASS    the FTP password
    SHENOUDA_FTP_DIR     remote directory, default 'public_html/threat-actor'

Usage:
    python tools/deploy_dreamhost.py            # upload and verify
    python tools/deploy_dreamhost.py --check    # verify only, upload nothing

Nothing is uploaded without --apply being implied by the presence of all three
credentials, and the script refuses to run if the local files are missing.
"""
import ftplib
import hashlib
import io
import os
import sys
import time

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)

FILES = ["index.html", "intel-data.json"]
REMOTE_BASE = "https://www.shenouda.nl/threat-actor/"


def sha_local(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def main():
    check_only = "--check" in sys.argv
    host = os.environ.get("SHENOUDA_FTP_HOST")
    user = os.environ.get("SHENOUDA_FTP_USER")
    pw = os.environ.get("SHENOUDA_FTP_PASS")
    rdir = os.environ.get("SHENOUDA_FTP_DIR", "public_html/threat-actor")

    for f in FILES:
        if not os.path.exists(f):
            sys.exit("FATAL: %s not found in %s" % (f, ROOT))

    print("LOCAL FILES")
    for f in FILES:
        print("   %-18s %9d bytes  %s" % (f, os.path.getsize(f), sha_local(f)[:16]))

    if check_only:
        return verify()

    if not (host and user and pw):
        print()
        print("No FTP credentials in the environment - nothing uploaded.")
        print("Set SHENOUDA_FTP_HOST, SHENOUDA_FTP_USER and SHENOUDA_FTP_PASS,")
        print("then re-run. The files that need to reach the server are:")
        for f in FILES:
            print("   %s  ->  %s%s" % (os.path.abspath(f), REMOTE_BASE, f))
        return 0

    print()
    print("UPLOADING to %s:%s/%s" % (host, rdir, user))
    ftp = ftplib.FTP(host, timeout=60)
    ftp.login(user, pw)
    try:
        for part in rdir.split("/"):
            if not part:
                continue
            try:
                ftp.cwd(part)
            except ftplib.error_perm:
                ftp.mkd(part)
                ftp.cwd(part)
        for f in FILES:
            with io.open(f, "rb") as fh:
                ftp.storbinary("STOR " + f, fh)
            print("   uploaded", f)
        # DreamHost needs an explicit timestamp refresh for static files
        for f in FILES:
            try:
                ftp.sendcmd("MFMT " + time.strftime("%Y%m%d%H%M%S", time.gmtime()) + " " + f)
            except Exception:
                pass
    finally:
        try:
            ftp.quit()
        except Exception:
            pass

    print()
    time.sleep(3)
    return verify()


def verify():
    print()
    print("VERIFYING the live site")
    import urllib.request
    ok = True
    for f in FILES:
        url = REMOTE_BASE + f
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=60) as r:
                body = r.read()
            remote = sha_bytes(body)
            local = sha_local(f)
            same = remote == local
            ok &= same
            print("   [%s] %-18s %9d bytes  %s" % ("OK" if same else "DIFF", f, len(body), remote[:16]))
        except Exception as e:
            ok = False
            print("   [FAIL] %-18s %s" % (f, e))
    if ok:
        print()
        print("LIVE SITE MATCHES THE LOCAL BUILD")
        return 0
    print()
    print("LIVE SITE DIFFERS FROM THE LOCAL BUILD")
    return 1


if __name__ == "__main__":
    sys.exit(main())
