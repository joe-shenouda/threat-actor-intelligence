# -*- coding: utf-8 -*-
"""Publish the December 2026 Threat Actor build to shenouda.nl over SFTP.

Uses the saved FileZilla SFTP login (same source as canonical-audit.py).
Uploads index.html and intel-data.json atomically, refreshes the actor count
in llms.txt, and verifies the SHA-256 of every remote file against the local
copy.

Usage: python tools/deploy_sftp_dec2026.py [--check]
"""
import base64, hashlib, os, sys, xml.etree.ElementTree as ET
import paramiko

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
FZ = os.path.join(os.environ["APPDATA"], "FileZilla")
REMOTE = "/home/shenouda/shenouda.nl/threat-actor"
FILES = ["index.html", "intel-data.json"]


def creds():
    for fn in ("sitemanager.xml", "recentservers.xml"):
        p = os.path.join(FZ, fn)
        if not os.path.exists(p):
            continue
        root = ET.parse(p).getroot()
        for srv in root.iter("Server"):
            host = srv.findtext("Host") or srv.get("Host")
            port = int(srv.findtext("Port") or srv.get("Port") or 22)
            user = srv.findtext("User")
            el = srv.find("Pass")
            if not (host and user and el is not None and el.text) or port != 22:
                continue
            try:
                pw = base64.b64decode(el.text).decode("utf-8", "replace")
            except Exception:
                continue
            return host, port, user, pw
    raise SystemExit("no saved SFTP login found in FileZilla")


def sha_local(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def sha_remote(cli, path):
    _, out, _ = cli.exec_command("sha256sum " + path, timeout=30)
    return out.read().decode().split()[0]


host, port, user, pw = creds()
cli = paramiko.SSHClient()
cli.load_system_host_keys()
try:
    cli.load_host_keys(os.path.expanduser("~/.ssh/known_hosts"))
except OSError:
    pass
cli.set_missing_host_key_policy(paramiko.RejectPolicy())
cli.connect(host, port=port, username=user, password=pw, timeout=30,
            look_for_keys=False, allow_agent=False)
sftp = cli.open_sftp()
check_only = "--check" in sys.argv

print("LOCAL FILES")
for f in FILES:
    print("   %-18s %9d bytes  %s" % (f, os.path.getsize(f), sha_local(f)[:16]))

if not check_only:
    print()
    print("UPLOADING to %s" % REMOTE)
    for f in FILES:
        tmp = f + ".uploading"
        sftp.put(f, REMOTE + "/" + tmp)
        try:
            sftp.posix_rename(REMOTE + "/" + tmp, REMOTE + "/" + f)
        except Exception:
            sftp.remove(REMOTE + "/" + f)
            sftp.rename(REMOTE + "/" + tmp, REMOTE + "/" + f)
        print("   uploaded", f)
    # keep the machine-readable summary's actor count in step
    try:
        with sftp.open(REMOTE + "/llms.txt", "r") as fh:
            txt = fh.read().decode("utf-8", "replace")
        new = txt.replace("tracking 740 global cyber threat actors", "tracking 766 global cyber threat actors")
        if new != txt:
            tmp = "llms.txt.uploading"
            with sftp.open(REMOTE + "/" + tmp, "w") as fh:
                fh.write(new.encode("utf-8"))
            try:
                sftp.posix_rename(REMOTE + "/" + tmp, REMOTE + "/llms.txt")
            except Exception:
                sftp.remove(REMOTE + "/llms.txt")
                sftp.rename(REMOTE + "/" + tmp, REMOTE + "/llms.txt")
            print("   updated llms.txt actor count (740 -> 766)")
        else:
            print("   llms.txt actor count already current")
    except Exception as e:
        print("   llms.txt not updated:", e)

print()
print("VERIFYING remote SHA-256")
ok = True
for f in FILES:
    remote = sha_remote(cli, REMOTE + "/" + f)
    local = sha_local(f)
    same = remote == local
    ok &= same
    print("   [%s] %-18s %s" % ("OK" if same else "DIFF", f, remote[:16]))
sftp.close()
cli.close()
print()
print("REMOTE FILES MATCH THE LOCAL BUILD" if ok else "REMOTE FILES DIFFER")
sys.exit(0 if ok else 1)
