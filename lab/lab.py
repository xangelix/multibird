#!/usr/bin/env python3
"""multibird's integration lab.

Two self-hosted NetBird management servers (the official netbirdio/netbird-server image,
TLS from a lab CA), one peer in each network (the official netbirdio/netbird client
image), and an Arch Linux VM (the official cloud image, under KVM) that joins both
networks through multibird. Every item prints a RESULT line; evidence goes to
<work>/evidence.log; <work>/RESULTS.md collects both.

Needs: docker (LAB_DOCKER overrides the command), qemu-system-x86_64 and qemu-img with
KVM, ssh and ssh-keygen, openssl, mkfs.vfat and mcopy, makepkg (Arch's pacman tooling),
curl, and the multibird binary to test (--multibird). Nothing here touches the machine
outside the work directory, the containers it names, and the VM it starts; all are
removed at the end unless --keep.

Keys: the lab CA and the SSH key are RSA.
"""

import argparse
import base64
import html.parser
import http.cookiejar
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

NB_OLD, NB_NEW = "0.84.1", "0.85.0"
TARBALL_SHA256 = {
    "0.84.1": "f15fa32026307d58e41f8a7905d5f5448f902b3cb9af912f807fcc90aba18ded",
    "0.85.0": "e061e51d3be75af429da4be5c09b969996b60ae9f0aff79546302001becd5197",
}
SERVER_IMAGE = "docker.io/netbirdio/netbird-server@sha256:6f387047683150c81cdff0800a1490faf8aa304ba014f1940515e0445baf346a"  # 0.85.0
CLIENT_IMAGE = "docker.io/netbirdio/netbird@sha256:a67bb1e44ef35c52ebf984559f7b273fbb19cdd299168817637adcd14869df5d"  # 0.85.0
ARCH_IMAGE = "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2"

NETS = {
    "alpha": {"email": "alice@alpha.test", "domain": "alpha.internal", "range": "100.71.0.0/16", "peer": "peer-a"},
    "beta": {"email": "bob@beta.test", "domain": "beta.internal", "range": "100.72.0.0/16", "peer": "peer-b"},
}

RESULTS = []
WORK = Path(".")
HOSTS = {}  # lab host name -> container IP, for this script's own HTTPS calls


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def evid(item, text):
    with open(WORK / "evidence.log", "a") as fh:
        for line in str(text).splitlines() or [""]:
            fh.write(f"{time.strftime('%H:%M:%S')} {item} {line}\n")
    for line in str(text).splitlines()[:40]:
        print(f"EVID {item} {line}", flush=True)


def result(item, verdict, text):
    RESULTS.append((item, verdict, text))
    print(f"RESULT {item} {verdict}: {text}", flush=True)


def sh(cmd, check=True, timeout=600, input=None, quiet=False):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, cmd[:8]))}… exit {p.returncode}: {(p.stderr or p.stdout).strip()[-1500:]}")
    return p


def wait(pred, timeout, step=2.0, what=""):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = pred()
            if last:
                return last
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(step)
    raise TimeoutError(f"timed out waiting for {what}: {last!r}")


# --- HTTPS to the lab servers: names resolve to the containers' addresses -------------
_orig_gai = socket.getaddrinfo


def _gai(host, *a, **k):
    return _orig_gai(HOSTS.get(host, host), *a, **k)


socket.getaddrinfo = _gai


def ssl_ctx():
    return ssl.create_default_context(cafile=str(WORK / "certs/ca.pem"))


def api(net, method, path, body=None, token=None):
    req = urllib.request.Request(
        f"https://{net}.lab{path}", method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **({"Authorization": f"Token {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=20, context=ssl_ctx()) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


class Forms(html.parser.HTMLParser):
    """The forms and links on a page."""

    def __init__(self):
        super().__init__()
        self.forms, self.links, self._cur = [], [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {"action": a.get("action") or "", "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._cur)
        elif tag in ("input", "button") and self._cur is not None and a.get("name"):
            self._cur["inputs"].append((a.get("name"), a.get("value") or "", (a.get("type") or "").lower()))
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def browser_login(url, email, password, item):
    """Plays the user in a browser: the identity provider's device page, its login form and
    its approval form, as plain HTTP. Returns the number of logins submitted."""
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl_ctx()), urllib.request.HTTPCookieProcessor(jar))
    resp = opener.open(url, timeout=20)
    body, cur = resp.read().decode(errors="replace"), resp.geturl()
    logins = 0
    for _ in range(15):
        text = re.sub(r"<[^>]+>", " ", body)
        p = Forms()
        p.feed(body)
        names = [{n for n, _, _ in f["inputs"]} for f in p.forms]
        if not any("password" in n for n in names) and re.search(r"(?i)(login successful|successfully|return to your device|you can close)", text):
            evid(item, f"identity provider: done at {urllib.parse.urlsplit(cur).path}")
            return logins
        form = None
        for f, n in zip(p.forms, names):
            if "password" in n:
                form, logins = f, logins + 1
                break
        if form is None:
            form = next((f for f, n in zip(p.forms, names) if "user_code" in n), None)
        if form is None:
            form = next((f for f in p.forms if any(nm == "approval" and v == "approve" for nm, v, _ in f["inputs"])), None)
        if form is None and p.forms:
            form = p.forms[0]
        if form is None:
            link = next((l for l in p.links if "/auth/local" in l or "connector" in l), None)
            if not link:
                raise RuntimeError(f"identity provider page {cur} has no form or login link: {text.strip()[:300]}")
            resp = opener.open(urllib.parse.urljoin(cur, link), timeout=20)
            body, cur = resp.read().decode(errors="replace"), resp.geturl()
            continue
        fields = []
        for name, value, typ in form["inputs"]:
            if name in ("login", "username", "email"):
                value = email
            elif name == "password":
                value = password
            elif name == "approval":
                if value != "approve":
                    continue
            elif typ == "submit" and name != "approval":
                continue
            fields.append((name, value))
        action = urllib.parse.urljoin(cur, form["action"] or cur)
        evid(item, f"identity provider: {form['method'].upper()} {urllib.parse.urlsplit(action).path} ({', '.join(n for n, _ in fields)})")
        data = urllib.parse.urlencode(fields)
        if form["method"] == "post":
            resp = opener.open(urllib.request.Request(action, data=data.encode()), timeout=20)
        else:
            resp = opener.open(action + ("&" if "?" in action else "?") + data, timeout=20)
        body, cur = resp.read().decode(errors="replace"), resp.geturl()
    raise RuntimeError("identity provider: no end after 15 pages")


class Lab:
    def __init__(self, args):
        self.args = args
        self.docker = shlex.split(os.environ.get("LAB_DOCKER", "docker"))
        self.run_id = secrets.token_hex(3)
        self.containers = []
        self.ip = {}
        self.token = {}
        self.setup_key = {}
        self.password = {n: secrets.token_urlsafe(18) for n in NETS}
        self.port = None
        self.qemu_pid = None

    # --- plumbing -------------------------------------------------------------------
    def d(self, *a, check=True, timeout=900, input=None):
        return sh([*self.docker, *a], check=check, timeout=timeout, input=input)

    def ssh_base(self):
        return ["ssh", "-i", str(WORK / "ssh/id_rsa"), "-p", str(self.port), "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10",
                "-o", "ServerAliveInterval=15", "alice@127.0.0.1"]

    def vm(self, cmd, check=True, timeout=300, input=None):
        """A shell command in the VM, as alice (sudo inside the command for root)."""
        return sh([*self.ssh_base(), cmd], check=check, timeout=timeout, input=input)

    def scp(self, local, remote):
        sh(["scp", "-q", "-i", str(WORK / "ssh/id_rsa"), "-P", str(self.port), "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", str(local), f"alice@127.0.0.1:{remote}"])

    def journals(self, item):
        """Each daemon's last journal lines, as evidence for a failed item."""
        for n in NETS:
            p = self.vm(f"sudo journalctl -u multibird-{n}.service --no-pager -o cat -n 40", check=False, timeout=60)
            evid(item, f"$ journalctl -u multibird-{n}.service -n 40\n{p.stdout}")

    def status(self, net):
        p = self.vm(f"multibird netbird {net} -- status --json", check=False, timeout=60)
        return json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip().startswith("{") else {}

    def main_pid(self, net):
        return int(self.vm(f"systemctl show -p MainPID --value multibird-{net}.service").stdout.strip() or 0)

    # --- fetching ---------------------------------------------------------------------
    def fetch(self):
        cache = Path(self.args.cache)
        cache.mkdir(parents=True, exist_ok=True)
        img = cache / "Arch-Linux-x86_64-cloudimg.qcow2"
        sums = sh(["curl", "-fsSL", ARCH_IMAGE + ".SHA256"]).stdout.split()
        want = sums[0]
        if not img.exists() or sh(["sha256sum", str(img)]).stdout.split()[0] != want:
            log("downloading the Arch Linux cloud image")
            sh(["curl", "-fsSL", "-o", str(img), ARCH_IMAGE], timeout=1800)
            got = sh(["sha256sum", str(img)]).stdout.split()[0]
            if got != want:
                raise RuntimeError(f"Arch image checksum {got} != {want}")
        evid("L0", f"Arch cloud image sha256 {want} (from {ARCH_IMAGE}.SHA256)")
        for ver, digest in TARBALL_SHA256.items():
            t = cache / f"netbird_{ver}_linux_amd64.tar.gz"
            if not t.exists() or sh(["sha256sum", str(t)]).stdout.split()[0] != digest:
                sh(["curl", "-fsSL", "-o", str(t),
                    f"https://github.com/netbirdio/netbird/releases/download/v{ver}/netbird_{ver}_linux_amd64.tar.gz"], timeout=900)
                got = sh(["sha256sum", str(t)]).stdout.split()[0]
                if got != digest:
                    raise RuntimeError(f"netbird {ver} tarball checksum {got} != {digest}")
            evid("L0", f"netbird {ver} release tarball sha256 {digest}")
        for image in (SERVER_IMAGE, CLIENT_IMAGE):
            self.d("pull", "-q", image, timeout=1800)
        self.img = img

    def packages(self):
        """pacman packages of both NetBird releases (the binary only, from the release tarball)."""
        out = {}
        for ver, digest in TARBALL_SHA256.items():
            d = WORK / f"pkg/netbird-{ver}"
            d.mkdir(parents=True, exist_ok=True)
            shutil.copy(Path(self.args.cache) / f"netbird_{ver}_linux_amd64.tar.gz", d)
            (d / "PKGBUILD").write_text(f"""pkgname=netbird
pkgver={ver}
pkgrel=1
pkgdesc="NetBird client, packaged for multibird's lab from the release tarball"
arch=(x86_64)
url="https://netbird.io"
license=(BSD-3-Clause)
options=(!debug !strip)
source=("netbird_${{pkgver}}_linux_amd64.tar.gz")
sha256sums=('{digest}')
package() {{
  install -Dm755 "$srcdir/netbird" "$pkgdir/usr/bin/netbird"
}}
""")
            p = subprocess.run(["makepkg", "-f", "--noconfirm", "--nodeps"], cwd=d, capture_output=True, text=True, timeout=600)
            if p.returncode != 0:
                raise RuntimeError(f"makepkg for netbird {ver}: {p.stderr.strip()[-800:]}")
            pkg = next(d.glob(f"netbird-{ver}-1-x86_64.pkg.tar.*"))
            out[ver] = pkg
        self.pkgs = out

    # --- certificates and keys (RSA) --------------------------------------------------
    def certs(self):
        c = WORK / "certs"
        c.mkdir(parents=True, exist_ok=True)
        sh(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", str(c / "ca.key"), "-out", str(c / "ca.pem"),
            "-days", "3", "-subj", "/CN=multibird lab CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        for n in NETS:
            sh(["openssl", "req", "-newkey", "rsa:3072", "-nodes", "-keyout", str(c / f"{n}.key"), "-out", str(c / f"{n}.csr"),
                "-subj", f"/CN={n}.lab"])
            (c / f"{n}.ext").write_text(f"subjectAltName=DNS:{n}.lab\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n"
                                       "keyUsage=critical,digitalSignature,keyEncipherment\n"
                                       "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
            sh(["openssl", "x509", "-req", "-in", str(c / f"{n}.csr"), "-CA", str(c / "ca.pem"), "-CAkey", str(c / "ca.key"),
                "-CAcreateserial", "-out", str(c / f"{n}.pem"), "-days", "3", "-extfile", str(c / f"{n}.ext")])
        system_bundle = next((p for p in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt") if os.path.exists(p)), None)
        (c / "bundle.pem").write_text((open(system_bundle).read() if system_bundle else "") + (c / "ca.pem").read_text())
        s = WORK / "ssh"
        s.mkdir(parents=True, exist_ok=True)
        if not (s / "id_rsa").exists():
            sh(["ssh-keygen", "-q", "-t", "rsa", "-b", "4096", "-N", "", "-C", "multibird lab", "-f", str(s / "id_rsa")])

    # --- the servers -------------------------------------------------------------------
    def server(self, n):
        name = f"mbl-{self.run_id}-{n}"
        cfg = WORK / f"srv-{n}"
        cfg.mkdir(parents=True, exist_ok=True)
        pub = f"https://{n}.lab"
        (cfg / "config.yaml").write_text(f"""server:
  listenAddress: ":443"
  exposedAddress: "{pub}:443"
  stunPorts:
    - 3478
  metricsPort: 9090
  healthcheckAddress: ":9000"
  logLevel: "info"
  logFile: "console"
  tls:
    certFile: "/etc/netbird/tls.crt"
    keyFile: "/etc/netbird/tls.key"
  authSecret: "{secrets.token_hex(32)}"
  dataDir: "/var/lib/netbird"
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  auth:
    issuer: "{pub}/oauth2"
    signKeyRefreshEnabled: true
    sessionCookieEncryptionKey: "{base64.b64encode(secrets.token_bytes(32)).decode()}"
    dashboardRedirectURIs:
      - "{pub}/nb-auth"
      - "{pub}/nb-silent-auth"
    cliRedirectURIs:
      - "http://localhost:53000/"
  store:
    engine: "sqlite"
    encryptionKey: "{base64.b64encode(secrets.token_bytes(32)).decode()}"
""")
        shutil.copy(WORK / f"certs/{n}.pem", cfg / "tls.crt")
        shutil.copy(WORK / f"certs/{n}.key", cfg / "tls.key")
        for f in cfg.iterdir():
            f.chmod(0o644)
        self.d("create", "--name", name, "--hostname", f"{n}.lab", "-v", "/var/lib/netbird", "-e", "NB_SETUP_PAT_ENABLED=true",
               "-e", "NB_DISABLE_GEOLOCATION=true", SERVER_IMAGE, "--config", "/etc/netbird/config.yaml")
        self.containers.append(name)
        self.d("cp", f"{cfg}/.", f"{name}:/etc/netbird/")
        self.d("start", name)
        ip = self.d("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", name).stdout.split()[0]
        self.ip[n] = ip
        HOSTS[f"{n}.lab"] = ip
        wait(lambda: api(n, "GET", "/api/instance") is not None, 120, what=f"{n} server")
        inst = api(n, "GET", "/api/instance")
        evid("L0", f"server {n}: container {name}, address {ip}, /api/instance {inst}")
        a = api(n, "POST", "/api/setup", {"email": NETS[n]["email"], "name": NETS[n]["email"].split("@")[0],
                                          "password": self.password[n], "create_pat": True, "pat_expire_in": 1})
        tok = a["personal_access_token"]
        self.token[n] = tok
        acc = api(n, "GET", "/api/accounts", token=tok)[0]
        st = dict(acc["settings"])
        st.update({"dns_domain": NETS[n]["domain"], "network_range": NETS[n]["range"],
                   "peer_login_expiration_enabled": False, "lazy_connection_enabled": False})
        api(n, "PUT", f"/api/accounts/{acc['id']}", {"settings": st}, tok)
        after = api(n, "GET", "/api/accounts", token=tok)[0]["settings"]
        evid("L0", f"server {n}: owner {NETS[n]['email']}, dns_domain {after.get('dns_domain')}, network_range {after.get('network_range')}")
        k = api(n, "POST", "/api/setup-keys", {"name": "lab", "type": "reusable", "expires_in": 86400, "auto_groups": [],
                                               "usage_limit": 0, "ephemeral": False}, tok)
        self.setup_key[n] = k["key"]

    def peer(self, n):
        name = f"mbl-{self.run_id}-{NETS[n]['peer']}"
        self.d("create", "--name", name, "--hostname", NETS[n]["peer"], "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
               "--device", "/dev/net/tun", "--add-host", f"{n}.lab:{self.ip[n]}",
               "-e", f"NB_SETUP_KEY={self.setup_key[n]}", "-e", f"NB_MANAGEMENT_URL=https://{n}.lab:443",
               "-e", f"NB_HOSTNAME={NETS[n]['peer']}", CLIENT_IMAGE)
        self.containers.append(name)
        self.d("cp", str(WORK / "certs/bundle.pem"), f"{name}:/etc/ssl/certs/ca-certificates.crt")
        self.d("start", name)

        def connected():
            for p in api(n, "GET", "/api/peers", token=self.token[n]):
                if p["hostname"] == NETS[n]["peer"] and p["connected"]:
                    return p
            return None
        p = wait(connected, 120, what=f"peer {NETS[n]['peer']}")
        evid("L0", f"peer {NETS[n]['peer']} in {n}: {p['ip']} {p['dns_label']}")
        NETS[n]["peer_ip"] = p["ip"]
        NETS[n]["peer_container"] = name

    # --- the VM ---------------------------------------------------------------------------
    def boot(self):
        v = WORK / "vm"
        v.mkdir(parents=True, exist_ok=True)
        sh(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(self.img), str(v / "overlay.qcow2"), "20G"])
        pub = (WORK / "ssh/id_rsa.pub").read_text().strip()
        ca = (WORK / "certs/ca.pem").read_text()
        # cloud-config is YAML; JSON is valid YAML, so write the whole document as JSON.
        doc = {"hostname": "laptop", "manage_etc_hosts": False, "ssh_pwauth": False,
               "users": [{"name": "alice", "shell": "/bin/bash", "sudo": "ALL=(ALL) NOPASSWD:ALL", "lock_passwd": True,
                          "ssh_authorized_keys": [pub]}],
               "write_files": [{"path": "/etc/ca-certificates/trust-source/anchors/multibird-lab-ca.crt", "content": ca}],
               "growpart": {"mode": "auto", "devices": ["/"]}}
        (v / "user-data").write_text("#cloud-config\n" + json.dumps(doc, indent=1) + "\n")
        (v / "meta-data").write_text(f"instance-id: mbl-{self.run_id}\nlocal-hostname: laptop\n")
        seed = v / "seed.img"
        seed.unlink(missing_ok=True)
        sh(["mkfs.vfat", "-n", "CIDATA", "-C", str(seed), "2048"])
        sh(["mcopy", "-i", str(seed), str(v / "user-data"), str(v / "meta-data"), "::"])
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        sh(["qemu-system-x86_64", "-name", f"mbl-{self.run_id}", "-accel", "kvm", "-cpu", "host,-svm,-vmx",
            "-smp", "4", "-m", "4096",
            "-drive", f"file={v / 'overlay.qcow2'},if=virtio,cache=unsafe,discard=unmap",
            "-drive", f"file={seed},if=virtio,format=raw,readonly=on",
            "-netdev", f"user,id=n0,hostname=laptop,hostfwd=tcp:127.0.0.1:{self.port}-:22", "-device", "virtio-net-pci,netdev=n0",
            "-object", "rng-random,filename=/dev/urandom,id=rng0", "-device", "virtio-rng-pci,rng=rng0",
            "-display", "none", "-serial", f"file:{v / 'serial.log'}", "-pidfile", str(v / "qemu.pid"), "-daemonize"])
        self.qemu_pid = int((v / "qemu.pid").read_text().strip())
        wait(lambda: self.vm("cloud-init status --wait >/dev/null 2>&1; true", check=False, timeout=600).returncode == 0, 600,
             step=5, what="the VM's ssh")
        self.vm("sudo cloud-init status --wait", check=False, timeout=900)
        hosts = "".join(f"{self.ip[n]} {n}.lab\n" for n in NETS)
        self.vm("sudo tee -a /etc/hosts >/dev/null", input=hosts)
        self.vm("sudo update-ca-trust")
        # A full upgrade (no partial upgrades on Arch) with nftables and python (the lab's inbound
        # test server), then a reboot: the upgrade replaces the running kernel's modules, and
        # without nf_tables and wireguard for the running kernel NetBird has no firewall.
        wait(lambda: self.vm("sudo pacman -Syu --noconfirm --needed nftables python >/dev/null", check=False, timeout=1200).returncode == 0,
             1500, step=20, what="pacman -Syu in the VM")
        self.vm("sudo systemctl reboot", check=False, timeout=30)
        time.sleep(10)
        wait(lambda: self.vm("systemctl is-system-running --wait >/dev/null 2>&1; true", check=False, timeout=300).returncode == 0, 600,
             step=5, what="the VM back from its reboot")
        self.vm("sudo nft list tables >/dev/null && sudo modprobe wireguard")
        info = self.vm("uname -r; systemctl --version | head -1; readlink /etc/resolv.conf; systemctl is-active systemd-resolved; nft --version").stdout
        evid("L0", f"VM: {' | '.join(info.split(chr(10)))}")
        if "stub-resolv.conf" not in info:
            self.vm("sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf")
            evid("L0", "VM: /etc/resolv.conf linked to resolved's stub")

    def install(self):
        self.scp(self.args.multibird, "/tmp/multibird")
        self.vm("sudo install -m 755 /tmp/multibird /usr/local/bin/multibird && rm /tmp/multibird")
        for ver, pkg in self.pkgs.items():
            self.scp(pkg, f"/tmp/{pkg.name}")
        old = self.pkgs[NB_OLD].name
        self.vm(f"sudo pacman -U --noconfirm /tmp/{old} >/dev/null")
        evid("L0", "VM: " + self.vm("netbird version; multibird --version").stdout.replace("\n", " | "))

    # --- items ----------------------------------------------------------------------------
    def L1_add(self):
        outs = []
        for n in NETS:
            p = self.vm(f"sudo multibird add {n} --url https://{n}.lab", check=False, timeout=120)
            outs.append(p.stdout + p.stderr)
            evid("L1", f"$ sudo multibird add {n} --url https://{n}.lab (exit {p.returncode})\n{p.stdout}{p.stderr}")
            if p.returncode != 0:
                return result("L1", "FAIL", f"add {n} exited {p.returncode}")
        units = self.vm("systemctl is-active multibird-alpha multibird-beta multibird-netbird-upgrade.path").stdout.split()
        st = self.vm("multibird status").stdout
        evid("L1", "$ multibird status\n" + st)
        unit = self.vm("cat /etc/systemd/system/multibird-alpha.service").stdout
        evid("L1", unit)
        ok = units == ["active"] * 3 and st.count("NeedsLogin") == 2
        result("L1", "PASS" if ok else "FAIL", f"add alpha, beta: units {units}; both daemons answer, NeedsLogin before a login")

    def L2_upgrade(self):
        for n in NETS:
            p = self.vm(f"multibird login {n} --setup-key-stdin", input=self.setup_key[n] + "\n", check=False, timeout=180)
            evid("L2", f"$ multibird login {n} --setup-key-stdin (exit {p.returncode})\n{p.stdout}{p.stderr}")
            if p.returncode != 0:
                return result("L2", "FAIL", f"setup-key login to {n} exited {p.returncode}")
        before = {n: (self.main_pid(n), self.status(n).get("daemonVersion")) for n in NETS}
        evid("L2", f"before the upgrade: {before}")
        new = self.pkgs[NB_NEW].name
        t0 = time.time()
        p = self.vm(f"sudo pacman -U --noconfirm /tmp/{new}", timeout=300)
        evid("L2", f"$ sudo pacman -U {new}\n{p.stdout}")

        def upgraded():
            now = {n: (self.main_pid(n), self.status(n)) for n in NETS}
            return now if all(now[n][0] not in (0, before[n][0]) and now[n][1].get("daemonVersion") == NB_NEW
                              and now[n][1].get("daemonStatus") == "Connected" for n in NETS) else None
        try:
            now = wait(upgraded, 180, step=3, what="both daemons on the new version, connected")
        except TimeoutError as e:
            evid("L2", self.vm("journalctl -u multibird-netbird-upgrade.service --no-pager -o cat", check=False).stdout)
            return result("L2", "FAIL", str(e))
        took = round(time.time() - t0, 1)
        evid("L2", "$ journalctl -u multibird-netbird-upgrade.service\n" + self.vm("journalctl -u multibird-netbird-upgrade.service --no-pager -o cat").stdout)
        after = {n: (now[n][0], now[n][1].get("daemonVersion")) for n in NETS}
        result("L2", "PASS", f"pacman upgrade {NB_OLD} -> {NB_NEW}: both daemons restarted by the path unit and reconnected in {took} s; (pid, version) {before} -> {after}")

    def L3_both(self):
        st = {n: self.status(n) for n in NETS}
        lines = []
        ok = True
        for n in NETS:
            s = st[n]
            lines.append(f"{n}: {s.get('daemonStatus')} {s.get('netbirdIp')} {s.get('fqdn')} mgmt={s.get('management', {}).get('connected')}")
            ok &= s.get("daemonStatus") == "Connected" and s.get("netbirdIp", "").startswith(NETS[n]["range"].rsplit(".", 2)[0])
        evid("L3", "\n".join(lines))
        evid("L3", "$ multibird status\n" + self.vm("multibird status").stdout)
        pings = {}
        for n in NETS:
            target = f"{NETS[n]['peer']}.{NETS[n]['domain']}"
            p = self.vm(f"ping -c 3 -W 3 {target}", check=False, timeout=60)
            pings[target] = p.returncode == 0
            evid("L3", f"$ ping -c 3 {target}\n{p.stdout}")
        ok &= all(pings.values())
        result("L3", "PASS" if ok else "FAIL", f"both networks connected at once ({'; '.join(lines)}); pings by name {pings}")

    def L4_dns(self):
        answers = {}
        for n in NETS:
            name = f"{NETS[n]['peer']}.{NETS[n]['domain']}"
            p = self.vm(f"resolvectl query {name}", check=False, timeout=30)
            evid("L4", f"$ resolvectl query {name}\n{p.stdout}{p.stderr}")
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", p.stdout)
            answers[name] = m.group(1) if m else None
        links = self.vm("resolvectl status wt-alpha wt-beta", check=False).stdout
        evid("L4", "$ resolvectl status wt-alpha wt-beta\n" + links)
        ok = all(answers[f"{NETS[n]['peer']}.{NETS[n]['domain']}"] == NETS[n]["peer_ip"] for n in NETS)
        result("L4", "PASS" if ok else "FAIL", f"DNS for both domains through resolved: {answers} (expected {[NETS[n]['peer_ip'] for n in NETS]})")

    def _table(self, n):
        """The daemon's own rules in its table, as (chain, handle). Rules that match another
        network's interface are left out: each daemon inserts an accept for its interface
        into every other filter table, the other daemon's included (NetBird does that with
        any table not its own), so those come and go with the other daemon."""
        p = self.vm(f"sudo nft -j list table ip multibird-{n}", check=False)
        if p.returncode != 0:
            return None
        others = {f"wt-{o}" for o in NETS if o != n}

        def foreign(rule):
            for e in rule.get("expr", []):
                m = e.get("match") or {}
                key = (m.get("left") or {}).get("meta", {}).get("key") if isinstance(m.get("left"), dict) else None
                if key in ("iifname", "oifname") and m.get("right") in others:
                    return True
            return False
        items = json.loads(p.stdout)["nftables"]

        def body(rule):
            # The rule as written, its traffic counters cleared (they move with every packet).
            return json.dumps([{"counter": None} if "counter" in e else e for e in rule.get("expr", [])], sort_keys=True)
        rules = sorted((i["rule"]["chain"], i["rule"]["handle"], body(i["rule"])) for i in items if "rule" in i and not foreign(i["rule"]))
        # The table's own handle: nftables gives a recreated table a new one, while its rules are numbered from
        # the start again, so the rule handles alone can't tell a kept table from a rebuilt one.
        table = next((i["table"]["handle"] for i in items if "table" in i), None)
        return [("table", table)] + rules

    def L5_firewall(self):
        tables = self.vm("sudo nft list tables").stdout
        evid("L5", "$ sudo nft list tables\n" + tables)
        ok = True
        lines = []
        for keep, bounce in (("alpha", "beta"), ("beta", "alpha")):
            before = self._table(keep)
            other_before = self._table(bounce)
            evid("L5", f"before restarting {bounce}:\n" + self.vm(f"sudo nft -a list table ip multibird-{keep}; sudo nft -a list table ip multibird-{bounce}", check=False).stdout)
            self.vm(f"sudo systemctl restart multibird-{bounce}.service")
            wait(lambda: self.status(bounce).get("daemonStatus") == "Connected", 90, what=f"{bounce} back")
            time.sleep(5)
            after = self._table(keep)
            other_after = self._table(bounce)
            evid("L5", f"after restarting {bounce}:\n" + self.vm(f"sudo nft -a list table ip multibird-{keep}; sudo nft -a list table ip multibird-{bounce}", check=False).stdout)
            same = before is not None and before == after and len(before) > 0
            rebuilt = other_after is not None and other_after != other_before
            ok &= same and rebuilt
            lines.append(f"restart {bounce}: {keep}'s table {'kept' if same else 'CHANGED'} (table handle {before[0][1] if before else '?'}, {len(before or []) - 1} rules), "
                         f"{bounce}'s rebuilt {rebuilt} (table handle {other_before[0][1] if other_before else '?'} -> {other_after[0][1] if other_after else '?'})")
            ping = self.vm(f"ping -c 2 -W 3 {NETS[keep]['peer']}.{NETS[keep]['domain']}", check=False, timeout=30).returncode == 0
            ok &= ping
            lines.append(f"{keep} still reaches its peer: {ping}")
        evid("L5", "\n".join(lines))
        result("L5", "PASS" if ok else "FAIL", "neither daemon deletes the other's firewall table: " + "; ".join(lines))

    def L5b_clash_control(self):
        """The negative control: a third daemon whose nftables table has alpha's name. It is
        what two daemons without NB_NFTABLES_TABLE do to each other."""
        seed = json.dumps({"ManagementURL": {"Scheme": "https", "Host": "alpha.lab:443"}, "WgIface": "wt-clash",
                           "WgPort": 51898, "ServerSSHAllowed": False, "DisableClientRoutes": True, "DisableAutoConnect": True})
        self.vm("sudo install -d -m 700 /var/lib/nbclash && sudo tee /var/lib/nbclash/default.json >/dev/null", input=seed)
        self.vm("sudo systemd-run --unit nbclash -p Environment=NB_STATE_DIR=/var/lib/nbclash "
                "-p Environment=NB_NFTABLES_TABLE=multibird-alpha -p Environment=NB_DISABLE_SSH_CONFIG=true "
                "/usr/bin/netbird service run --daemon-addr unix:///run/nbclash.sock --log-file console")
        time.sleep(3)
        before = self._table("alpha")
        self.vm("umask 077; cat > /tmp/clash-key", input=self.setup_key["alpha"])
        p = self.vm("sudo netbird --daemon-addr unix:///run/nbclash.sock up --setup-key-file /tmp/clash-key --hostname clash", check=False, timeout=120)
        self.vm("rm -f /tmp/clash-key")
        evid("L5b", f"$ sudo netbird --daemon-addr unix:///run/nbclash.sock up … (exit {p.returncode})\n{p.stdout}{p.stderr}")
        time.sleep(5)
        after = self._table("alpha")
        ping = self.vm(f"ping -c 2 -W 3 {NETS['alpha']['peer']}.{NETS['alpha']['domain']}", check=False, timeout=30).returncode == 0
        replaced = before != after
        evid("L5b", f"alpha's table before the clash daemon connected: {len(before or [])} rules; after: {len(after or [])} rules, handles changed {replaced}")
        self.vm("sudo netbird --daemon-addr unix:///run/nbclash.sock deregister", check=False, timeout=60)
        self.vm("sudo systemctl stop nbclash; sudo rm -rf /var/lib/nbclash", check=False)
        self.vm("sudo multibird restart alpha", timeout=120)
        wait(lambda: self.status("alpha").get("daemonStatus") == "Connected", 90, what="alpha back")
        restored = self._table("alpha") is not None
        result("L5b", "INFO", f"negative control, a daemon given alpha's table name: alpha's rules replaced when it connected {replaced} "
               f"(alpha's peer still answered {ping}); after 'multibird restart alpha' its table is back {restored}")

    def _sso(self, cmd, n, item, expect_fail=False):
        """Runs a login command in the VM, and plays the browser for the URL it prints."""
        proc = subprocess.Popen([*self.ssh_base(), cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        out, logins, err = [], [0], []

        def reader():
            for line in proc.stdout:
                out.append(line)
                m = re.search(r"(https://\S+)", line)
                if m and "/oauth2/" in m.group(1):
                    try:
                        logins[0] += browser_login(m.group(1), NETS[n]["email"], self.password[n], item)
                    except Exception as e:  # noqa: BLE001
                        err.append(repr(e))
        t = threading.Thread(target=reader)
        t.start()
        try:
            proc.wait(timeout=240)
        except subprocess.TimeoutExpired:
            proc.kill()
        t.join(timeout=30)
        text = "".join(out)
        evid(item, f"$ {cmd} (exit {proc.returncode}, browser logins {logins[0]}{', errors ' + str(err) if err else ''})\n{text}")
        return proc.returncode, text, logins[0]

    def L6_login(self):
        # The bug: plain netbird, one per-user CLI state for both daemons.
        for n in NETS:
            self.vm(f"multibird netbird {n} -- deregister", check=False, timeout=60)
        self.vm("rm -rf ~/.config/netbird ~/.local/state/multibird")
        plain = {n: f"netbird --daemon-addr unix:///run/multibird/{n}/daemon.sock up --no-browser" for n in NETS}
        rc_a, _, _ = self._sso(plain["alpha"], "alpha", "L6")
        rc_b1, text_b1, _ = self._sso(plain["beta"], "beta", "L6")
        rc_b2, _, _ = self._sso(plain["beta"], "beta", "L6") if rc_b1 != 0 else (None, "", 0)
        state = self.vm("cat ~/.config/netbird/default.state.json", check=False).stdout.strip()
        evid("L6", f"~/.config/netbird/default.state.json after: {state}")
        reproduced = rc_a == 0 and rc_b1 != 0 and "different account" in text_b1 and rc_b2 == 0
        result("L6a", "PASS" if reproduced else "FAIL",
               f"the double login reproduced with plain netbird: alpha first try exit {rc_a}; beta first try exit {rc_b1} "
               f"({'refused: different account' if 'different account' in text_b1 else 'no account refusal'}), second try exit {rc_b2}")
        # The fix: multibird login, with the shared file still holding the other network's email.
        counts = []
        ok = True
        for n in ("alpha", "beta", "alpha", "beta"):
            self.vm(f"multibird netbird {n} -- deregister", check=False, timeout=60)
            wait(lambda: self.status(n).get("daemonStatus") in ("NeedsLogin", "Idle", "LoginFailed"), 60, what=f"{n} logged out")
            rc, text, logins = self._sso(f"multibird login {n}", n, "L6")
            counts.append(f"{n}: exit {rc}, {logins} browser login(s)")
            ok &= rc == 0 and logins == 1 and "is connected as" in text
        connected = all(self.status(n).get("daemonStatus") == "Connected" for n in NETS)
        ok &= connected
        result("L6b", "PASS" if ok else "FAIL", "one-step SSO login with multibird, alternating networks: " + "; ".join(counts) + f"; both connected {connected}")

    def L7_host_firewall(self):
        conf = self.vm("cat /etc/nftables.conf").stdout
        evid("L7", "/etc/nftables.conf (as packaged):\n" + conf)
        self.vm("sudo systemctl enable --now nftables.service")
        self.vm("sudo multibird restart --all", timeout=180)
        wait(lambda: all(self.status(n).get("daemonStatus") == "Connected" for n in NETS), 120, what="both back")
        self.vm("nohup python -m http.server 8080 --bind 0.0.0.0 </dev/null >/tmp/http.log 2>&1 &")
        time.sleep(2)

        def inbound():
            got = {}
            for n in NETS:
                ip = self.status(n)["netbirdIp"].split("/")[0]
                p = self.d("exec", NETS[n]["peer_container"], "wget", "-q", "-T", "5", "-O", "/dev/null", f"http://{ip}:8080/", check=False, timeout=30)
                got[n] = p.returncode == 0
            return got
        before = inbound()
        doc = self.vm("sudo multibird doctor", check=False, timeout=120)
        evid("L7", f"inbound TCP 8080 from each network's peer, firewall as packaged: {before}")
        evid("L7", "$ sudo multibird doctor\n" + doc.stdout)
        rule = re.search(r'iifname \{[^}]+\} accept', doc.stdout)
        warned = rule is not None
        if rule:
            # The rule goes right after the loopback accept, in the input chain.
            patched, count = re.subn(r"(?m)^(\s*)(iif(?:name)? \"?lo\"? accept.*)$",
                                     lambda m: f"{m.group(1)}{m.group(2)}\n{m.group(1)}{rule.group(0)} comment \"NetBird interfaces\"",
                                     conf, count=1)
            if count != 1:
                raise RuntimeError("couldn't find the loopback accept rule in /etc/nftables.conf to add the NetBird rule after")
            self.vm("sudo tee /etc/nftables.conf >/dev/null", input=patched)
            self.vm("sudo systemctl reload nftables.service || sudo systemctl restart nftables.service")
            tables_after_reload = self.vm("sudo nft list tables").stdout
            evid("L7", "tables right after the firewall reload:\n" + tables_after_reload)
            self.vm("sudo multibird restart --all", timeout=180)
            wait(lambda: all(self.status(n).get("daemonStatus") == "Connected" for n in NETS), 120, what="both back")
            time.sleep(3)
        after = inbound()
        doc2 = self.vm("sudo multibird doctor", check=False, timeout=120)
        evid("L7", f"inbound after adding the rule: {after}")
        evid("L7", "$ sudo multibird doctor\n" + doc2.stdout)
        ok = warned and all(after.values()) and doc2.returncode == 0
        result("L7", "PASS" if ok else "FAIL",
               f"default-drop host firewall: inbound before the rule {before}, doctor printed the rule {warned}, inbound after {after}, doctor after exit {doc2.returncode}")

    def L8_routes(self):
        # A route in alpha through peer-a; alpha gets the client routes; beta restarts and must not flush them.
        n = "alpha"
        peers = api(n, "GET", "/api/peers", token=self.token[n])
        pa = next(p for p in peers if p["hostname"] == NETS[n]["peer"])
        groups = api(n, "GET", "/api/groups", token=self.token[n])
        all_group = next(g for g in groups if g["name"] == "All")
        api(n, "POST", "/api/routes", {"description": "lab", "network_id": "lab", "enabled": True, "peer": pa["id"],
                                       "network": "10.99.0.0/24", "metric": 9999, "masquerade": True, "groups": [all_group["id"]],
                                       "keep_route": True}, self.token[n])
        p = self.vm("sudo multibird routes alpha", check=False, timeout=240)
        evid("L8", f"$ sudo multibird routes alpha (exit {p.returncode})\n{p.stdout}{p.stderr}")

        def has_route():
            return "10.99.0.0/24" in self.vm("ip route show table 7120", check=False).stdout
        try:
            wait(has_route, 90, what="the route in table 7120")
        except TimeoutError:
            return result("L8", "FAIL", "alpha's route never reached table 7120: " + self.vm("ip route show table all | grep -E '7120|10.99'", check=False).stdout)
        self.vm("sudo systemctl restart multibird-beta.service")
        wait(lambda: self.status("beta").get("daemonStatus") == "Connected", 90, what="beta back")
        time.sleep(5)
        kept = has_route()
        evid("L8", "$ ip route show table 7120\n" + self.vm("ip route show table 7120").stdout + "\n$ ip rule\n" + self.vm("ip rule").stdout)
        doc = self.vm("sudo multibird doctor", check=False, timeout=120).stdout
        one = "only 'alpha' has NetBird's client routes" in doc
        result("L8", "PASS" if kept and one else "FAIL", f"routes for exactly one network: alpha's route in table 7120 after beta restarted {kept}; doctor: one holder {one}")

    def L9_remove(self):
        vm_peer = lambda: [p for p in api("beta", "GET", "/api/peers", token=self.token["beta"]) if p["hostname"] == "laptop"]  # noqa: E731
        before = len(vm_peer())
        p = self.vm("sudo multibird remove beta --purge", check=False, timeout=120)
        evid("L9", f"$ sudo multibird remove beta --purge (exit {p.returncode})\n{p.stdout}{p.stderr}")
        after = len(vm_peer())
        gone = self.vm("ip link show wt-beta >/dev/null 2>&1 && echo present || echo gone; sudo nft list tables | grep -c multibird-beta || true").stdout.split()
        alpha_ok = self.status("alpha").get("daemonStatus") == "Connected"
        ok = p.returncode == 0 and before == 1 and after == 0 and gone[0] == "gone" and gone[1] == "0" and alpha_ok
        result("L9", "PASS" if ok else "FAIL", f"remove beta --purge: peer in beta's dashboard {before} -> {after}, interface {gone[0]}, tables left {gone[1]}, alpha still connected {alpha_ok}")

    def extras(self):
        evid("X", "$ systemd-analyze security multibird-alpha.service\n" + self.vm("systemd-analyze security multibird-alpha.service --no-pager | tail -3", check=False).stdout)

    # --- cleanup ------------------------------------------------------------------------
    def cleanup(self):
        if self.args.keep:
            log(f"kept: containers {self.containers}, VM pid {self.qemu_pid}, ssh port {self.port}")
            return
        for c in self.containers:
            self.d("rm", "-f", "-v", c, check=False, timeout=120)
        if self.qemu_pid:
            try:
                os.kill(self.qemu_pid, 15)
            except ProcessLookupError:
                pass


def write_results(lab):
    lines = ["# multibird integration lab results", "",
             f"Run {lab.run_id}, {time.strftime('%Y-%m-%d %H:%M %Z')}. NetBird server and client images 0.85.0;",
             f"the VM's NetBird from the release tarballs, {NB_OLD} then {NB_NEW}, as pacman packages.", "",
             "| Item | Verdict | What |", "|---|---|---|"]
    for item, verdict, text in RESULTS:
        lines.append(f"| {item} | {verdict} | {text.replace('|', '/')} |")
    (WORK / "RESULTS.md").write_text("\n".join(lines) + "\n")


def main():
    global WORK
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--work", required=True, help="an empty directory for this run")
    ap.add_argument("--cache", required=True, help="where downloads are kept between runs")
    ap.add_argument("--multibird", required=True, help="the multibird binary to test")
    ap.add_argument("--items", default="L1,L2,L3,L4,L5,L5b,L6,L7,L8,L9", help="which items to run (L0, the setup, always runs)")
    ap.add_argument("--keep", action="store_true", help="leave the containers and the VM running")
    args = ap.parse_args()
    WORK = Path(args.work).resolve()
    WORK.mkdir(parents=True, exist_ok=True)
    lab = Lab(args)
    items = args.items.split(",")

    def stop(signum, _frame):
        raise SystemExit(f"stopped by signal {signum}")
    # A stopped run (SIGTERM, SIGHUP) still cleans up: the finally below runs.
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    try:
        log("L0: fetching, certificates, packages")
        lab.fetch()
        lab.certs()
        lab.packages()
        for n in NETS:
            log(f"L0: server {n}")
            lab.server(n)
        for n in NETS:
            log(f"L0: peer in {n}")
            lab.peer(n)
        log("L0: booting the VM")
        lab.boot()
        lab.install()
        result("L0", "PASS", "two NetBird 0.85.0 servers, a peer in each, the Arch VM with multibird and NetBird " + NB_OLD)
        for it, fn in (("L1", lab.L1_add), ("L2", lab.L2_upgrade), ("L3", lab.L3_both), ("L4", lab.L4_dns),
                       ("L5", lab.L5_firewall), ("L5b", lab.L5b_clash_control), ("L6", lab.L6_login), ("L7", lab.L7_host_firewall),
                       ("L8", lab.L8_routes), ("L9", lab.L9_remove)):
            if it not in items:
                continue
            log(f"{it}")
            before = len(RESULTS)
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                result(it, "ERROR", f"{type(e).__name__}: {e}")
            if any(v not in ("PASS", "INFO") for _, v, _ in RESULTS[before:]):
                try:
                    lab.journals(it)
                except Exception as e:  # noqa: BLE001
                    evid(it, f"no journals: {e}")
        lab.extras()
    except Exception as e:  # noqa: BLE001
        result("L0", "ERROR", f"{type(e).__name__}: {e}")
    except SystemExit as e:
        result("STOP", "ERROR", str(e))
    finally:
        write_results(lab)
        lab.cleanup()
    return 0 if all(v in ("PASS", "INFO") for _, v, _ in RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
