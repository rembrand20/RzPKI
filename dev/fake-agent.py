#!/usr/bin/env python3
"""
Ontwikkel-/testagent: spreekt hetzelfde protocol als rzpki-agent, maar draait
het root-script en step-ca lokaal (zonder Podman). Alleen voor tests.

  RZPKI_DEV=/tmp/rzdev python3 dev/fake-agent.py /tmp/rzdev/agent.sock
"""
import http.server
import json
import os
import shutil
import signal
import socketserver
import subprocess
import sys
import time
from pathlib import Path

DEV = Path(os.environ.get("RZPKI_DEV", "/tmp/rzdev"))
REPO = Path(__file__).resolve().parent.parent
ROOT_SCRIPT = REPO / "containers/root/rzpki-root"
ROOT_DIR = DEV / "rootca"
STEP = DEV / "step"
STATE = {"root": "exited", "ca": "absent"}
CA_PROC = None
DB_PW = os.environ.get("STEPCA_DB_PASSWORD", "stepcapw")


def root_exec(args, stdin="", env=None):
    e = dict(os.environ, RZPKI_CA_DIR=str(ROOT_DIR))
    e.update({k + "_IN": str(v) for k, v in (env or {}).items()})
    p = subprocess.run([str(ROOT_SCRIPT)] + args, input=stdin, capture_output=True, text=True, env=e)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip().split("FOUT:")[-1].strip())
    return p.stdout


def root_env(p):
    m = {"cn": "ROOT_CN", "o": "ROOT_O", "c": "ROOT_C", "days": "ROOT_DAYS", "key_type": "ROOT_KEY",
         "intermediate_days": "INTERMEDIATE_DAYS", "crl_days": "CRL_DAYS", "publish_base_url": "PUBLISH_BASE_URL",
         "name_constraints": "NAME_CONSTRAINTS"}
    return {v: p[k] for k, v in m.items() if k in p and p[k] not in (None, "", 0)}


def start_ca():
    global CA_PROC
    stop_ca()
    log = open(DEV / "step-ca.log", "a")
    CA_PROC = subprocess.Popen(["step-ca", str(STEP / "config/ca.json")], stdout=log, stderr=log)
    for _ in range(40):
        r = subprocess.run(["curl", "-sf", "--cacert", str(STEP / "certs/root_ca.crt"),
                            "https://localhost:9000/health"], capture_output=True)
        if r.returncode == 0:
            STATE["ca"] = "running"
            return
        time.sleep(0.5)
    raise RuntimeError("step-ca start niet: " + (DEV / "step-ca.log").read_text()[-800:])


def stop_ca():
    global CA_PROC
    if CA_PROC:
        CA_PROC.send_signal(signal.SIGTERM)
        CA_PROC.wait()
        CA_PROC = None
    if STATE["ca"] != "absent":
        STATE["ca"] = "exited"


def handle(path, body):
    if path == "status":
        st = json.loads(root_exec(["status"])) if (ROOT_DIR / "certs").exists() else {"installed": False}
        return {"containers": {"rzpki-db": "running", "rzpki-portal": "running", "rzpki-root": STATE["root"],
                               "rzpki-ca": STATE["ca"]}, "root": st}
    if path == "root/install":
        ROOT_DIR.mkdir(parents=True, exist_ok=True)
        return {"cert": root_exec(["init"], body["passphrase"] + "\n", root_env(body))}
    if path == "root/sign":
        return {"cert": root_exec(["sign"], body["passphrase"] + "\n" + body["csr"], root_env(body))}
    if path == "root/crl":
        return {"crl": root_exec(["crl"], body["passphrase"] + "\n")}
    if path == "ca/prepare":
        if STATE["ca"] == "running":
            raise RuntimeError("draait al")
        shutil.rmtree(STEP, ignore_errors=True)
        for d in ("certs", "secrets", "config", "templates"):
            (STEP / d).mkdir(parents=True)
        kty = {"rsa3072": ["--kty", "RSA", "--size", "3072"], "ec256": ["--kty", "EC", "--crv", "P-256"]}[body["key_type"]]
        subprocess.run(["step", "certificate", "create", body["cn"], str(STEP / "certs/intermediate.csr"),
                        str(STEP / "secrets/intermediate_ca_key"), "--csr", *kty, "--no-password", "--insecure", "-f"],
                       check=True, capture_output=True)
        return {"csr": (STEP / "certs/intermediate.csr").read_text()}
    if path == "ca/install":
        cj = json.dumps(body["ca_json"]).replace("${STEPCA_DB_PASSWORD}", DB_PW)
        cj = cj.replace("/home/step/", str(STEP) + "/").replace("tcp(rzpki-db:3306)", "tcp(127.0.0.1:3306)")
        (STEP / "config/ca.json").write_text(cj)
        (STEP / "certs/root_ca.crt").write_text(body["root_pem"])
        (STEP / "certs/intermediate_ca.crt").write_text(body["intermediate_pem"])
        for n, c in body["templates"].items():
            (STEP / "templates" / n).write_text(c)
        start_ca()
        return {"ok": True}
    if path.startswith("control/"):
        _, svc, act = path.split("/")
        if svc == "root":
            STATE["root"] = "running" if act != "stop" else "exited"
        else:
            stop_ca() if act == "stop" else start_ca()
        return {"state": STATE.get(svc)}
    if path.startswith("logs/"):
        return {"logs": (DEV / "step-ca.log").read_text()[-4000:] if (DEV / "step-ca.log").exists() else ""}
    if path == "portal/reload":
        return {"ok": True}
    raise KeyError(path)


class H(http.server.BaseHTTPRequestHandler):
    def _do(self):
        path = self.path.split("?")[0].removeprefix("/v1/")
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        try:
            res, code = handle(path, body), 200
        except KeyError:
            res, code = {"error": "not found"}, 404
        except Exception as e:  # noqa
            res, code = {"error": str(e)}, 400
        out = json.dumps(res).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = _do

    def log_message(self, *a):
        pass

    def address_string(self):
        return "unix"


class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    pass


if __name__ == "__main__":
    sock = sys.argv[1] if len(sys.argv) > 1 else str(DEV / "agent.sock")
    DEV.mkdir(parents=True, exist_ok=True)
    if os.path.exists(sock):
        os.unlink(sock)
    print("fake agent op", sock, flush=True)
    S(sock, H).serve_forever()
