"""Loopback-only checks for the macOS mixed-port module engine. No OS trust changes."""
import http.client
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import secrets

CORE = Path(__file__).resolve().parents[1] / "target/release/approute-rs"
LOCAL = "127.0.0.1"


class Origin(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        value = self.rfile.read(int(self.headers["Content-Length"])).decode()
        payload = (self.path + " " + value + " " + self.headers.get("X-Req", "-")).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Origin", "original")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


def unused_port():
    with socket.socket() as s:
        s.bind((LOCAL, 0))
        return s.getsockname()[1]


def exchange(port, path, body=None):
    client = http.client.HTTPConnection(LOCAL, port, timeout=5)
    try:
        client.request("POST" if body is not None else "GET", path, body=body)
        res = client.getresponse()
        return res.status, res.read().decode(), dict((k.lower(), v) for k, v in res.getheaders())
    finally:
        client.close()


def tls(port, pem):
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cadata=pem)
    client.set_alpn_protocols(["http/1.1"])
    with socket.create_connection((LOCAL, port), 5) as sock:
        sock.sendall(b"CONNECT demo.example.test:443 HTTP/1.1\r\nHost: demo.example.test:443\r\nX-AppRoute-Debug: 1\r\n\r\n")
        assert b"200 Connection Established" in sock.recv(1024)
        with client.wrap_socket(sock, server_hostname="demo.example.test") as conn:
            conn.sendall(b"GET /demo HTTP/1.1\r\nHost: demo.example.test\r\nConnection: close\r\n\r\n")
            res = http.client.HTTPResponse(conn)
            res.begin()
            assert (res.status, res.read()) == (201, b"private fixture")


def run(folder, origin):
    port = unused_port()
    base = f"http://{LOCAL}:{origin.server_port}"
    config = {
        "version": 1, "mixedPort": port,
        "rules": "DOMAIN,demo.example.test,DIRECT\nIP-CIDR,127.0.0.1/32,DIRECT,no-resolve\nMATCH,REJECT",
        "httpModules": [{"http": [LOCAL], "https": ["demo.example.test"], "rules": [
            {"pattern": "/demo$", "action": "local", "argument": "201", "value": "private fixture"},
            {"pattern": "/block$", "action": "reject"},
            {"pattern": "^http://.*/jump$", "action": "302", "value": "https://demo.example.test/demo"},
            {"pattern": "^(http://[^/]+)/old/(.*)$", "action": "header", "value": "$1/new/$2"},
            {"pattern": "/old/", "action": "header-add", "argument": "X-Req", "value": "active"},
            {"pattern": "/old/", "action": "replace", "argument": "before", "value": "after"},
            {"pattern": "/new/", "action": "header-del", "response": True, "argument": "X-Origin"},
            {"pattern": "/new/", "action": "script", "response": True, "body": True,
             "value": "$done({body:$response.body.toUpperCase(),headers:{'X-Debug':'checked'}})"},
            {"pattern": "/hang$", "action": "script", "value": "while(true){}"},
            {"pattern": "/mock$", "action": "script", "value": "$done({response:{status:202,body:typeof fetch+' '+typeof process}})"},
        ]}],
    }
    config["httpModules"][0]["jobs"] = [
        {"name": "count", "argument": "runs", "script":
         "let n = 1 + Number($persistentStore.read('n')); $persistentStore.write(String(n),'n');"
         "$done({title:$argument+' '+$trigger,content:String(n)})"},
        {"name": "timer", "cron": "* * * * *", "script": "$notification.post($cronexp); $done()"},
        {"name": "panel", "interval": 60, "script": "$done({content:$trigger})"},
    ]
    config["httpModules"].append({"jobs":[{"name":"isolated","script":"$done({content:String($persistentStore.read('n'))})"}]})
    secret = secrets.token_hex(24)
    env = dict(os.environ, APPROUTE_CONTROLLER_PORT="0", APPROUTE_CONTROLLER_SECRET=secret)
    file = folder / "local.json"
    file.write_text(json.dumps(config))
    with subprocess.Popen([CORE, file], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        try:
            controller = int(proc.stdout.readline().strip().rsplit(":", 1)[1])
            def panels(run=None):
                c = http.client.HTTPConnection(LOCAL, controller, timeout=4)
                path = "/module-panels" + ("" if run is None else "/" + str(run))
                c.request("GET" if run is None else "POST", path, headers={"Authorization": "Bearer " + secret})
                response = c.getresponse()
                data = response.read()
                c.close()
                assert response.status in (200, 204), (response.status, data)
                if run is None:
                    return json.loads(data)
            def wait_content(i, expected):
                for _ in range(100):
                    result = panels()[i]
                    if result["content"] == expected:
                        assert not result["failed"]
                        return result
                    time.sleep(0.03)
                raise AssertionError(result)
            ready = proc.stdout.readline()
            assert "READY" in ready, proc.stderr.readline()
            assert wait_content(1, "* * * * *")["scheduled"]
            assert wait_content(2, "auto-interval")["scheduled"]
            panels(0)
            assert wait_content(0, "1")["title"] == "runs button"
            panels(3)
            wait_content(3, "null")
            os.kill(proc.pid, signal.SIGHUP)
            assert "configuration applied" in proc.stderr.readline()
            panels(0)
            wait_content(0, "2")
            assert exchange(port, base + "/block")[0] == 403
            assert exchange(port, base + "/jump")[2]["location"] == "https://demo.example.test/demo"
            status, text, headers = exchange(port, base + "/old/id", "before")
            assert (status, text) == (200, "/NEW/ID AFTER ACTIVE"), (status, text)
            assert "x-origin" not in headers and headers.get("x-debug") == "checked"
            assert exchange(port, base + "/plain", "unchanged")[:2] == (200, "/plain unchanged -")
            assert exchange(port, base + "/mock")[:2] == (202, "undefined undefined")
            assert exchange(port, base + "/hang")[0] == 502
            assert exchange(port, base + "/old/id", "a" * (512 * 1024 + 1))[0] == 413
            assert exchange(port, "http://blocked.example.test/demo")[0] == 403
            with socket.create_connection((LOCAL, port), 5) as sock:
                sock.sendall(b"CONNECT other.example.test:443 HTTP/1.1\r\nHost: other.example.test\r\nX-AppRoute-Debug: 1\r\n\r\n")
                assert b"403" in sock.recv(1024)
            status, pem, _ = exchange(port, "/.well-known/approute-debug.pem")
            assert status == 200 and "BEGIN CERTIFICATE" in pem and "PRIVATE KEY" not in pem
            tls(port, pem)
            cert = folder / "debug.pem"
            cert.write_text(pem)
            result = subprocess.run([
                "/usr/bin/curl", "-q", "-fsS", "--max-time", "5", "--http2", "--noproxy", "",
                "--proxy", f"http://{LOCAL}:{port}", "--proxy-header", "X-AppRoute-Debug: 1",
                "--cacert", str(cert), "-w", "%{http_version}", "https://demo.example.test/demo",
            ], text=True, capture_output=True, timeout=7)
            assert result.returncode == 0 and result.stdout == "private fixture2", result
            # A regular CONNECT is still a tunnel, even when HTTP processing is active.
            with socket.create_connection((LOCAL, port), 5) as sock:
                sock.sendall(f"CONNECT {LOCAL}:{origin.server_port} HTTP/1.1\r\nHost: {LOCAL}\r\n\r\n".encode())
                assert b"200 Connection Established" in sock.recv(1024)
                sock.sendall(b"POST /old/id HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\nbefore")
                res = http.client.HTTPResponse(sock)
                res.begin()
                assert res.read() == b"/old/id before -"
            config["httpModules"][0]["rules"][0]["pattern"] = "[bad"
            file.write_text(json.dumps(config))
            os.kill(proc.pid, signal.SIGHUP)
            assert "keeping old" in proc.stderr.readline()
            assert exchange(port, base + "/mock")[0] == 202
            config.pop("httpModules")
            file.write_text(json.dumps(config))
            os.kill(proc.pid, signal.SIGHUP)
            assert "configuration applied" in proc.stderr.readline()
            assert exchange(port, base + "/mock")[0] == 405
            assert panels() == []
            print("PASS panels, cron, isolated stores, HTTP, JS, TLS, CONNECT, limits, rejection and reload")
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer((LOCAL, 0), Origin) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        run(Path(tmp), origin)
        origin.shutdown()
