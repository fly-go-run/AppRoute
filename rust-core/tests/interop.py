"""Exercise AppRoute against local Mihomo and sing-box listeners with ephemeral TLS."""
import base64
import ctypes
import hashlib
import concurrent.futures
import sys
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import threading
from tun_fd import packet

LOOP = "127.0.0.1"
CORE = Path(__file__).resolve().parents[1] / "target/release/approute-rs"
SERVER = Path(os.environ.get("MIHOMO_BIN", "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo")).resolve()
SING = Path(os.environ.get("SING_BOX_BIN",shutil.which("sing-box") or "/opt/homebrew/bin/sing-box")).resolve()
TLS_NAME = "proxy.test"
USER_ID = "1327f091-c2bb-4e7e-9b41-321f9b5f1118"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def certificates(root):
    exe = shutil.which("openssl")
    def run(*args):
        subprocess.run([exe, *args], cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    (root / "ca.conf").write_text("""[req]
prompt=no
distinguished_name=dn
x509_extensions=extensions
[dn]
CN=Test Root
[extensions]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
""")
    (root / "server.conf").write_text(f"""subjectAltName=DNS:{TLS_NAME},IP:127.0.0.1
basicConstraints=critical,CA:FALSE
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
""")
    run("req","-new","-newkey","rsa:2048","-nodes","-x509","-sha256","-days","1",
        "-config","ca.conf","-keyout","root.key","-out","root.pem")
    run("req","-new","-newkey","rsa:2048","-nodes","-subj",f"/CN={TLS_NAME}",
        "-keyout","server.key","-out","server.csr")
    run("x509","-req","-in","server.csr","-CA","root.pem","-CAkey","root.key",
        "-set_serial","7","-sha256","-days","1","-extfile","server.conf","-out","server.pem")
    return base64.b64encode(ssl.PEM_cert_to_DER_cert((root/"root.pem").read_text())).decode()


def free_port():
    with socket.socket() as s:
        s.bind((LOOP, 0))
        return s.getsockname()[1]


@contextmanager
def running(binary, root, port, profile, udp_only=False):
    root.mkdir()
    if binary in (SERVER,SING):
        for file in ["server.key","server.pem"]:
            shutil.copyfile(root.parent/file,root/file)
    config = root / "local.yaml"
    config.write_text(json.dumps(profile))
    command = [binary, "-d", root, "-f", config] if binary == SERVER else [binary, config]
    if binary==SING:
        config=config.rename(root/"local.json")
        command=[binary,"run","-c",config]
    with subprocess.Popen(command, cwd=root, env={"HOME":str(root),"PATH":"/usr/bin:/bin"},
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            for _ in range(240):
                if proc.poll() is not None:
                    raise RuntimeError(proc.stdout.read().decode()[:1000])
                if udp_only:
                    with socket.socket(type=socket.SOCK_DGRAM) as probe:
                        try:
                            probe.bind((LOOP,port))
                        except OSError:
                            break
                    time.sleep(.02)
                    continue
                try:
                    with socket.create_connection((LOOP,port),.5):
                        break
                except ConnectionRefusedError:
                    time.sleep(.01)
            else:
                proc.terminate()
                raise TimeoutError("listener not ready " + proc.communicate(timeout=2)[0].decode()[:1200])
            yield
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def exact(s, count):
    buf = bytearray()
    while len(buf) < count:
        try:
            chunk = s.recv(count-len(buf))
        except TimeoutError as e:
            raise TimeoutError(f"read stalled after {len(buf)} of {count} bytes") from e
        require(chunk, "early EOF")
        buf.extend(chunk)
    return bytes(buf)


def target(port):
    return bytes([1,127,0,0,1])+struct.pack("!H",port)


def request(s, op, port):
    s.sendall(bytes([5,1,0]))
    require(exact(s,2)==bytes([5,0]),"SOCKS hello")
    s.sendall(bytes([5,op,0])+target(port))
    return exact(s,10)


def verify(port,fragment=False):
    with socket.socket() as origin, socket.create_connection((LOOP,port),5) as client:
        origin.settimeout(5)
        origin.bind((LOOP,0))
        origin.listen(1)
        response = request(client,1,origin.getsockname()[1])
        require(response[1]==0, f"CONNECT failed {response[1]}")
        data = bytes(range(256))*2049
        client.sendall(data)
        with origin.accept()[0] as peer:
            peer.settimeout(5)
            require(exact(peer,len(data))==data,"wrong upload")
            peer.sendall(data[::-1])
            require(exact(client,len(data))==data[::-1],"wrong download")
    with socket.socket(type=socket.SOCK_DGRAM) as origin, socket.socket(type=socket.SOCK_DGRAM) as client, socket.create_connection((LOOP,port),5) as control:
        origin.settimeout(5)
        client.settimeout(5)
        origin.bind((LOOP,0))
        reply = request(control,3,0)
        require(reply[1]==0,"UDP associate failed")
        client.connect((LOOP,int.from_bytes(reply[-2:],"big")))
        header=bytes(3)+target(origin.getsockname()[1])
        cases=[b"ping",os.urandom(1200),b"again"]
        if fragment:
            cases.extend([os.urandom(3200),os.urandom(2001)])
        for data in cases:
            client.send(header+data)
            payload,src=origin.recvfrom(65536)
            require(data==payload,"bad UDP upload")
            origin.sendto(payload[::-1],src)
            require(client.recv(65536)==header+data[::-1],"bad UDP reply")


def verify_udp_routes(port):
    # Two destinations share one local control socket. Return replies in reverse
    # order so a route keyed only by client identity would mislabel them.
    with (socket.create_connection((LOOP,port),5) as control,
          socket.socket(type=socket.SOCK_DGRAM) as client,
          socket.socket(type=socket.SOCK_DGRAM) as v4,
          socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as v6):
        reply = request(control,3,0)
        require(reply[1] == 0, "UDP association failed")
        client.connect((LOOP, int.from_bytes(reply[-2:],"big")))
        client.settimeout(5)
        sent = []
        for sock, address in ((v4, LOOP), (v6, "::1")):
            sock.settimeout(5)
            sock.bind((address,0))
            addr = socket.inet_pton(sock.family,address)
            kind = 1 if sock is v4 else 4
            header = bytes([0,0,0,kind]) + addr + struct.pack("!H",sock.getsockname()[1])
            body = os.urandom(1400)
            client.send(header+body)
            data, sender = sock.recvfrom(4096)
            require(data == body, "UDP route upload mismatch")
            sent.append((sock, sender, header, body))
        for sock, sender, header, body in reversed(sent):
            sock.sendto(body[::-1],sender)
            require(client.recv(4096) == header+body[::-1],"UDP address crossed routes")


def verify_udp_refused(port):
    with (socket.create_connection((LOOP,port),5) as control,
          socket.socket(type=socket.SOCK_DGRAM) as client,
          socket.socket(type=socket.SOCK_DGRAM) as denied):
        denied.bind((LOOP,0))
        reply = request(control,3,0)
        require(reply[1] == 0, "UDP association failed")
        client.sendto(bytes(3)+target(denied.getsockname()[1])+b"rejected",
                      (LOOP,int.from_bytes(reply[-2:],"big")))
        require(not select.select([denied],[],[],.35)[0],"rejected UDP reached destination")


def verify_tun(root, label, node):
    # Isolated fd with the same packet format as Android. No OS routes or VPN.
    path = root / (label + "-tun.json")
    path.write_text(json.dumps(dict(version=1, strict=True, nodes=[node], rules="MATCH,upstream")))
    src, dst = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with src, dst, socket.socket(type=socket.SOCK_DGRAM) as origin:
        dst.setblocking(False)
        src.settimeout(5)
        origin.settimeout(5)
        origin.bind((LOOP, 0))
        port = origin.getsockname()[1]
        fd = dst.fileno()
        with subprocess.Popen([CORE, "--tun-fd", str(fd), path], pass_fds=[fd],
                              stdout=subprocess.PIPE) as proc:
            try:
                require(select.select([proc.stdout], [], [], 6)[0] and
                        proc.stdout.readline().strip() == b"TUN READY", "TUN start failed")
                for size in (9, 1400, 32):
                    data = os.urandom(size)
                    src.send(packet(data, LOOP, port))
                    upload, sender = origin.recvfrom(4096)
                    require(upload == data, "TUN UDP upload mismatch")
                    origin.sendto(upload[::-1], sender)
                    answer = src.recv(4096)
                    expected = socket.inet_aton(LOOP) + socket.inet_aton("10.73.0.1")
                    require(answer[12:20] == expected and answer[20:24] == struct.pack("!HH", port, 31415)
                            and answer[28:] == data[::-1], "TUN UDP reply mismatch")
                proc.terminate()
                require(proc.wait(timeout=5) == 0, "TUN shutdown failed")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
    print(label, "raw TUN UDP passed", flush=True)


def check(root,kind,ca):
    server=free_port()
    listener=dict(name="fixture",type=kind,listen=LOOP,port=server,udp=True)
    node=dict(name="upstream",type=kind,server=LOOP,port=server)
    if kind=="trojan":
        listener["users"]=[dict(username="fixture",password="local-test")]
        node["password"]="local-test"
    elif kind=="vless":
        listener["users"]=[dict(username="fixture",uuid=USER_ID)]
        node["uuid"]=USER_ID
    if kind in ("trojan","vless"):
        listener.update({"certificate":"server.pem","private-key":"server.key"})
        node.update(serverName=TLS_NAME,caDer=ca)
    profile={"mode":"rule","allow-lan":False,"log-level":"error","listeners":[listener],"rules":["MATCH,DIRECT"]}
    with running(SERVER,root/f"{kind}-node",server,profile):
        port=free_port()
        cfg=dict(version=1,mixedPort=port,strict=True,nodes=[node],rules="MATCH,upstream")
        with running(CORE,root/f"{kind}-client",port,cfg):
            verify(port)
        for ix,overrides in enumerate([dict(serverName="wrong.test"),dict(caDer="")]):
            cfg["nodes"]=[dict(node,**overrides)]
            with running(CORE,root/f"{kind}-reject-{ix}",port,cfg):
                with socket.create_connection((LOOP,port),5) as s:
                    require(request(s,1,8080)[1]!=0,"certificate check did not reject")
    print(kind,"TLS, TCP, UDP and trust rejection passed",flush=True)


def check_sing(root,kind,ca,transport="",cipher=""):
    label=kind+("-"+transport if transport else "")+("-"+cipher if cipher else "")
    server=free_port()
    user=dict(uuid=USER_ID) if kind in ("vless","vmess") else dict(password="fixture-password")
    inbound=dict(type=kind, listen=LOOP,listen_port=server,users=[dict(name="test",**user)],
                 tls=dict(enabled=True,certificate_path="server.pem",key_path="server.key"))
    node=dict(type=kind,name="upstream",server=LOOP,port=server,serverName=TLS_NAME,caDer=ca,**user)
    if transport=="vision":
        inbound["users"][0]["flow"]="xtls-rprx-vision"
        node["flow"]="xtls-rprx-vision"
    if transport=="xudp":
        node["packetEncoding"]="xudp"
    if cipher:
        node.update(cipher=cipher,alterId=0)
    bad=[dict(serverName="bad.test"),dict(caDer="")]
    if kind=="anytls":
        bad.append(dict(password="wrong-password"))
    if transport=="grpc":
        inbound["transport"]=dict(type="grpc",service_name="fixture")
        inbound["tls"]["alpn"]=["h2"]
        node.update(network="grpc",grpcOpts=dict(serviceName="fixture"))
        bad.append(dict(grpcOpts=dict(serviceName="wrong")))
    if transport=="ws":
        inbound["transport"]=dict(type="ws",path="/fixture",headers={"Host":"origin.test"})
        node.update(network="ws",wsOpts=dict(path="/fixture",headers={"Host":"origin.test"}))
        bad.append(dict(wsOpts=dict(path="/wrong")))
    profile=dict(log=dict(level="error"),inbounds=[inbound],outbounds=[dict(type="direct")])
    with running(SING,root/(label+"-server"),server,profile):
        port=free_port()
        cfg=dict(version=1,mixedPort=port,strict=True,nodes=[node],rules="MATCH,upstream")
        with running(CORE,root/(label+"-core"),port,cfg):
            # Concurrent requests must not leak frames across flows or share
            # the wrong fixed UDP target. Repeat after closing the first pair.
            with concurrent.futures.ThreadPoolExecutor(2) as workers:
                list(workers.map(verify, [port, port]))
            verify(port, transport in ("xudp", "vision"))
            verify_udp_routes(port)
            if transport=="vision":
                verify_nested(root,port)
        verify_tun(root,label,node)
        if kind == "anytls":
            leaf = ssl.PEM_cert_to_DER_cert((root / "server.pem").read_text())
            digest = hashlib.sha256(leaf).hexdigest()
            cfg["nodes"] = [dict(node, caDer="", fingerprint=digest)]
            with running(CORE, root/"anytls-pin", port, cfg):
                verify(port)
            bad.append(dict(caDer="", fingerprint="00" * 32))
        for i,overrides in enumerate(bad):
            cfg["nodes"]=[dict(node,**overrides)]
            with running(CORE,root/f"{label}-reject-{i}",port,cfg):
                with socket.socket() as denied, socket.create_connection((LOOP,port),5) as client:
                    denied.bind((LOOP,0))
                    denied.listen(1)
                    reply=request(client,1,denied.getsockname()[1])
                    if "grpcOpts" in overrides and reply[1]==0:
                        # The server may defer headers until the first app bytes.
                        # A wrong service must close without exposing any response.
                        try:
                            client.sendall(b"invalid-service")
                            require(client.recv(1)==b"","bad service was not closed")
                        except (ConnectionResetError,BrokenPipeError):
                            pass
                    else:
                        require(reply[1]!=0,"invalid "+label+" accepted")
                    require(not select.select([denied],[],[],.05)[0], "rejected request reached target")
    print(label, "sing-box TCP, UDP and rejection passed",flush=True)


def check_ss22(root, method, multi=False):
    label = method + ("-multi" if multi else "")
    port = free_port()
    key = lambda: base64.b64encode(os.urandom(16 if "128" in method else 32)).decode()
    password = key()
    server = free_port()
    inbound = dict(type="shadowsocks", listen=LOOP,listen_port=server,method=method,password=password)
    if multi:
        user = key()
        inbound["users"] = [dict(name="fixture",password=user)]
        password += ":" + user
    profile = dict(log=dict(level="error"),inbounds=[inbound],outbounds=[dict(type="direct")])
    node = dict(name="upstream",type="ss",server=LOOP,port=server,cipher=method,password=password)
    cfg = dict(version=1,mixedPort=port,strict=True,nodes=[node],rules="MATCH,upstream")
    with running(SING,root/(label+"-server"),server,profile):
        with running(CORE,root/(label+"-core"),port,cfg):
            verify(port,True)
            verify_udp_routes(port)
        verify_tun(root,label,node)
        node["password"] = key()
        with running(CORE,root/(label+"-bad"),port,cfg):
            verify_udp_refused(port)
    print(label,"TCP, dual-stack UDP and wrong key rejection passed",flush=True)


def check_chain(root,ca):
    entry = free_port()
    landing = free_port()
    local = free_port()
    tls = dict(enabled=True,certificate_path="server.pem",key_path="server.key")
    inbound = dict(type="trojan",listen=LOOP,listen_port=landing,tls=tls,users=[dict(password="pass")])
    profile = dict(log=dict(level="error"),inbounds=[inbound],outbounds=[dict(type="direct")])
    via = dict(type="socks",listen=LOOP,listen_port=entry)
    first = dict(name="first",type="socks5",server=LOOP,port=entry)
    last = dict(name="last",type="trojan",server=LOOP,port=landing,serverName=TLS_NAME,caDer=ca,password="pass")
    cfg = dict(version=1,mixedPort=local,strict=True,nodes=[last,first],
               chains=[dict(node="last",via="first")],rules="MATCH,last")
    with running(SING,root/"last",landing,profile), running(CORE,root/"chain",local,cfg):
        # Reachable landing, unavailable entry. Never dial the landing directly.
        with socket.create_connection((LOOP,local),4) as s:
            require(request(s,1,8080)[1]!=0,"chain bypassed entry")
        verify_udp_refused(local)
        with running(SING,root/"entry",entry,dict(profile,inbounds=[via])):
            verify(local)
            verify_udp_routes(local)
    print("chained SOCKS5 to Trojan TCP, dual-stack UDP and missing entry rejection passed",flush=True)


def check_vmess_links(root):
    server = free_port()
    inbound = dict(type="vmess", listen=LOOP, listen_port=server,
                   users=[dict(name="test",uuid=USER_ID)])
    profile = dict(log=dict(level="error"),inbounds=[inbound],outbounds=[dict(type="direct")])
    url = f"vmess://{USER_ID}@{LOOP}:{server}?encryption=auto&type=tcp&security=none"
    doc = dict(v="2", add=LOOP, port=server, id=USER_ID, net="tcp", scy="auto", ps="upstream")
    links = [url+"#upstream", "vmess://"+base64.b64encode(json.dumps(doc).encode()).decode(),
             url+"&packetEncoding=none#upstream"]
    with running(SING,root/"vmess-url-server",server,profile):
        for i,link in enumerate(links):
            port = free_port()
            config = dict(version=1,mixedPort=port,strict=True,shareLinks=link,rules="MATCH,upstream")
            with running(CORE,root/f"vmess-link-{i}",port,config):
                if i < 2:
                    verify(port, True)
                else:
                    verify_udp_refused(port)
    print("VMess shared URL, v2rayN JSON, XUDP and TCP-only mode passed",flush=True)


def check_hops(root, ca):
    # Forward two external ports to the same QUIC server. Verify both ports
    # carry data on the same UDP association without changing the client IP.
    with (socket.socket(type=socket.SOCK_DGRAM) as a,
          socket.socket(type=socket.SOCK_DGRAM) as b,
          socket.socket(type=socket.SOCK_DGRAM) as back):
        for s in [a,b,back]:
            s.bind((LOOP,0))
        with socket.socket(type=socket.SOCK_DGRAM) as tmp:
            tmp.bind((LOOP,0))
            server=tmp.getsockname()[1]
        back.connect((LOOP,server))
        stop=threading.Event()
        seen={}
        def proxy():
            last=None
            while not stop.is_set():
                for s in select.select([a,b,back],[],[],.05)[0]:
                    data,src=s.recvfrom(65535)
                    if s is back:
                        if last:
                            last[0].sendto(data,last[1])
                    else:
                        seen.setdefault(src,set()).add(s.getsockname()[1])
                        last=(s,src)
                        back.send(data)
        tls=dict(enabled=True,certificate_path="server.pem",key_path="server.key",alpn=["h3"])
        inbound=dict(type="hysteria2",listen=LOOP,listen_port=server,tls=tls,
                     users=[dict(name="user",password="fixture")],obfs=dict(type="salamander",password="test-mask"))
        profile=dict(log=dict(level="error"),inbounds=[inbound],outbounds=[dict(type="direct")])
        node=dict(type="hysteria2",name="hy",server=LOOP,port=a.getsockname()[1],password="fixture",
                  ports=f"{a.getsockname()[1]},{b.getsockname()[1]}",hopInterval=1,
                  serverName=TLS_NAME,caDer=ca,obfs="salamander",obfsPassword="test-mask")
        port=free_port()
        cfg=dict(version=1,mixedPort=port,nodes=[node],strict=True,rules="MATCH,hy")
        with running(SING,root/"hop-server",server,profile,udp_only=True):
            t=threading.Thread(target=proxy,daemon=True)
            t.start()
            try:
                with running(CORE,root/"hop-client",port,cfg):
                    with (socket.socket(type=socket.SOCK_DGRAM) as origin,
                          socket.socket(type=socket.SOCK_DGRAM) as client,
                          socket.create_connection((LOOP,port),6) as control):
                        origin.bind((LOOP,0))
                        origin.settimeout(6)
                        client.settimeout(6)
                        reply=request(control,3,0)
                        client.connect((LOOP,int.from_bytes(reply[-2:],"big")))
                        hdr=bytes(3)+target(origin.getsockname()[1])
                        for _ in range(3):
                            data=os.urandom(3100)
                            client.send(hdr+data)
                            body,sender=origin.recvfrom(4096)
                            require(body==data,"hopping upload")
                            origin.sendto(body[::-1],sender)
                            require(client.recv(4096)==hdr+data[::-1],"hopping download")
                            if any(len(ports)==2 for ports in seen.values()):
                                break
                            time.sleep(1.05)
                        require(len(seen)==1 and len(next(iter(seen.values())))==2,"port never changed")
                    verify(port,True)
            finally:
                stop.set()
                t.join(1)
    print("Hysteria2 Salamander TCP + fragmented UDP across two forwarding ports passed",flush=True)


def check_quic(root,kind,ca,mode=""):
    label=kind+("-"+mode if mode else "")
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind((LOOP,0))
        server=sock.getsockname()[1]
    user=dict(password="fixture-password")
    if kind=="tuic":
        user.update(uuid=USER_ID)
    inbound=dict(type=kind,listen=LOOP,listen_port=server,users=[dict(name="fixture",**user)],
        tls=dict(enabled=True,alpn=["h3"],certificate_path="server.pem",key_path="server.key"))
    node=dict(type=kind,name="upstream",server=LOOP,port=server,serverName=TLS_NAME,caDer=ca,**user)
    if mode:
        node["udp-relay-mode"]=mode
    profile=dict(log=dict(level="error"),inbounds=[inbound],outbounds=[dict(type="direct")])
    with running(SING,root/(label+"-server"),server,profile,udp_only=True):
        port=free_port()
        cfg=dict(version=1,mixedPort=port,strict=True,nodes=[node],rules="MATCH,upstream")
        with running(CORE,root/(label+"-core"),port,cfg):
            with concurrent.futures.ThreadPoolExecutor(2) as workers:
                list(workers.map(lambda _:verify(port,True),range(2)))
            verify(port,True)
            verify_udp_routes(port)
        verify_tun(root,label,node)
        for i,overrides in enumerate([dict(serverName="wrong.test"),dict(caDer=""),dict(password="wrong-password")]):
            cfg["nodes"]=[dict(node,**overrides)]
            with running(CORE,root/f"{label}-reject-{i}",port,cfg):
                with socket.socket() as denied, socket.create_connection((LOOP,port),7) as client:
                    denied.bind((LOOP,0))
                    denied.listen(1)
                    reply=request(client,1,denied.getsockname()[1])
                    if kind=="tuic" and "password" in overrides and reply[1]==0:
                        # TUIC authentication has no positive response.
                        try:
                            client.sendall(b"invalid-auth")
                            require(client.recv(1)==b"","unauthenticated relay")
                        except (ConnectionResetError,BrokenPipeError):
                            pass
                    else:
                        require(reply[1]!=0,"invalid "+label+" accepted")
                    require(not select.select([denied],[],[],.1)[0],"rejected request reached target")
                if "password" in overrides:
                    verify_udp_refused(port)
    print(label,"sing-box concurrent TCP + fragmented UDP + trust and credential rejection passed",flush=True)


@contextmanager
def tls_origin(root):
    # REALITY's reference handshake target is local, even for negative cases.
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root/"server.pem",root/"server.key")
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.set_ecdh_curve("X25519")
    ctx.set_alpn_protocols(["h2","http/1.1"])
    stop=threading.Event()
    with socket.socket() as origin:
        origin.bind((LOOP,0))
        origin.listen(10)
        origin.settimeout(.2)
        def serve():
            while not stop.is_set():
                try:
                    with origin.accept()[0] as peer:
                        peer.settimeout(3)
                        with ctx.wrap_socket(peer,server_side=True) as tls:
                            tls.recv(1)
                except OSError:
                    continue
        worker=threading.Thread(target=serve,daemon=True)
        worker.start()
        try:
            yield origin.getsockname()[1]
        finally:
            stop.set()
            worker.join(4)


def keypair():
    pair=subprocess.check_output([SING,"generate","reality-keypair"],text=True)
    return [s.split(":",1)[1].strip() for s in pair.splitlines()]


def verify_nested(root, port):
    # Real inner TLS, with both short writes and runs spanning many records.
    payload=os.urandom(1024*1024+17)
    with socket.socket() as origin, concurrent.futures.ThreadPoolExecutor(1) as workers:
        origin.bind((LOOP,0))
        origin.listen(1)
        origin.settimeout(6)
        def serve():
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version=ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(root/"server.pem",root/"server.key")
            with origin.accept()[0] as sock:
                sock.settimeout(6)
                with ctx.wrap_socket(sock,server_side=True) as tls:
                    require(exact(tls,len(payload))==payload,"nested TLS upload mismatch")
                    tls.sendall(payload[::-1])
        result=workers.submit(serve)
        with socket.create_connection((LOOP,port),6) as s:
            require(request(s,1,origin.getsockname()[1])[1]==0,"inner TLS CONNECT")
            ctx=ssl.create_default_context(cafile=root/"root.pem")
            ctx.minimum_version=ssl.TLSVersion.TLSv1_3
            with ctx.wrap_socket(s,server_hostname=TLS_NAME) as tls:
                tls.sendall(payload[:7])
                tls.sendall(payload[7:])
                require(exact(tls,len(payload))==payload[::-1],"nested TLS download mismatch")
        result.result(timeout=7)
    print("nested TLS 1.3 bidirectional Vision transfer passed",flush=True)


def check_reality(root,vision=False):
    label="vision-reality" if vision else "reality"
    private,public=keypair()
    sid="0123456789abcdef"
    with tls_origin(root) as target_port:
        server=free_port()
        reality=dict(enabled=True,handshake=dict(server=LOOP,server_port=target_port),
                     private_key=private,short_id=[sid])
        inbound=dict(type="vless",listen=LOOP,listen_port=server,users=[dict(name="fixture",uuid=USER_ID)],
                     tls=dict(enabled=True,server_name=TLS_NAME,reality=reality))
        node=dict(type="vless",name="upstream",server=LOOP,port=server,serverName=TLS_NAME,
                  uuid=USER_ID,tls=True,realityOpts=dict(publicKey=public,shortId=sid))
        if vision:
            inbound["users"][0]["flow"]="xtls-rprx-vision"
            node["flow"]="xtls-rprx-vision"
        profile=dict(log=dict(level="error"),inbounds=[inbound],outbounds=[dict(type="direct")])
        with running(SING,root/(label+"-server"),server,profile):
            port=free_port()
            cfg=dict(version=1,mixedPort=port,strict=True,nodes=[node],rules="MATCH,upstream")
            with running(CORE,root/(label+"-core"),port,cfg):
                verify(port)
                verify_udp_routes(port)
                if vision:
                    verify_nested(root,port)
            verify_tun(root,label,node)
            for i,overrides in enumerate([dict(realityOpts=dict(publicKey=public,shortId="ff")),
                                          dict(realityOpts=dict(publicKey=keypair()[1],shortId=sid)),
                                          dict(port=target_port)]):
                cfg["nodes"]=[dict(node,**overrides)]
                with running(CORE,root/f"{label}-reject-{i}",port,cfg):
                    with socket.create_connection((LOOP,port),7) as client:
                        require(request(client,1,8080)[1]!=0,"REALITY trust failure")
                    if i==0:
                        verify_udp_refused(port)
        print(label,"sing-box TCP, UDP, wrong key, short ID and ordinary TLS rejection passed",flush=True)


def dns_over_proxy(root,ca,kind,proxy):
    with socket.socket() as upstream, socket.socket(type=socket.SOCK_DGRAM) as app:
        upstream.bind((LOOP,0))
        upstream.listen(1)
        upstream.settimeout(5)
        port=free_port()
        dns=free_port()
        address=f"127.0.0.1:{upstream.getsockname()[1]}"
        resolver=dict(type=kind,address=address,serverName=TLS_NAME,caDer=ca,via="upstream")
        node=dict(type="socks5",name="upstream",server=LOOP,port=proxy)
        cfg=dict(version=1,mixedPort=port,strict=True,nodes=[node],rules="MATCH,REJECT",
                 dns=dict(listenPort=dns,secure=resolver))
        query=bytes.fromhex("b1230100000100000000000004666f6f6604746573740000010001")
        response=query[:2]+bytes.fromhex("81800001000100000000")+query[12:]+bytes.fromhex("c00c000100010000001e00047f000001")
        server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(root/"server.pem",root/"server.key")
        app.settimeout(6)
        with running(CORE,root/(kind+"-core"),port,cfg):
            app.sendto(query,(LOOP,dns))
            with upstream.accept()[0] as conn:
                conn.settimeout(4)
                with server.wrap_socket(conn,server_side=True) as secure:
                    if kind=="dot":
                        n=int.from_bytes(exact(secure,2),"big")
                        header=struct.pack("!H",len(response))
                    else:
                        req=bytearray()
                        while not req.endswith(b"\r\n\r\n"):
                            req.extend(exact(secure,1))
                            require(len(req)<8192,"huge HTTP header")
                        require(req.startswith(b"POST /dns-query HTTP/1.1\r\n"),"wrong DoH request")
                        n=len(query)
                        header=f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(response)}\r\n\r\n".encode()
                    require(exact(secure,n)==query,"DNS query")
                    secure.sendall(header+response)
                    require(app.recv(4096)==response,"DNS response")
        # Resolve only when the rule requires an address. Deliberately
        # configure a plaintext trap as well. It must never receive a query.
        with socket.socket(type=socket.SOCK_DGRAM) as trap, socket.socket() as origin:
            trap.bind((LOOP,0))
            trap.settimeout(.15)
            origin.bind((LOOP,0))
            origin.listen(1)
            origin.settimeout(3)
            local=dict(cfg,strict=False,rules="IP-CIDR,127.0.0.0/8,DIRECT\nMATCH,REJECT",
                       dns=dict(secure=resolver,upstream=f"127.0.0.1:{trap.getsockname()[1]}"))
            with running(CORE,root/(kind+"-lazy"),port,local), socket.create_connection((LOOP,port),5) as client:
                client.sendall(bytes([5,1,0]))
                require(exact(client,2)==bytes([5,0]),"SOCKS hello")
                client.sendall(bytes([5,1,0,3,9])+b"foof.test"+struct.pack("!H",origin.getsockname()[1]))
                with upstream.accept()[0] as conn:
                    conn.settimeout(4)
                    with server.wrap_socket(conn,server_side=True) as secure:
                        if kind=="dot":
                            n=int.from_bytes(exact(secure,2),"big")
                            header=struct.pack("!H",len(response))
                        else:
                            req=bytearray()
                            while not req.endswith(b"\r\n\r\n"):
                                req.extend(exact(secure,1))
                                require(len(req)<8192,"huge HTTP header")
                            require(req.startswith(b"POST /dns-query HTTP/1.1\r\n"),"wrong DoH request")
                            n=len(query)
                            header=f"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len(response)}\r\n\r\n".encode()
                        request_bytes=exact(secure,n)
                        require(request_bytes[2:]==query[2:],"lazy lookup query")
                        secure.sendall(header+request_bytes[:2]+response[2:])
                require(exact(client,10)[1]==0,"lazy rule failed")
                origin.accept()[0].close()
            local["dns"]["secure"]=dict(resolver,address=f"127.0.0.1:{free_port()}")
            with running(CORE,root/(kind+"-failure"),port,local), socket.create_connection((LOOP,port),5) as client:
                client.sendall(bytes([5,1,0]))
                require(exact(client,2)==bytes([5,0]),"SOCKS hello")
                client.sendall(bytes([5,1,0,3,9])+b"foof.test"+struct.pack("!H",origin.getsockname()[1]))
                require(exact(client,10)[1]!=0,"DNS failure unexpectedly succeeded")
            try:
                trap.recv(4096)
            except socket.timeout:
                pass
            else:
                raise RuntimeError("plaintext DNS leak")
        # Switching off proxy use cannot make a strict request go direct.
        del resolver["via"]
        with running(CORE,root/(kind+"-deny"),port,cfg):
            app.sendto(query,(LOOP,dns))
            require(app.recv(4096)[3]&15==5,"strict request did not return REFUSED")
            upstream.settimeout(.2)
            try:
                upstream.accept()[0].close()
            except socket.timeout:
                pass
            else:
                raise RuntimeError("strict DNS used direct upstream")
        print(kind,"proxy exchange and strict refusal passed",flush=True)


def subscription(root,ca):
    lib=ctypes.CDLL(str(CORE.with_name("libapproute_rust."+("dylib" if sys.platform=="darwin" else "so"))))
    fetch=lib.ar_subscription_fetch
    fetch.argtypes=[ctypes.c_char_p,ctypes.c_char_p]
    fetch.restype=ctypes.c_void_p
    lib.ar_string_free.argtypes=[ctypes.c_void_p]
    lib.ar_string_free.restype=None
    require(not fetch(b"http://127.0.0.1/fake",b""),"plaintext subscription")
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(root/"server.pem",root/"server.key")
    body=b"trojan://test@127.0.0.1:443?sni=proxy.test#TLS"
    with socket.socket() as upstream, concurrent.futures.ThreadPoolExecutor(1) as workers:
        upstream.bind((LOOP,0))
        upstream.listen(1)
        upstream.settimeout(4)
        url=f"https://127.0.0.1:{upstream.getsockname()[1]}/fixture?secret=value".encode()
        for data,ok in [(body,True),(body+b"\nunknown://unsupported",True),(b"<html>error</html>",False)]:
            future=workers.submit(fetch,url,ca.encode())
            with upstream.accept()[0] as conn:
                conn.settimeout(4)
                with server.wrap_socket(conn,server_side=True) as secure:
                    req=bytearray()
                    while not req.endswith(b"\r\n\r\n"):
                        req.extend(exact(secure,1))
                    require(req.startswith(b"GET /fixture?secret=value HTTP/1.1\r\n"),"subscription path")
                    secure.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"+
                                   f"{len(data):x}\r\n".encode()+data+b"\r\n0\r\n\r\n")
            ptr=future.result(timeout=4)
            try:
                require(bool(ptr)==ok and (not ptr or ctypes.string_at(ptr)==data),"subscription validation")
            finally:
                lib.ar_string_free(ptr)
    print("subscription HTTPS, chunked body and rejection passed",flush=True)


if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="ar-tests-") as home:
        root=Path(home)
        ca=certificates(root)
        if len(sys.argv)==1 or "ss22" in sys.argv:
            for method in ["aes-128-gcm","aes-256-gcm","chacha20-poly1305"]:
                check_ss22(root,"2022-blake3-"+method)
            check_ss22(root,"2022-blake3-aes-128-gcm",True)
        if len(sys.argv)==1 or "hops" in sys.argv:
            check_hops(root,ca)
        if len(sys.argv)==1 or "chain" in sys.argv:
            check_chain(root,ca)
        for kind,mode in [("hysteria2",""),("tuic","native"),("tuic","quic")]:
            if len(sys.argv)==1 or kind in sys.argv:
                check_quic(root,kind,ca,mode)
        if len(sys.argv)==1 or "vmess" in sys.argv:
            check_vmess_links(root)
            for net,cipher in [("","aes-128-gcm"),("","chacha20-poly1305"),("ws","auto"),("grpc","auto")]:
                check_sing(root,"vmess",ca,net,cipher)
        if len(sys.argv)==1 or "reality" in sys.argv:
            check_reality(root)
        if len(sys.argv)==1 or "xudp" in sys.argv:
            check_sing(root,"vless",ca,"xudp")
            check_sing(root,"vmess",ca,"xudp")
        if len(sys.argv)==1 or "vision" in sys.argv:
            check_sing(root,"vless",ca,"vision")
            check_reality(root,vision=True)
        if len(sys.argv)>1:
            sys.exit(0)
        subscription(root,ca)
        check_sing(root,"anytls",ca)
        for kind in ("trojan","vless"):
            check(root,kind,ca)
            check_sing(root,kind,ca,"ws")
            check_sing(root,kind,ca,"grpc")
        port=free_port()
        cfg={"mode":"rule","allow-lan":False,"log-level":"error","socks-port":port,"rules":["MATCH,DIRECT"]}
        with running(SERVER,root/"dns-node",port,cfg):
            for kind in ("dot","doh"):
                dns_over_proxy(root,ca,kind,port)
