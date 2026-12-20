"""Flag new raw socket or resolver entry points for SO_MARK review."""
from collections import Counter
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1] / "rust-core" / "src"
# Track counts as well as locations so copying an allowed call is detected.
approved = Counter({
    # Dialed sockets pass SocketPrep::prepare (the daemon's SO_MARK) before
    # they connect; outbound UDP is SocketPrep::outbound_udp.
    ("wire.rs", "TcpSocket::new_v4()"): 1,
    ("wire.rs", "TcpSocket::new_v6()"): 1,
    ("platform/host.rs", "UdpSocket::bind(local)"): 1,
    ("quic.rs", "socket2::Socket::new("): 1,
    # SocketPrep::allow_system_lookup (denied for the daemon's marked sockets).
    ("wire.rs", "lookup_host((host, port))"): 1,
    # Coreless downloads only; the daemon always passes its resolver.
    ("subscription.rs", "TcpStream::connect((host.as_str(), port))"): 1,
    # Startup check that SO_MARK is permitted, marked at once and dropped.
    ("router/mod.rs", 'UdpSocket::bind("0.0.0.0:0")'): 1,
    # Transparent listener and send-only UDP replies. reply_socket requires
    # the receive filter, transparent option and SO_MARK before use.
    ("router/tproxy.rs", "socket2::Socket::new(domain, Type::DGRAM, None)"): 1,
    ("router/tproxy.rs", "socket2::Socket::new(domain, Type::RAW, Some(socket2::Protocol::UDP))"): 1,
    # Dual-stack wildcard listeners (platform::sys::wildcard, RR2). Gateway
    # DNS response sockets are marked before use (dns::start).
    ("platform/sys.rs", "socket2::Socket::new(socket2::Domain::IPV6, kind, None)"): 1,
    # Local listeners. The supervisor probe also uses SocketPrep::outbound_udp.
    ("dns.rs", "UdpSocket::bind(addr)"): 1,
    ("udp.rs", "UdpSocket::bind((LOCAL, 0))"): 1,
})
pattern = re.compile(
    r"\b(?:TcpSocket::new_v[46]|TcpStream::connect|UdpSocket::bind|Endpoint::client|"
    r"lookup_host|to_socket_addrs|socket2::Socket::new|libc::(?:socket|getaddrinfo))"
    r"\s*\(", re.S,
)
test_module = re.compile(r"#\[cfg\(test\)\]\s*(?:pub\b\s*(?:\([^)]*\)\s*)?)?mod\s+\w+\s*\{")
literal = re.compile(r'(?<![\w])(?:(?:b|c)?r(#*)"|(?:b|c)?"|b?\'|//|/\*)')


def unterminated(what):
    raise SystemExit(f"Review router egress: unterminated {what}")


def masked(text):
    """The text with comments, strings and char literals blanked, same length.

    Test modules are then found and closed on code alone, so a brace or a
    module declaration inside a string or comment never moves a boundary.
    """
    out, i = [], 0
    while match := literal.search(text, i):
        start, token = match.start(), match.group()
        out.append(text[i:start])
        if token == "//":
            end = text.find("\n", start)
            end = len(text) if end < 0 else end
        elif token == "/*":
            nest, end = 1, start + 2
            while nest:
                if end >= len(text):
                    unterminated("comment")
                if text.startswith("/*", end):
                    nest, end = nest + 1, end + 2
                elif text.startswith("*/", end):
                    nest, end = nest - 1, end + 2
                else:
                    end += 1
        elif token.endswith("'"):
            # A char literal ('{', '\'', '\u{7b}'); otherwise a lifetime.
            body = match.end()
            if text.startswith("\\", body):
                end = text.find("'", body + 2)
                if end < 0:
                    unterminated("char literal")
                end += 1
            elif text.startswith("'", body + 1):
                end = body + 2
            else:
                out.append(text[start:body])
                i = body
                continue
        elif match.group(1) is not None:
            end = text.find('"' + match.group(1), match.end())
            if end < 0:
                unterminated("raw string")
            end += 1 + len(match.group(1))
        else:
            end = match.end()
            while end < len(text) and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            if end >= len(text):
                unterminated("string")
            end += 1
        out.append("".join(c if c == "\n" else " " for c in text[start:end]))
        i = end
    out.append(text[i:])
    return "".join(out)


def without_tests(text):
    """Drop every inline `#[cfg(test)] mod <name> { ... }`, whatever its name."""
    code = masked(text)
    while match := test_module.search(code):
        depth, end = 1, match.end()
        while depth:
            if end >= len(code):
                unterminated("#[cfg(test)] module")
            depth += {"{": 1, "}": -1}.get(code[end], 0)
            end += 1
        text = text[:match.start()] + text[end:]
        code = code[:match.start()] + code[end:]
    return text


found = Counter()
for path in root.rglob("*.rs"):
    # Inline unit tests use extra loopback sockets.
    text = without_tests(path.read_text())
    for match in pattern.finditer(text):
        file = path.relative_to(root).as_posix()
        call = next((name for src, name in approved if src == file
                     and text.startswith(name, match.start())), match.group())
        found[file, call] += 1
if found != approved:
    raise SystemExit(f"Review router egress: new {found - approved}, removed {approved - found}")
print("Router socket and resolver inventory OK")
