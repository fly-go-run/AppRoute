"""Tests for check-router-egress.py's inline test-module stripping."""
from pathlib import Path
import unittest

source = (Path(__file__).with_name("check-router-egress.py")).read_text()
scope = {"__file__": __file__}
exec(source.split("found = Counter()")[0], scope)
without_tests = scope["without_tests"]


class WithoutTests(unittest.TestCase):
    def kept(self, text, production):
        out = without_tests(text)
        self.assertIn(production, out)
        self.assertNotIn("bind(x)", out)

    def test_literals_and_comments_do_not_move_the_module_end(self):
        self.kept('#[cfg(test)]\nmod t { fn x(){ parse("{"); let c=\'{\'; // }\n'
                  ' /* { /* } */ */ let r=r#"}"#; UdpSocket::bind(x) } }\n'
                  "TcpStream::connect(peer)", "TcpStream::connect(peer)")
        self.kept("mod o {\n#[cfg(test)] mod t { const S: &[u8] = br#\"\"{\"\"#; "
                  "fn g(){ UdpSocket::bind(x) } }\nfn f(){ TcpStream::connect(a) }\n}",
                  "TcpStream::connect(a)")
        self.kept("#[cfg(test)] mod t { fn f<'a>(x: &'a str) { '\\''; b'{'; "
                  "UdpSocket::bind(x) } }\nkeep", "keep")

    def test_any_visibility(self):
        for vis in ["pub(crate) ", "pub (crate) ", "pub "]:
            self.kept(f"#[cfg(test)] {vis}mod m {{ UdpSocket::bind(x) }}\nkeep", "keep")

    def test_a_declaration_in_a_comment_or_string_is_not_a_module(self):
        for line in ["// Example: #[cfg(test)] mod samples {",
                     'let s = "#[cfg(test)] mod samples {";']:
            out = without_tests(f"mod p {{\n{line}\nfn f(){{ TcpStream::connect(a) }}\n}}")
            self.assertIn("TcpStream::connect(a)", out)

    def test_unterminated_input_fails(self):
        for text in ["#[cfg(test)] mod t { const C: char = '\\n", '#[cfg(test)] mod t { "',
                     "#[cfg(test)] mod t { /* ", "#[cfg(test)] mod t { fn x() {}"]:
            with self.assertRaises(SystemExit):
                without_tests(text)


if __name__ == "__main__":
    unittest.main()
