#!/usr/bin/env python3
"""ABI1 (docs/specs/ABI1-single-c-contract.md): rust-core/include/approute_rust.h
is the one C contract. Checks, by name and parameter types:

  ar_*  every #[no_mangle] extern "C" fn in rust-core/src against the header,
        both ways; the #[repr(C)] structs and callback types they use;
  Ar*   every #[no_mangle] export of the Tailscale backend (rust-tailnet/src)
        against the header, both ways;
  --core / --tailnet  each built artifact, of the kind given: every exported
        ar_* / Ar* is declared, and a core artifact has every ar_* export, a
        tailnet artifact every Ar* export, that has no cfg condition in the
        source (on the function, or a target_os cfg on its module in lib.rs).
        An artifact that is both (the Apple extensions) is given with both.

Rust signatures spell the header's type names (type aliases such as ArCore),
so only primitive types are mapped. Exit status 1 lists every mismatch.
"""
import argparse
import pathlib
import re
import subprocess
import sys

PRIMITIVE = {
    "c_char": "char", "u8": "uint8_t", "u16": "uint16_t", "u32": "uint32_t",
    "u64": "uint64_t", "i8": "int8_t", "i16": "int16_t", "i32": "int",
    "i64": "int64_t", "usize": "size_t", "isize": "ptrdiff_t", "bool": "bool",
    "c_int": "int", "c_void": "void",
}
C_TYPE_WORDS = {
    "const", "char", "int", "void", "bool", "size_t", "ptrdiff_t", "unsigned",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t",
    "int32_t", "int64_t",
}


class Abi:
    def __init__(self):
        self.functions = {}  # name -> (ret, [params])
        self.callbacks = {}  # typedef name -> (ret, [params])
        self.structs = {}  # name -> [(field, type)]
        self.opaque = set()


def strip_c_comments(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def c_type(text, types):
    """Tokens of a C type with the declarator name dropped."""
    tokens = re.findall(r"[A-Za-z_]\w*|\*", text)
    if (len(tokens) > 1 and re.fullmatch(r"[A-Za-z_]\w*", tokens[-1])
            and tokens[-1] not in C_TYPE_WORDS and tokens[-1] not in types):
        tokens = tokens[:-1]
    return " ".join(tokens) or "void"


def c_params(text, types):
    text = text.strip()
    if text in ("", "void"):
        return []
    return [c_type(p, types) for p in text.split(",")]


def parse_header(path):
    abi = Abi()
    text = strip_c_comments(path.read_text())
    text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    text = re.sub(r'extern\s+"C"\s*\{|^\s*\}\s*$', " ", text, flags=re.M)
    for name in re.findall(r"typedef\s+struct\s+(\w+)\s+\1\s*;", text):
        abi.opaque.add(name)
    types = set(abi.opaque)
    types.update(re.findall(r"typedef\s+[^;]*?\(\s*\*\s*(\w+)\s*\)", text))
    types.update(re.findall(r"typedef\s+struct\s+\w+\s*\{.*?\}\s*(\w+)\s*;", text, flags=re.S))
    for ret, name, params in re.findall(
            r"typedef\s+([^;(]*?)\(\s*\*\s*(\w+)\s*\)\s*\(([^)]*)\)\s*;", text):
        abi.callbacks[name] = (c_type(ret, types), c_params(params, types))
    for name, body, alias in re.findall(
            r"typedef\s+struct\s+(\w+)\s*\{(.*?)\}\s*(\w+)\s*;", text, flags=re.S):
        fields = []
        for decl in body.split(";"):
            decl = decl.strip()
            if decl:
                field = re.findall(r"\w+", decl)[-1]
                fields.append((field, c_type(decl[: decl.rindex(field)], types)))
        abi.structs[alias] = fields
    rest = re.sub(r"typedef[^;]*;", " ", re.sub(
        r"typedef\s+struct\s+\w+\s*\{.*?\}\s*\w+\s*;", " ", text, flags=re.S))
    for ret, name, params in re.findall(r"([\w\s\*]+?)\b(\w+)\s*\(([^()]*)\)\s*;", rest):
        abi.functions[name] = (c_type(ret, types), c_params(params, types))
    return abi


def rust_type(text, aliases=None):
    """The C spelling of a Rust FFI type."""
    t = re.sub(r"\s+", " ", text.strip())
    if t in ("", "()"):
        return "void"
    m = re.fullmatch(r"\*\s*(const|mut)\s+(.+)", t)
    if m:
        inner = rust_type(m.group(2), aliases)
        return ("const " if m.group(1) == "const" else "") + inner + " *"
    m = re.fullmatch(r"Option\s*<\s*(.+)\s*>", t)
    if m:
        return rust_type(m.group(1), aliases)
    last = t.split("::")[-1]
    return PRIMITIVE.get(last, last)


def norm(t):
    return re.sub(r"\s+", " ", t.replace("*", " * ")).strip()


def split_top(text, sep=","):
    out, depth, cur = [], 0, ""
    for ch in text:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == sep and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def rust_fn_type(text):
    m = re.fullmatch(r'\s*(?:unsafe\s+)?extern\s+"C"\s+fn\s*\((.*)\)\s*(?:->\s*(.+?))?\s*', text, flags=re.S)
    if not m:
        return None
    params = [rust_type(re.sub(r"^\s*\w+\s*:(?!:)", "", p)) for p in split_top(m.group(1))]
    return (rust_type(m.group(2) or ""), params)


EXPORT = re.compile(
    r"((?:(?:#\[[^\]]*(?:\[[^\]]*\][^\]]*)*\]|//[^\n]*)\s*)*)"  # attributes, comments
    r"(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+(\w+)\s*"
    r"\(((?:[^()]|\([^()]*\))*)\)\s*(?:->\s*([^{]+?))?\s*\{", re.S)


def gated_modules(src):
    """Files of the crate-root modules that only exist on some targets."""
    lib = src / "lib.rs"
    if not lib.is_file():
        return set()
    gated = set()
    for attrs, name in re.findall(r"((?:#\[[^\]]*\]\s*)+)(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;", lib.read_text()):
        if "target_os" in attrs:
            gated.add(src / f"{name}.rs")
            gated.add(src / name)
    return gated


def rust_exports(files, gated=frozenset()):
    """name -> (ret, params, conditional, file)."""
    out = {}
    for path in files:
        text = path.read_text()
        module_gated = any(g == path or g in path.parents for g in gated)
        for m in EXPORT.finditer(text):
            attrs = m.group(1)
            if not re.search(r"no_mangle", attrs):
                continue
            params = [rust_type(p.split(":", 1)[1]) for p in split_top(m.group(3)) if ":" in p]
            conditional = module_gated or ("#[cfg(" in attrs and "#[cfg(test" not in attrs)
            out[m.group(2)] = (rust_type(m.group(4) or ""), params, conditional, path)
    return out


def rust_aliases(files):
    out = {}
    for path in files:
        for name, rhs in re.findall(r"\btype\s+(\w+)\s*=\s*([^;]+);", path.read_text()):
            out.setdefault(name, rhs.strip())
    return out


def rust_structs(files):
    out = {}
    for path in files:
        text = path.read_text()
        for m in re.finditer(r"#\[repr\(C\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?struct\s+(Ar\w+)\s*\{(.*?)\n\}", text, re.S):
            fields = []
            for line in split_top(m.group(2)):
                line = re.sub(r"//[^\n]*", "", line).strip()
                if ":" in line:
                    name, ty = line.split(":", 1)
                    fields.append((name.split()[-1], rust_type(ty)))
            out[m.group(1)] = fields
    return out


class Report:
    def __init__(self):
        self.errors = []

    def __call__(self, message):
        self.errors.append(message)


def compare(report, label, header, impl):
    ret, params = header
    iret, iparams = impl[0], impl[1]
    want = [norm(ret)] + [norm(p) for p in params]
    got = [norm(iret)] + [norm(p) for p in iparams]
    if want != got:
        report(f"{label}: header ({want[0]})({', '.join(want[1:])}) "
               f"but implementation ({got[0]})({', '.join(got[1:])})")


def resolve_callback(name, aliases):
    seen = set()
    while name in aliases and name not in seen:
        seen.add(name)
        rhs = aliases[name]
        fn = rust_fn_type(rhs)
        if fn:
            return fn
        name = rhs.split("::")[-1].strip()
    return None


def check_sources(root, report):
    header = parse_header(root / "rust-core/include/approute_rust.h")
    core_files = sorted((root / "rust-core/src").rglob("*.rs"))
    core = {k: v for k, v in rust_exports(core_files).items()}
    declared_core = {k for k in header.functions if k.startswith("ar_")}
    declared_backend = {k for k in header.functions if re.match(r"Ar[A-Z]", k)}
    for name in sorted(set(header.functions) - declared_core - declared_backend):
        report(f"{name}: declared, but neither ar_* (core) nor Ar* (Tailscale backend)")
    for name, impl in sorted(core.items()):
        if name not in header.functions:
            report(f"{name}: exported by {impl[3].relative_to(root)} but not declared")
        else:
            compare(report, name, header.functions[name], impl)
    for name in sorted(declared_core - set(core)):
        report(f"{name}: declared but not exported by rust-core")
    aliases = rust_aliases(core_files)
    used = set()
    for name in declared_core:
        ret, params = header.functions[name]
        used.update(re.findall(r"\b(Ar\w+)\b", " ".join([ret] + params)))
    structs = rust_structs(core_files)
    for name in sorted(used):
        if name in header.structs:
            used.update(re.findall(r"\b(Ar\w+)\b", " ".join(t for _, t in header.structs[name])))
    for name in sorted(used):
        if name in header.callbacks:
            fn = resolve_callback(name, aliases)
            if fn is None:
                report(f"{name}: no Rust `type {name} = ...` resolving to an extern \"C\" fn")
            else:
                compare(report, name, header.callbacks[name], fn)
        elif name in header.structs:
            if name not in structs:
                report(f"{name}: no #[repr(C)] struct {name} in rust-core")
                continue
            want = [(f, norm(t)) for f, t in header.structs[name]]
            got = [(f, norm(t)) for f, t in structs[name]]
            if want != got:
                report(f"{name}: header fields {want} but Rust fields {got}")
        elif name not in header.opaque:
            report(f"{name}: used by a core function but not defined in the header")
        elif name not in aliases and name not in structs:
            report(f"{name}: no Rust type of that name in rust-core")
    src = root / "rust-tailnet/src"
    backend = rust_exports(sorted(src.rglob("*.rs")), gated_modules(src))
    for name, impl in sorted(backend.items()):
        if name not in header.functions:
            report(f"{name}: exported by rust-tailnet but not declared")
        else:
            compare(report, f"{name} (rust-tailnet)", header.functions[name], impl)
    for name in sorted(declared_backend - set(backend)):
        report(f"{name}: declared but not exported by rust-tailnet")
    return header, core, backend


def exported_symbols(path):
    """The defined ar_* / Ar* symbols of a Mach-O or ELF artifact, or None."""
    try:
        with path.open("rb") as artifact:
            elf = artifact.read(4) == b"\x7fELF"
    except OSError:
        return None
    if elf:  # a shared library: its dynamic table survives stripping
        cmd = ["nm", "-D", "--defined-only", str(path)]
    elif sys.platform == "darwin":
        # Inspect native Mach-O exports even if rustc embedded bitcode from
        # a newer LLVM than the one bundled with the runner's Xcode.
        cmd = ["xcrun", "llvm-nm", "--no-llvm-bc", "-gU", str(path)]
    else:
        cmd = ["nm", "-g", "--defined-only", str(path)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return None
    names = set()
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-2] in "TtDdBbSsRrVvWw" and parts[-2].isupper():
            name = parts[-1]
            if not elf and sys.platform == "darwin" and name.startswith("_"):
                name = name[1:]
            if re.fullmatch(r"ar_\w+|Ar[A-Z]\w*", name):
                names.add(name)
    return names


KINDS = ("core", "tailnet")


def check_library(path, kinds, header, exports, report):
    """kinds: which of KINDS the artifact is; exports: kind -> source exports."""
    found = exported_symbols(path)
    if found is None:
        report(f"{path}: cannot read its symbols")
        return
    for name in sorted(found - set(header.functions)):
        report(f"{path}: exports {name}, not declared")
    for kind in kinds:
        for name, impl in sorted(exports[kind].items()):
            if not impl[2] and name not in found:
                report(f"{path}: {kind} artifact lacks {name}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent)
    for kind in KINDS:
        parser.add_argument(f"--{kind}", type=pathlib.Path, action="append", default=[],
                            help=f"a built artifact that must carry the {kind} exports")
    args = parser.parse_args(argv)
    report = Report()
    header, core, backend = check_sources(args.root, report)
    exports = {"core": core, "tailnet": backend}
    artifacts = {}
    for kind in KINDS:
        for path in getattr(args, kind):
            artifacts.setdefault(path, []).append(kind)
    for path, kinds in artifacts.items():
        check_library(path, kinds, header, exports, report)
    for error in report.errors:
        print(f"check-abi: {error}", file=sys.stderr)
    if report.errors:
        return 1
    print(f"check-abi: {len(header.functions)} functions match"
          + (f", {len(artifacts)} artifact(s)" if artifacts else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
