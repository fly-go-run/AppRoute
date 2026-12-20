"""Tests for check-abi.py: run with (cd scripts && python3 -m unittest test_check_abi)."""
import contextlib
import importlib.util
import io
import pathlib
import shutil
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_abi", HERE / "check-abi.py")
check_abi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_abi)

HEADER = """#pragma once
#include <stdint.h>
typedef struct ArCore ArCore;
typedef int (*ArTailnetDial)(uint64_t tailnet, const char *host, uint16_t port, int udp);
typedef struct ArCoreOptions {
    uint32_t struct_size;
    const char *home;  // a comment
    ArTailnetDial tailnet_dial;
} ArCoreOptions;
// ar_core_gone(void); in a comment is not a declaration
ArCore *ar_core_start(const char *json, const ArCoreOptions *options);
void ar_core_stop(ArCore *);
int ArTsConfigure(uint64_t generation, const char *home, const char *settings);
void ArTsStop(uint64_t generation);
"""

CORE = """
pub(crate) type ArCore = Core;
type ArTailnetDial = crate::tailnet::Dial;
#[repr(C)]
pub(crate) struct ArCoreOptions {
    struct_size: u32,
    home: *const c_char,
    tailnet_dial: Option<ArTailnetDial>,
}
#[no_mangle]
unsafe extern "C" fn ar_core_start(json: *const c_char, options: *const ArCoreOptions) -> *mut ArCore {
    todo!()
}
/// Stops it.
#[no_mangle]
unsafe extern "C" fn ar_core_stop(core: *mut ArCore) {}
extern "C" fn not_exported(x: u8) {}
"""

TAILNET_RS = """
pub type Dial = extern "C" fn(u64, *const c_char, u16, i32) -> i32;
"""

BACKEND_RS = """
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ArTsConfigure(id: u64, dir: *const c_char, raw: *const c_char) -> i32 { 1 }
#[unsafe(no_mangle)]
pub extern "C" fn ArTsStop(id: u64) {}
"""

class CheckAbiTest(unittest.TestCase):
    def tree(self, changes=None):
        files = {
            "rust-core/include/approute_rust.h": HEADER,
            "rust-core/src/ffi.rs": CORE,
            "rust-core/src/tailnet.rs": TAILNET_RS,
            "rust-tailnet/src/lib.rs": BACKEND_RS,
        }
        files.update(changes or {})
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)
        return root

    def errors(self, root):
        report = check_abi.Report()
        check_abi.check_sources(root, report)
        return report.errors

    def assertFinds(self, root, fragment):
        errors = self.errors(root)
        self.assertTrue(any(fragment in e for e in errors), errors)

    def test_matching_tree_passes(self):
        self.assertEqual(self.errors(self.tree()), [])

    def test_repository_passes(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(check_abi.main(["--root", str(HERE.parent)]), 0, stderr.getvalue())

    def test_missing_declaration(self):
        header = HEADER.replace("void ar_core_stop(ArCore *);\n", "")
        self.assertFinds(self.tree({"rust-core/include/approute_rust.h": header}),
                         "ar_core_stop: exported by")

    def test_declared_but_not_exported(self):
        header = HEADER + "int ar_core_extra(const ArCore *);\n"
        self.assertFinds(self.tree({"rust-core/include/approute_rust.h": header}),
                         "ar_core_extra: declared but not exported by rust-core")

    def test_parameter_type(self):
        core = CORE.replace("core: *mut ArCore", "core: *const ArCore")
        self.assertFinds(self.tree({"rust-core/src/ffi.rs": core}), "ar_core_stop: header")

    def test_struct_field(self):
        core = CORE.replace("home: *const c_char,", "home: *const u8,")
        self.assertFinds(self.tree({"rust-core/src/ffi.rs": core}), "ArCoreOptions: header fields")

    def test_callback_signature(self):
        tailnet = TAILNET_RS.replace("u16, i32)", "u32, i32)")
        self.assertFinds(self.tree({"rust-core/src/tailnet.rs": tailnet}), "ArTailnetDial: header")

    def test_backend_export(self):
        rs = BACKEND_RS + "#[unsafe(no_mangle)]\npub extern \"C\" fn ArTsExtra() {}\n"
        self.assertFinds(self.tree({"rust-tailnet/src/lib.rs": rs}),
                         "ArTsExtra: exported by rust-tailnet but not declared")
        rs = BACKEND_RS.replace("pub extern \"C\" fn ArTsStop(id: u64)", "pub extern \"C\" fn ArTsStop(id: u32)")
        self.assertFinds(self.tree({"rust-tailnet/src/lib.rs": rs}), "ArTsStop (rust-tailnet): header")
        rs = BACKEND_RS.replace("#[unsafe(no_mangle)]\npub extern \"C\" fn ArTsStop(id: u64) {}\n", "")
        self.assertFinds(self.tree({"rust-tailnet/src/lib.rs": rs}),
                         "ArTsStop: declared but not exported by rust-tailnet")
    def test_target_gated_module_is_conditional(self):
        header = HEADER + "void ArMacClearLines(void);\n"
        lib = "#[cfg(target_os = \"macos\")]\nmod line;\n" + BACKEND_RS
        line = "#[unsafe(no_mangle)]\npub extern \"C\" fn ArMacClearLines() {}\n"
        root = self.tree({"rust-core/include/approute_rust.h": header,
                          "rust-tailnet/src/lib.rs": lib, "rust-tailnet/src/line.rs": line})
        report = check_abi.Report()
        _, _, backend = check_abi.check_sources(root, report)
        self.assertEqual(report.errors, [])
        self.assertTrue(backend["ArMacClearLines"][2])
        self.assertFalse(backend["ArTsStop"][2])

    def artifact_errors(self, path, kinds):
        root = self.tree()
        report = check_abi.Report()
        header, core, backend = check_abi.check_sources(root, report)
        check_abi.check_library(path, kinds, header, {"core": core, "tailnet": backend}, report)
        return report.errors

    def test_artifact_without_symbols_fails(self):
        cc = shutil.which("cc")
        if not cc:
            self.skipTest("needs a C compiler")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        src = pathlib.Path(tmp.name) / "empty.c"
        src.write_text("int unrelated(void) { return 0; }\n")
        obj = src.with_suffix(".o")
        subprocess.run([cc, "-c", str(src), "-o", str(obj)], check=True)
        errors = self.artifact_errors(obj, ["core"])
        self.assertIn(f"{obj}: core artifact lacks ar_core_start", errors)
        self.assertIn(f"{obj}: core artifact lacks ar_core_stop", errors)
        errors = self.artifact_errors(obj, ["tailnet"])
        self.assertIn(f"{obj}: tailnet artifact lacks ArTsConfigure", errors)

    def test_unreadable_artifact_fails(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = pathlib.Path(tmp.name) / "not-a-library"
        path.write_text("text")
        self.assertEqual(self.artifact_errors(path, ["core"]), [f"{path}: cannot read its symbols"])


if __name__ == "__main__":
    unittest.main()
