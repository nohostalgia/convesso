"""Tests of scripts/stack.py's reading of a C library's call graph (`.ci`).

    python scripts/test_stack.py

Each test gives a call graph as GCC writes it, and a binary of a few
functions, and checks the deepest chain or the failure the measurement gives.
"""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import stack  # noqa: E402


def node(name, frame=None, kind="static"):
    if frame is None:
        return f'node: {{ title: "{name}" label: "__builtin_{name}\\n<built-in>" shape : ellipse }}'
    return (f'node: {{ title: "csrc/lib.c:{name}" '
            f'label: "{name}\\ncsrc/lib.c:1:1\\n{frame} bytes ({kind})" }}')


def edge(caller, callee, external=False):
    target = callee if external else f"csrc/lib.c:{callee}"
    return f'edge: {{ sourcename: "csrc/lib.c:{caller}" targetname: "{target}" }}'


class Binary:
    """A linked binary's functions: their addresses, frames (Rust's alone)
    and the calls its disassembly shows."""

    def __init__(self, functions, calls, frames):
        self.address = {name: 0x100 * (i + 1) for i, name in enumerate(functions)}
        self.frames = {self.address[name]: size for name, size in frames.items()}
        self.names = {address: name for name, address in self.address.items()}
        self.calls = {address: set() for address in self.names}
        for caller, callees in calls.items():
            self.calls[self.address[caller]] = {self.address[c] for c in callees}
        self.indirect = {}

    def name(self, address):
        return self.names[address]


def measure(ci_lines, functions, calls, frames, root="main"):
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "lib.ci"
        path.write_text('graph: { title: "csrc/lib.c"\n' + "\n".join(ci_lines) + "\n}\n",
                        encoding="utf-8")
        graph = stack.CallGraph([path])
    binary = Binary(functions, calls, frames)
    m = stack.Measure(binary, binary, stack.Classes([]), graph)
    depth, chain = m.deepest(binary.address[root])
    return depth, [binary.name(f) for f in chain], m.errors


class CallGraphTests(unittest.TestCase):
    FUNCTIONS = ["main", "wrapper", "convesso_mlkem_dec", "mlk_permute.constprop.0", "memset"]
    CALLS = {"main": ["wrapper"], "wrapper": ["convesso_mlkem_dec"]}
    FRAMES = {"main": 100, "wrapper": 40, "memset": 8}

    def test_the_c_chain_counts_under_the_wrappers_call(self):
        depth, chain, errors = measure(
            [node("convesso_mlkem_dec", 32), node("mlk_permute.constprop.0", 256), node("memset"),
             edge("convesso_mlkem_dec", "mlk_permute.constprop.0"),
             edge("mlk_permute.constprop.0", "memset", external=True)],
            self.FUNCTIONS, self.CALLS, self.FRAMES)
        self.assertEqual(errors, [])
        self.assertEqual(depth, 100 + 40 + 32 + 256 + 8)
        self.assertEqual(chain, ["main", "wrapper", "convesso_mlkem_dec",
                                 "mlk_permute.constprop.0", "memset"])

    def test_a_call_the_binary_does_not_resolve_fails(self):
        _, _, errors = measure(
            [node("convesso_mlkem_dec", 32), node("mlk_permute.constprop.0", 256),
             node("randombytes"),
             edge("convesso_mlkem_dec", "mlk_permute.constprop.0"),
             edge("mlk_permute.constprop.0", "randombytes", external=True)],
            self.FUNCTIONS, self.CALLS, self.FRAMES)
        self.assertEqual(errors, ["mlk_permute.constprop.0: an unresolved call to randombytes"])

    def test_a_call_through_a_pointer_fails(self):
        _, _, errors = measure(
            [node("convesso_mlkem_dec", 32), node(stack.CI_INDIRECT),
             edge("convesso_mlkem_dec", stack.CI_INDIRECT, external=True)],
            self.FUNCTIONS, self.CALLS, self.FRAMES)
        self.assertEqual(errors, [
            "convesso_mlkem_dec: a call through a pointer, unresolved in the C call graph"])

    def test_a_frame_of_unbounded_size_fails(self):
        _, _, errors = measure(
            [node("convesso_mlkem_dec", 32, kind="dynamic")],
            self.FUNCTIONS, self.CALLS, self.FRAMES)
        self.assertEqual(len(errors), 1)
        self.assertIn("convesso_mlkem_dec has a frame of unbounded size", errors[0])

    def test_a_bounded_dynamic_frame_counts(self):
        depth, _, errors = measure(
            [node("convesso_mlkem_dec", 48, kind="dynamic,bounded")],
            self.FUNCTIONS, self.CALLS, self.FRAMES)
        self.assertEqual(errors, [])
        self.assertEqual(depth, 100 + 40 + 48)

    def test_a_library_function_missing_from_the_graph_fails(self):
        _, _, errors = measure([], self.FUNCTIONS, self.CALLS, self.FRAMES)
        self.assertEqual(errors, ["convesso_mlkem_dec: a C function missing from the call graph (.ci)"])


if __name__ == "__main__":
    unittest.main()
