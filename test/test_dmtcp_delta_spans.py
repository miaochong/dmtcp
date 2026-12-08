"""Check delta span encoding, parent chains, and older image compatibility."""
import io
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "util"))
import dmtcp_expand_delta as fmt


def header(pages, properties):
    data = bytearray(fmt.AREA_SIZE)
    start = 0x100000
    size = pages * fmt.AREA_SIZE
    fmt.AREA_FIELDS.pack_into(data, 0, start, start + size, size, 0, 3,
                              fmt.MAP_PRIVATE | fmt.MAP_ANONYMOUS, 0, 0, 0, 0, properties)
    return data


class DeltaSpans(unittest.TestCase):
    def setUp(self):
        self.offset = 2 * fmt.HEADER_SIZE + fmt.AREA_SIZE
        self.first = b"a" * fmt.AREA_SIZE
        self.second = b"b" * fmt.AREA_SIZE
        self.literal = b"c" * fmt.AREA_SIZE
        self.base = bytes(self.offset) + self.first + self.second
        self.marker = bytearray(fmt.AREA_SIZE)
        fmt.U64.pack_into(self.marker, 16, fmt.AREA_END)

    def expanded(self, records, magic=fmt.DELTA_V2):
        result = io.BytesIO()
        fmt.expand_areas(io.BytesIO(records + self.marker), io.BytesIO(self.base),
                         len(self.base), result, magic)
        return result.getvalue()

    def test_mixed_spans_across_batches(self):
        table = (fmt.U64.pack(2) + fmt.SPAN.pack(fmt.AREA_SIZE, self.offset)
                 + fmt.SPAN.pack(fmt.AREA_SIZE, fmt.AREA_END) + self.literal
                 + fmt.U64.pack(1) + fmt.SPAN.pack(fmt.AREA_SIZE, self.offset + fmt.AREA_SIZE))
        result = self.expanded(header(3, fmt.ANON_CHILD | fmt.SPAN_TABLE) + table)
        self.assertEqual(result, header(3, fmt.ANON_CHILD) + self.first + self.literal
                         + self.second + self.marker)

    def test_old_reference(self):
        records = header(1, fmt.ANON_CHILD | fmt.BASE_REFERENCE) + fmt.U64.pack(self.offset)
        self.assertEqual(self.expanded(records, fmt.DELTA_V1),
                         header(1, fmt.ANON_CHILD) + self.first + self.marker)

    def test_invalid_table(self):
        for table in (fmt.U64.pack(0), fmt.U64.pack(65),
                      fmt.U64.pack(1) + fmt.SPAN.pack(2 * fmt.AREA_SIZE, fmt.AREA_END),
                      fmt.U64.pack(1) + fmt.SPAN.pack(fmt.AREA_SIZE, len(self.base))):
            with self.subTest(table=table), self.assertRaises(fmt.ImageError):
                self.expanded(header(1, fmt.ANON_CHILD | fmt.SPAN_TABLE) + table)


class DeltaChain(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.native, self.d1, self.d2, self.output = (
            self.root / name for name in ("v0", "v1", "v2", "expanded"))
        self.headers = []
        for i in range(3):
            h = bytearray(fmt.HEADER_SIZE)
            h[:len(fmt.NATIVE_SIGNATURE)] = fmt.NATIVE_SIGNATURE
            fmt.U32.pack_into(h, fmt.ELF_TYPE_OFFSET, fmt.ELF_64)
            h[-1] = i
            self.headers.append(bytes(h))
        self.marker = bytearray(fmt.AREA_SIZE)
        fmt.U64.pack_into(self.marker, 16, fmt.AREA_END)
        self.offset = 3 * fmt.AREA_SIZE
        self.a, self.b, self.c = (bytes([x]) * fmt.AREA_SIZE for x in (1, 2, 3))
        self.native.write_bytes(self.headers[0] * 2 + header(2, fmt.ANON_CHILD)
                                + self.a + self.a + self.marker)
        self.delta(self.d1, self.native, 1, [(None, self.b), (self.offset, None)])
        self.delta(self.d2, self.d1, 2, [(self.offset, None), (None, self.c)])

    def delta(self, path, parent, index, spans):
        parent_bytes = bytes(parent)
        table = b"".join(fmt.SPAN.pack(fmt.AREA_SIZE, fmt.AREA_END if off is None else off)
                         for off, _ in spans)
        payload = b"".join(lit for _, lit in spans if lit)
        path.write_bytes(fmt.DELTA_V3 + fmt.U32.pack(len(parent_bytes)) + parent_bytes
                         + self.headers[index - 1] + self.headers[index] * 2
                         + header(2, fmt.ANON_CHILD | fmt.SPAN_TABLE)
                         + fmt.U64.pack(len(spans)) + table + payload + self.marker)

    def test_immediate_parent_and_override(self):
        fmt.expand(self.d2, self.output, None)
        expected = self.headers[2] * 2 + header(2, fmt.ANON_CHILD) + self.b + self.c + self.marker
        self.assertEqual(self.output.read_bytes(), expected)
        with self.assertRaises(FileExistsError):
            fmt.expand(self.d2, self.output, None)
        parent = self.root / "expanded-v1"
        fmt.expand(self.d1, parent, None)
        self.d1.unlink()
        fmt.expand(self.d2, self.root / "override", parent)
        self.assertEqual((self.root / "override").read_bytes(), expected)

    def test_missing_wrong_or_corrupt_parent(self):
        with self.assertRaisesRegex(fmt.ImageError, "recorded header"):
            fmt.expand(self.d2, self.output, self.native)
        self.d1.write_bytes(self.d1.read_bytes()[:-1])
        with self.assertRaises(fmt.ImageError):
            fmt.expand(self.d2, self.output, None)
        self.d1.unlink()
        with self.assertRaises(FileNotFoundError):
            fmt.expand(self.d2, self.output, None)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".dmtcp-*")))

    def test_cycle(self):
        self.delta(self.d1, self.d2, 1, [(None, self.a), (None, self.a)])
        with self.assertRaisesRegex(fmt.ImageError, "cycle"):
            fmt.expand(self.d2, self.output, None)


if __name__ == "__main__":
    unittest.main()
