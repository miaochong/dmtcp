"""Check the DL2 on-disk layout and its DL1 reader compatibility."""
import io
from pathlib import Path
import sys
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


if __name__ == "__main__":
    unittest.main()
