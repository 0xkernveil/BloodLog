"""Independent Compact Thrift and page checks for BloodLog's flat Parquet dialect."""
import zlib


def require(ok):
    if not ok:
        raise ValueError("invalid Parquet structure")


class Compact:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0

    def take(self, n):
        end = self.pos + n
        require(end <= len(self.data))
        result = self.data[self.pos:end]
        self.pos = end
        return result

    def byte(self):
        return self.take(1)[0]

    def unsigned(self):
        result = 0
        for shift in range(0, 64, 7):
            byte = self.byte()
            result |= (byte & 127) << shift
            if byte < 128:
                require(result < 1 << 64)
                return result
        raise ValueError("varint overflow")

    def read(self, kind=12, depth=0):
        require(depth < 32)
        if kind in (1, 2):
            return kind == 1
        if kind == 3:
            return self.byte()
        if kind in (4, 5, 6):
            n = self.unsigned()
            return (n >> 1) ^ -(n & 1)
        if kind == 8:
            return bytes(self.take(self.unsigned()))
        if kind == 9:
            header = self.byte()
            count = header >> 4
            if count == 15:
                count = self.unsigned()
            require(count <= len(self.data) - self.pos)
            return [self.read(header & 15, depth + 1) for _ in range(count)]
        require(kind == 12)
        fields = {}
        key = 0
        while header := self.byte():
            delta = header >> 4
            key = key + delta if delta else self.read(4, depth + 1)
            require(key > 0 and key not in fields)
            fields[key] = self.read(header & 15, depth + 1)
        return fields


def validate(data):
    require(data[:4] == data[-4:] == b"PAR1")
    end = len(data) - 8 - int.from_bytes(data[-8:-4], "little")
    require(4 < end < len(data) - 8)
    footer = Compact(data[end:-8])
    meta = footer.read()
    require(footer.pos == len(footer.data) and meta[1] == 1)
    root, *schema = meta[2]
    require(root[5] == len(schema) > 0)
    names = [field[4].decode() for field in schema]
    require(names == sorted(set(names)) and all(names))
    offset = 4
    rows = []
    for group in meta[4]:
        start = offset
        require(group[5] == start and group[3] > 0 and len(group[1]) == len(schema))
        rows.append(group[3])
        for field, chunk in zip(schema, group[1]):
            col = chunk[3]
            require(1 not in chunk and chunk[2] == 0 and col[9] == offset)
            require(field[3] == 1 and col[1] == field[1] and col[3] == [field[4]])
            require(col[4] == 0 and col[5] == group[3] and col[6] == col[7] > 0)
            require(0 in col[2] and 11 not in col and offset + col[7] <= end)
            pages = Compact(data[offset:offset + col[7]])
            count = 0
            while pages.pos < col[7]:
                page = pages.read()
                require(page[1] == 0 and page[2] == page[3] > 0)
                require(page[5][1] > 0 and page[5][2] == 0 and page[5][3] == 3)
                require(zlib.crc32(pages.take(page[3])) == page[4] & 0xffffffff)
                count += page[5][1]
            require(count == group[3])
            offset += col[7]
        require(offset - start == group[2] == group[6])
    require(offset == end and sum(rows) == meta[3])
    return names, rows
