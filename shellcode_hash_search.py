# Search for known shellcode hash values and annotate matches.
# @author Codex
# @category Search
# @menupath Tools.Search.Shellcode Hash Search
#
# PyGhidra compatible version.

import ctypes
import logging
import os
import re
import sqlite3
import struct

from jpype import JArray, JByte
from ghidra.program.model.listing import BookmarkType, CodeUnit
from ghidra.program.model.address import AddressSet
from ghidra.program.model.data import (
    DataTypeConflictHandler,
    DWordDataType,
    QWordDataType,
    StructureDataType,
)
from ghidra.program.model.lang import OperandType
from ghidra.program.model.mem import MemoryAccessException
from ghidra.program.flatapi import FlatProgramAPI
try:
    from ghidra.features.base.values import GhidraValuesMap
except Exception:
    GhidraValuesMap = None

flatapi = FlatProgramAPI(currentProgram)


logger = logging.getLogger("shellcode_hash")
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")


SQL_LOOKUP_HASH_VALUES = """
select
    h.hash_type,
    h.hash_val,
    h.symbol_name,
    l.lib_name,
    t.hash_name,
    t.hash_size
from
    symbol_hashes h,
    source_libs l,
    hash_types t
where
    h.hash_val in ({}) and
    h.lib_key=l.lib_key and
    h.hash_type=t.hash_type
order by h.rowid;
"""

SQL_GET_ALL_HASH_TYPES = """
select
    hash_type,
    hash_size,
    hash_name,
    hash_code
from hash_types;
"""

SQL_ADJUST_CACHE_SIZE = "PRAGMA cache_size=200000;"

# For short selections, indexed lookups cost less than loading the database's hash values.
DWORD_PREFILTER_MIN_BYTES = 512 * 1024
LOOKUP_BATCH_SIZE = 512
BOOKMARK_CATEGORY = "Shellcode Hash Search"


class SymbolHash(object):
    def __init__(self, hash_val, symbol_name, lib_name, hash_name, hash_size):
        self.hash_val = hash_val
        # Earlier database builders stored PE export names as SQLite BLOBs.
        if isinstance(symbol_name, bytes):
            symbol_name = symbol_name.decode("latin-1")
        self.symbol_name = symbol_name
        self.lib_name = lib_name
        self.hash_name = hash_name
        self.hash_size = hash_size

    def __str__(self):
        return "%s:0x%0*x %s!%s" % (
            self.hash_name,
            (self.hash_size + 3) // 4,
            self.hash_val & ((1 << self.hash_size) - 1),
            self.lib_name,
            self.symbol_name,
        )


class HashType(object):
    def __init__(self, hash_type, hash_size, hash_name, hash_code):
        self.hash_type = hash_type
        self.hash_size = hash_size
        self.hash_name = hash_name
        self.hash_code = hash_code


class HashHit(object):
    def __init__(self, addr_offset, sym_hash):
        self.addr_offset = addr_offset
        self.sym_hash = sym_hash


class DbStore(object):
    def __init__(self, db_path):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        try:
            self.conn.execute(SQL_ADJUST_CACHE_SIZE)
        except sqlite3.Error:
            self.close()
            raise

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def lookup_symbols(self, values, type_order):
        distinct = list(set(values))
        grouped = {}
        for start in range(0, len(distinct), LOOKUP_BATCH_SIZE):
            batch = distinct[start:start + LOOKUP_BATCH_SIZE]
            placeholders = ",".join(["?"] * len(batch))
            query = SQL_LOOKUP_HASH_VALUES.format(placeholders)
            for row in self.conn.execute(query, batch):
                if row[0] in type_order:
                    grouped.setdefault(row[1], []).append(row)
        # The first match at each address determines its structure field name.
        matches = {}
        for value, rows in grouped.items():
            rows.sort(key=lambda row: type_order[row[0]])
            matches[value] = [SymbolHash(*row[1:]) for row in rows]
        return matches

    def dword_hash_values(self, seed, progress):
        # XOR with a DWORD only changes the low 32 bits of the signed SQLite integer.
        low = seed & ~0xffffffff
        cursor = self.conn.execute(
            "SELECT DISTINCT hash_val FROM symbol_hashes WHERE hash_val BETWEEN ? AND ?",
            (low, low + 0xffffffff),
        )
        values = set()
        while rows := cursor.fetchmany(8192):
            if progress is not None:
                progress.checkCancelled()
            values.update(value for value, in rows)
        return values

    def get_all_hash_types(self):
        ret_arr = []
        cur = self.conn.execute(SQL_GET_ALL_HASH_TYPES)
        for row in cur:
            ret_arr.append(HashType(*row))
        return ret_arr


class SearchParams(object):
    def __init__(self):
        self.search_dword_array = False
        self.search_push_args = False
        self.create_struct = False
        self.use_xor_seed = False
        self.xor_seed = 0
        self.hash_types = []
        self.address_set = None





def append_symbol_comments(addr, symbols):
    listing = currentProgram.getListing()
    cu = listing.getCodeUnitAt(addr)
    if cu is None:
        return
    existing = cu.getComment(CodeUnit.EOL_COMMENT) or ""
    updated = existing
    for sym in symbols:
        comment = "%s!%s" % (sym.lib_name, sym.symbol_name)
        if comment not in updated:
            updated = updated + "\n" + comment if updated else comment
    if updated != existing:
        cu.setComment(CodeUnit.EOL_COMMENT, updated)


def get_script_dir():
    try:
        return str(getSourceFile().getParentFile().getAbsolutePath())
    except (NameError, AttributeError):
        if "__file__" in globals():
            return os.path.dirname(os.path.abspath(__file__))
        return os.getcwd()


def get_default_db_path():
    return os.path.join(get_script_dir(), "sc_hashes.db")





def get_address_set():
    if currentSelection is not None and not currentSelection.isEmpty():
        return currentSelection
    if currentAddress is not None:
        block = currentProgram.getMemory().getBlock(currentAddress)
        if block is not None:
            return AddressSet(block.getStart(), block.getEnd())
    return currentProgram.getMemory().getAllInitializedAddressSet()


def parse_script_args(params):
    args = []
    try:
        args = getScriptArgs()
    except Exception:
        return False
    if not args:
        return False

    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg == "--push":
            params.search_push_args = True
        elif arg == "--no-push":
            params.search_push_args = False
        elif arg == "--dword":
            params.search_dword_array = True
        elif arg == "--no-dword":
            params.search_dword_array = False
        elif arg == "--struct":
            params.create_struct = True
        elif arg == "--no-struct":
            params.create_struct = False
        elif arg.startswith("--xor="):
            params.use_xor_seed = True
            params.xor_seed = int(arg.split("=", 1)[1], 0)
        elif arg == "--xor" and idx + 1 < len(args):
            params.use_xor_seed = True
            params.xor_seed = int(args[idx + 1], 0)
            idx += 1
        idx += 1
    return True


def prompt_for_params(params):
    if GhidraValuesMap is None:
        raise RuntimeError("GhidraValuesMap is unavailable in this Ghidra environment.")

    values = GhidraValuesMap()
    key_push = "Search immediate hash operands"
    key_dword = "Search dword arrays of hashes"
    key_struct = "Create struct for consecutive hash hits"
    key_xor_use = "XOR seed hash values before lookup"
    key_xor_seed = "XOR seed (e.g. 0x1234)"
    values.defineBoolean(key_push, True)
    values.defineBoolean(key_dword, True)
    values.defineBoolean(key_struct, False)
    values.defineBoolean(key_xor_use, False)
    values.defineString(key_xor_seed, "0x0")
    result = askValues("Shellcode Hash Search", "Search options", values)
    if result is None:
        return False

    params.search_push_args = result.getBoolean(key_push)
    params.search_dword_array = result.getBoolean(key_dword)
    params.create_struct = result.getBoolean(key_struct)
    params.use_xor_seed = result.getBoolean(key_xor_use)
    if not params.search_push_args and not params.search_dword_array:
        raise RuntimeError("No search types selected.")
    if params.use_xor_seed:
        seed_text = result.getString(key_xor_seed) or "0x0"
        params.xor_seed = int(seed_text.strip(), 0)
    return True


class ShellcodeHashSearcher(object):
    def __init__(self, dbstore, params):
        self.dbstore = dbstore
        self.params = params
        self.hits = []
        self.hit_set = set()
        self.reported_matches = set()
        self.bookmarks = currentProgram.getBookmarkManager()
        self.ptr_size = currentProgram.getDefaultPointerSize() or 4
        self.seed = ctypes.c_int64(params.xor_seed).value if params.use_xor_seed else 0

    def add_hit(self, addr, sym):
        offset = int(addr.getOffset())
        if offset in self.hit_set:
            return
        self.hits.append(HashHit(offset, sym))
        self.hit_set.add(offset)

    def bookmark_matches(self, addr, descriptions):
        bookmark = self.bookmarks.getBookmark(addr, BookmarkType.ANALYSIS, BOOKMARK_CATEGORY)
        previous = str(bookmark.getComment() or "") if bookmark is not None else ""
        existing = set(previous.splitlines())
        additions = [line for line in dict.fromkeys(descriptions) if line not in existing]
        if additions:
            parts = [previous] if previous else []
            self.bookmarks.setBookmark(
                addr, BookmarkType.ANALYSIS, BOOKMARK_CATEGORY, "\n".join(parts + additions)
            )

    def record_candidates(self, candidates, type_order, to_address):
        matches = self.dbstore.lookup_symbols((value for _, value in candidates), type_order)
        if not matches:
            return
        progress = monitor
        for i, (location, value) in enumerate(candidates):
            if i % LOOKUP_BATCH_SIZE == 0 and progress is not None:
                progress.checkCancelled()
            symbols = matches.get(value)
            if not symbols:
                continue
            addr = to_address(location)
            new_symbols = []
            for sym in symbols:
                key = (addr, sym.hash_name, sym.hash_val, sym.lib_name, sym.symbol_name)
                if key not in self.reported_matches:
                    self.reported_matches.add(key)
                    new_symbols.append(sym)
            if not new_symbols:
                continue
            self.add_hit(addr, new_symbols[0])
            descriptions = [str(sym) for sym in new_symbols]
            println("\n".join("%s - %s" % (addr, line) for line in descriptions))
            self.bookmark_matches(addr, descriptions)
            append_symbol_comments(addr, new_symbols)

    def look_for_op_args(self, address_set):
        listing = currentProgram.getListing()
        type_order = {h.hash_type: i for i, h in enumerate(self.params.hash_types)}
        seed = self.seed
        progress = monitor
        candidates = []

        def instruction_address(inst):
            return inst.getAddress()

        for inst in listing.getInstructions(address_set, True):
            if progress is not None:
                progress.checkCancelled()
            for i in range(inst.getNumOperands()):
                op_type = inst.getOperandType(i)
                if not OperandType.isScalar(op_type):
                    continue
                scalar = inst.getScalar(i)
                if scalar is None:
                    continue
                candidates.append((inst, scalar.getUnsignedValue() ^ seed))
            if len(candidates) >= LOOKUP_BATCH_SIZE:
                self.record_candidates(candidates, type_order, instruction_address)
                candidates.clear()
        if candidates:
            self.record_candidates(candidates, type_order, instruction_address)

    def look_for_dword_array(self, address_set):
        memory = currentProgram.getMemory()
        type_order = {
            h.hash_type: i for i, h in enumerate(self.params.hash_types)
            if h.hash_size == 32
        }
        if not type_order:
            logger.info("No 32-bit hash types available for dword search.")
            return
        progress = monitor
        seed = self.seed
        known = None
        if address_set.getNumAddresses() >= DWORD_PREFILTER_MIN_BYTES:
            known = self.dbstore.dword_hash_values(seed, progress)
            if not known:
                return
        unpack_dword = struct.Struct("<I").unpack_from
        chunk_size = 64 * 1024
        for addr_range in address_set.getAddressRanges():
            if progress is not None:
                progress.checkCancelled()
            start = addr_range.getMinAddress()
            end = addr_range.getMaxAddress()
            length = int(end.subtract(start)) + 1
            offset = 0
            tail = b""
            while offset < length:
                if progress is not None:
                    progress.checkCancelled()
                read_len = min(chunk_size, length - offset)
                buf = JArray(JByte)(read_len)
                try:
                    count = memory.getBytes(start.add(offset), buf)
                except MemoryAccessException:
                    break
                if count == 0:
                    break
                data = tail + memoryview(buf)[:count].tobytes()
                base_offset = offset - len(tail)
                candidates = []
                for i in range(0, len(data) - 3):
                    val = unpack_dword(data, i)[0] ^ seed
                    if known is None or val in known:
                        candidates.append((i, val))
                if candidates:
                    self.record_candidates(candidates, type_order, lambda i: start.add(base_offset + i))
                tail = data[-3:] if len(data) >= 3 else data
                offset += count

    def run(self):
        address_set = self.params.address_set
        try:
            if self.params.search_push_args:
                logger.info("Searching for immediate hash operands...")
                self.look_for_op_args(address_set)
            if self.params.search_dword_array:
                logger.info("Searching for dword hash arrays...")
                self.look_for_dword_array(address_set)
            if self.params.create_struct:
                self.post_process_hits()
        finally:
            self.dbstore.close()
        logger.info("Done.")

    def post_process_hits(self):
        if not self.hits:
            return
        hits_sorted = sorted(self.hits, key=lambda h: h.addr_offset)
        count = 0
        start = 0
        while start < (len(hits_sorted) - 1):
            prev = start
            curr = start + 1
            while (
                curr < len(hits_sorted)
                and hits_sorted[curr].addr_offset
                == hits_sorted[prev].addr_offset + self.ptr_size
            ):
                curr, prev = (curr + 1, curr)
            if start != prev:
                self.make_struct_from_hits(count, hits_sorted[start:curr])
                count += 1
            start = curr

    def make_struct_from_hits(self, count, hit_range):
        struct_name = "sc%d" % count
        field_dt = DWordDataType.dataType
        if self.ptr_size == 8:
            field_dt = QWordDataType.dataType
        struct = StructureDataType(struct_name, 0)
        used_names = set()
        for idx, hit in enumerate(hit_range):
            base_name = hit.sym_hash.symbol_name
            field_name = self.sanitize_field_name(base_name, idx, used_names)
            struct.add(field_dt, self.ptr_size, field_name, None)
            used_names.add(field_name)

        dtm = currentProgram.getDataTypeManager()
        struct = dtm.addDataType(struct, DataTypeConflictHandler.DEFAULT_HANDLER)
        start_addr = flatapi.toAddr(hit_range[0].addr_offset)
        length = struct.getLength()
        if length <= 0:
            logger.warning("Struct %s has zero length; skipping", struct_name)
            return
        end_addr = start_addr.add(length - 1)
        listing = currentProgram.getListing()
        try:
            listing.clearCodeUnits(start_addr, end_addr, False)
        except Exception as err:
            logger.debug(
                "Failed to clear code units for %s at 0x%08x - %s",
                struct_name,
                int(start_addr.getOffset()),
                err,
            )
        try:
            listing.createData(start_addr, struct)
        except Exception as err:
            logger.warning(
                "Failed to apply struct %s at 0x%08x - %s",
                struct_name,
                int(start_addr.getOffset()),
                err,
            )

    def sanitize_field_name(self, name, idx, used_names):
        clean = re.sub(r"[^0-9A-Za-z_]", "_", name)
        if not clean or clean[0].isdigit():
            clean = "field_%d" % idx
        candidate = clean
        suffix = 1
        while candidate in used_names:
            candidate = "%s_%d" % (clean, suffix)
            suffix += 1
        return candidate


def main():
    if currentProgram is None:
        raise RuntimeError("No active program found.")

    params = SearchParams()
    parsed = parse_script_args(params)
    if not parsed:
        if not prompt_for_params(params):
            return

    params.address_set = get_address_set()
    db_path = get_default_db_path()
    if not os.path.isfile(db_path):
        db_file = askFile("Select shellcode hash database", "Open")
        if db_file is None:
            logger.info("No database selected.")
            return
        db_path = str(db_file.getAbsolutePath())

    print("Opening hash database: {}".format(db_path))
    dbstore = DbStore(db_path)
    params.hash_types = dbstore.get_all_hash_types()
    logger.info("Loaded %d hash types.", len(params.hash_types))

    searcher = ShellcodeHashSearcher(dbstore, params)
    searcher.run()


if __name__ == "__main__":
    main()
