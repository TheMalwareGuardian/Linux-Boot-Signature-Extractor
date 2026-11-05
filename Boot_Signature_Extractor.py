#!/usr/bin/env python3
# ============================================================================
#  Boot Signature Extractor
#  TheMalwareGuardian - Research companion for the Antarctic Linux UEFI bootkit
# ============================================================================
#
#  WHY
#  ---
#  The Antarctic bootkit locates functions inside grubx64.efi / vmlinuz / vmlinux by byte signatures, and derives each function's entry point with a backward scan (endbr64 for GRUB/stub, push rbp for the kernel). Every GRUB or kernel update recompiles those binaries and shifts every offset, so the signatures must be re-derived for each build. Doing that by hand in IDA after every `linux-image` bump is slow and error-prone. This tool automates it: point it at the booted machine and it collects the three binaries, relocates each target function, and emits an up-to-date signature + the exact entry address the bootkit will land on.
#
#  HOW A FUNCTION IS LOCATED  (anchor pipeline, best first; falls through)
#  ----------------------------------------------------------------------
#    1. symbol      - GRUB embeds a {name -> address} symbol table (needed to resolve module symbols). For an EXPORTED function this gives the entry address by name, exactly, independent of version and with no byte pattern. Only valid when the symbol really is exported (e.g. grub_efi_start_image).
#    2. string      - find a reference string that lives INSIDE the target function, then find the instruction that references it:
#                       - rip-relative lea/mov        (string-xref)
#                       - absolute immediate address  (string-absref: movabs reg,imm64 in EFI PEs; mov reg,imm32 sign-extended in the -mcmodel=kernel vmlinux)
#                       - a data pointer slot holding the string VA (indirect)
#                     The string MUST be inside the target function - a string that only lives in a neighbouring helper anchors the wrong function.
#    3. call_graph  - reach a string-less function through a string-locatable caller plus a sibling error-check, picking the call site by call-graph logic (no byte pattern). Used for the ZSTD decompressor, which carries no string of its own.
#    4. seed_bytes  - a body byte pattern, wildcards allowed ('??' or 'CC' match any byte) so a volatile call displacement can be masked while the stable opcodes still pin the function. LAST-RESORT fallback only: it runs solely when every logic/string anchor above fails, and the log/JSON records 'via seed-bytes' so a fragile match is obvious when testing new versions.
#
#  Once anchored anywhere inside the function, the entry point is found exactly as the bootkit does it: a backward byte scan (<= 0x2000 bytes) for the prologue marker of that binary (endbr64 / push rbp).
#
#  CURRENT TARGETS  (see DEFAULT_CONFIG for the authoritative definition)
#  ---------------------------------------------------------------------
#    grubx64.efi   grub_efi_start_image   symbol -> seed        (endbr64)
#                  grub_verifiers_open    string -> seed        (endbr64)
#    vmlinuz       zstd_decompress_dctx   call_graph -> seed    (endbr64)
#                  __unzstd               string -> seed        (endbr64)
#    vmlinux       module_sig_check       string -> seed        (push rbp)
#
#  OUTPUT
#  ------
#    <analysis_dir>/signatures.json             machine-readable report
#    <analysis_dir>/UtilsSignatures.generated.h ready-to-paste C arrays
#  Each entry records: how the function was located, the function entry address (hook/patch target), whether the signature is unique (measured exactly as the bootkit's FindPattern searches it, 0xCC = wildcard), and the concrete bytes. Signatures are concrete and version-specific (re-derived each build); any volatile call/rip displacement is reported but kept concrete, not wildcarded.
#
#  USAGE
#  -----
#    sudo python3 Boot_Signature_Extractor.py                 # collect + analyse
#    python3 Boot_Signature_Extractor.py --no-collect         # reuse dumped files
#    python3 Boot_Signature_Extractor.py --file vmlinux=./vmlinux
#    python3 Boot_Signature_Extractor.py --config my.json     # custom targets
#    python3 Boot_Signature_Extractor.py --write-config my.json
#  Flags: --kver <ver>  --debug
#
#  ENGINE: objdump (binutils) only. No pip dependencies. Pure-Python ELF/PE/raw parsing. Run under sudo collects the ESP/boot files; output is handed back to the invoking user with open permissions.
# ============================================================================

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

# ============================================================================
#  CONFIG  -  edit this block (or pass --config file.json)
#
#  Per function:
#    name         : symbol name (used for the C array name and the report)
#    description  : what the function does / why it is a hook or patch target
#    strings      : reference strings that appear inside the function body. The first one that is found and cross-referenced wins.
#    seed_bytes   : OPTIONAL fallback. A hex byte pattern known to sit inside the function, used when no string is available. Spaces ok.
#    prologue     : OPTIONAL. "auto" (default) walks back to the real prologue. "xref" anchors the signature at the xref site instead of the prologue (use when the match already sits at the entry, or the body is what you hook).
#    sig_bytes    : target signature length in bytes (grows if not unique).
# ============================================================================

DEFAULT_CONFIG = {
	"analysis_dir": "ABR_Signature_Analysis",
	"sig_bytes": 24,            # default signature length, grown until unique
	"sig_bytes_max": 96,        # hard cap when growing for uniqueness
	"targets": {

		# grubx64.efi : PE32+ EFI application
		"grubx64": {
			"format": "pe",
			"prologue_mode": "endbr64",   # matches Boot_UtilsAddress_FindStartAddressLinux
			"collect": {
				# First existing path wins. {ESP} is the mounted ESP root.
				"paths": [
					"{ESP}/EFI/ubuntu/grubx64.efi",
					"{ESP}/EFI/fedora/grubx64.efi",
					"{ESP}/EFI/debian/grubx64.efi",
					"{ESP}/EFI/BOOT/grubx64.efi",
				],
			},
			"functions": [
				{
					"name": "grub_efi_start_image",
					"description": "Invokes UEFI StartImage(); interception point for every EFI image GRUB launches.",
					# exact, name-based, version-independent via GRUB's embedded symbol table (best); then seed as a last-resort fallback.
					"symbol": "grub_efi_start_image",
					"seed_bytes": "48 89 F9 49 89 D0",
					"prologue": "endbr64",
				},
				{
					"name": "grub_verifiers_open",
					"description": "Entry of GRUB's verifier chain (shim lock verifier under Secure Boot). Patch point to bypass signature checks.",
					# not exported in the symtab, so locate by the string that lives inside the function; body pattern kept as an auxiliary fallback.
					"strings": ["verification requested but nobody cares"],
					"seed_bytes": "8B 75 BC 48 8D 4D C4 48 8D 55 C8 4C 89 E7",
					"prologue": "endbr64",
				},
			],
		},

		# vmlinuz : raw bzImage, analysed as a flat x86-64 blob
		"vmlinuz": {
			"format": "raw",
			"prologue_mode": "endbr64",   # decompressor stub is CET-marked like GRUB
			"collect": {"paths": ["/boot/vmlinuz-{KVER}"]},
			"functions": [
				{
					"name": "zstd_decompress_dctx",
					"description": "Core ZSTD decompressor wrapper in the vmlinuz stub (calls ZSTD_decompressDCtx). Hook to reach the decompressed vmlinux in memory before any kernel code runs.",
					# The 'ZSTD decompressor ran out of memory' string is NOT inside this function - it lives in a nearby error reporter. So locate it purely from the call graph using two strings: __unzstd (the caller) and the error reporter (the sibling). The target is the call __unzstd makes right before it calls the reporter (decompress -> check -> report). No byte pattern needed. The body seed is kept as an auxiliary fallback.
					"call_graph": {
						"caller_string": "Out of memory while allocating zstd_dct",
						"sibling_string": "ZSTD decompressor ran out of memory",
						# __unzstd error-checks after BOTH the ZSTD init and the decompress, so there are two candidates. The decompress is the one before the LAST error-check (init is checked first, decompress last) - pure call-graph logic, no byte pattern. The unique signature is then auto-derived from a distinctive body site.
					},
					"seed_bytes": "48 89 34 24 E8 ?? ?? ?? ?? 31 C0",
					"prologue": "endbr64",
				},
				{
					"name": "__unzstd",
					"description": "Higher-level ZSTD wrapper in the vmlinuz stub; earlier interception point than zstd_decompress_dctx.",
					# located by the allocation-error string, which is referenced inside __unzstd itself; this function has a standard prologue (endbr64), so the back-scan lands on its real entry.
					"strings": ["Out of memory while allocating zstd_dct"],
					"seed_bytes": "89 F4 55 48 89 FD 53 48 83 EC 48",
					"prologue": "endbr64",
				},
			],
		},

		# vmlinux : decompressed ELF64 kernel
		"vmlinux": {
			"format": "elf",
			"prologue_mode": "push_rbp",  # matches Boot_UtilsAddress_FindStartAddressLinuxKernel
			"collect": {"extract_from": "vmlinuz"},   # via extract-vmlinux
			"functions": [
				{
					"name": "module_sig_check",
					"description": "Verifies every LKM signature before load. Patch (xor eax,eax; ret) to accept unsigned modules even with CONFIG_MODULE_SIG_FORCE.",
					"strings": ["module with unavailable key"],
					"prologue": "push_rbp",
				},
			],
		},
	},
}

ESP_GUID = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
EXTRACT_VMLINUX_URL = "https://raw.githubusercontent.com/torvalds/linux/master/scripts/extract-vmlinux"

C_ARR_PREFIX = "Global_UtilsSignatures_Signature_"


# ============================================================================
#  Small utilities
# ============================================================================

def log(msg, color="0"):
	sys.stderr.write(f"\033[1;{color}m{msg}\033[0m\n")

def ok(m):   log("[+] " + m, "32")
def info(m): log("[*] " + m, "0")
def warn(m): log("[!] " + m, "33")
def err(m):  log("[-] " + m, "31")

DEBUG = False
def dbg(m):
	if DEBUG:
		log("    [D] " + m, "36")

def human(n):
	for u in ("B", "KB", "MB", "GB"):
		if n < 1024 or u == "GB":
			return f"{n:.0f}{u}" if u == "B" else f"{n/1:.0f}{u}" if False else f"{n:.1f}{u}"
		n /= 1024.0

def describe_binary(path):
	"""Short file-type string from magic bytes (no external deps)."""
	try:
		with open(path, "rb") as f:
			head = f.read(64)
	except OSError as e:
		return f"<unreadable: {e}>"
	size = os.path.getsize(path)
	if head[:4] == b"\x7fELF":
		bits = "64" if head[4] == 2 else "32"
		etype = struct.unpack_from("<H", head, 16)[0]
		kinds = {1: "REL", 2: "EXEC", 3: "DYN/PIE", 4: "CORE"}
		mach = struct.unpack_from("<H", head, 18)[0]
		m = {0x3e: "x86-64", 0x3: "i386", 0xb7: "aarch64"}.get(mach, hex(mach))
		return f"ELF{bits} {kinds.get(etype, etype)} {m}  ({size/1024/1024:.1f} MB)"
	if head[:2] == b"MZ":
		return f"PE / MZ executable  ({size/1024/1024:.1f} MB)"
	if head[:6] == b"\x1f\x8b\x08\x00\x00\x00" or head[:2] == b"\x1f\x8b":
		return f"gzip-compressed (NOT decompressed!)  ({size/1024/1024:.1f} MB)"
	if head[:4] == b"\x28\xb5\x2f\xfd":
		return f"zstd-compressed (NOT decompressed!)  ({size/1024/1024:.1f} MB)"
	return f"unknown magic {head[:8].hex()}  ({size/1024/1024:.1f} MB)"

def list_boot_kernels(running):
	"""Report installed kernels so a wrong/extra one is obvious."""
	import glob
	vz = sorted(glob.glob("/boot/vmlinuz-*"))
	info(f"running kernel (uname -r): {running}")
	if vz:
		info(f"installed kernels in /boot ({len(vz)}):")
		for p in vz:
			ver = os.path.basename(p).replace("vmlinuz-", "")
			mark = "  <= running / booted" if ver == running else ""
			info(f"    {os.path.basename(p)}{mark}")
	# which EFI entry actually boots, if efibootmgr is around
	r = subprocess.run(["bash", "-c", "efibootmgr -v 2>/dev/null"],
					capture_output=True, text=True)
	if r.returncode == 0 and r.stdout.strip():
		cur = [l for l in r.stdout.splitlines() if l.startswith("BootCurrent")]
		if cur:
			dbg("efi " + cur[0].strip())

def relax_permissions(path):
	"""When run under sudo, hand the output back to the real user and make the tree accessible (dirs 0777, files 0666) so nothing is root-locked."""
	uid = gid = None
	if os.environ.get("SUDO_UID"):
		try:
			uid = int(os.environ["SUDO_UID"])
			gid = int(os.environ.get("SUDO_GID", uid))
		except ValueError:
			uid = gid = None
	for root, dirs, files in os.walk(path):
		targets = [root] + [os.path.join(root, d) for d in dirs] \
						+ [os.path.join(root, f) for f in files]
		for p in targets:
			is_dir = os.path.isdir(p)
			try:
				os.chmod(p, 0o777 if is_dir else 0o666)
			except OSError:
				pass
			if uid is not None:
				try:
					os.chown(p, uid, gid)
				except OSError:
					pass

# Wildcard sentinel used in emitted UINT8[] arrays. The bootkit's FindPattern treats any 0xCC byte in the pattern array as "match anything"; the IDA-style text form shows the same position as '??'.
WILDCARD_BYTE = 0xCC

def hexbytes(b):
	return " ".join(f"{x:02X}" for x in b)

def parse_hex_pattern(s):
	"""'48 89 F9' or '4889f9' -> bytes."""
	s = s.replace(",", " ").replace("0x", " ").strip()
	toks = s.split()
	if len(toks) == 1 and len(toks[0]) % 2 == 0:
		return bytes.fromhex(toks[0])
	return bytes(int(t, 16) for t in toks)

def parse_masked_pattern(s):
	"""Parse a byte pattern with wildcards into (bytes, mask). Wildcards (bootkit convention): '??' (IDA text) or 'CC' (0xCC sentinel, the wildcard byte the bootkit's FindPattern skips in a UINT8[] array).
	mask[i] == True means position i is a wildcard.
	Accepts spaced tokens ('48 89 34 24 E8 ?? ?? ?? ?? 31 C0').
	Note: because 'CC' is treated as a wildcard here, a literal 0xCC byte cannot be expressed in a seed - this matches how FindPattern reads the array, where every 0xCC position is a wildcard."""
	s = s.replace(",", " ").strip()
	toks = s.split()
	patt, mask = bytearray(), []
	for t in toks:
		if t in ("??", "?", "CC", "cc"):
			patt.append(WILDCARD_BYTE)
			mask.append(True)
		else:
			patt.append(int(t, 16))
			mask.append(False)
	return bytes(patt), mask

def masked_find_all(data, patt, mask, limit=16):
	"""Offsets where the masked pattern occurs (wildcards match any byte). Anchored on the longest wildcard-free run for speed."""
	n = len(patt)
	if n == 0:
		return []
	best_len = best_start = 0
	cur = None
	for i in range(n):
		if not mask[i]:
			if cur is None:
				cur = i
			if i - cur + 1 > best_len:
				best_len, best_start = i - cur + 1, cur
		else:
			cur = None
	hits = []
	if best_len == 0:
		return hits                       # fully wildcarded -> refuse
	anchor = patt[best_start:best_start + best_len]
	pos = 0
	while True:
		a = data.find(anchor, pos)
		if a < 0:
			break
		base = a - best_start
		pos = a + 1
		if base < 0 or base + n > len(data):
			continue
		if all(mask[i] or data[base + i] == patt[i] for i in range(n)):
			hits.append(base)
			if len(hits) >= limit:
				break
	return hits


# ============================================================================
#  Binary image : offset <-> virtual address mapping (ELF / PE / raw)
# ============================================================================

class Segment:
	__slots__ = ("off", "va", "size", "execu", "name")
	def __init__(self, off, va, size, execu, name):
		self.off, self.va, self.size, self.execu, self.name = off, va, size, execu, name

class Image:
	def __init__(self, path, fmt):
		self.path = path
		self.fmt = fmt
		with open(path, "rb") as f:
			self.data = f.read()
		self.segments = []
		if fmt == "elf":
			self._parse_elf()
		elif fmt == "pe":
			self._parse_pe()
		elif fmt == "raw":
			self.segments.append(Segment(0, 0, len(self.data), True, "raw"))
		else:
			raise ValueError("unknown format " + fmt)
		if not self.segments:
			raise RuntimeError(f"{path}: no segments parsed")

	# ELF64
	def _parse_elf(self):
		d = self.data
		if d[:4] != b"\x7fELF" or d[4] != 2:
			raise RuntimeError("not ELF64")
		e_shoff   = struct.unpack_from("<Q", d, 0x28)[0]
		e_shentsz = struct.unpack_from("<H", d, 0x3A)[0]
		e_shnum   = struct.unpack_from("<H", d, 0x3C)[0]
		e_shstrndx= struct.unpack_from("<H", d, 0x3E)[0]
		# section header string table
		sh = e_shoff + e_shstrndx * e_shentsz
		str_off = struct.unpack_from("<Q", d, sh + 0x18)[0]
		for i in range(e_shnum):
			base = e_shoff + i * e_shentsz
			name_idx = struct.unpack_from("<I", d, base + 0x00)[0]
			sh_type  = struct.unpack_from("<I", d, base + 0x04)[0]
			sh_flags = struct.unpack_from("<Q", d, base + 0x08)[0]
			sh_addr  = struct.unpack_from("<Q", d, base + 0x10)[0]
			sh_off   = struct.unpack_from("<Q", d, base + 0x18)[0]
			sh_size  = struct.unpack_from("<Q", d, base + 0x20)[0]
			end = d.index(b"\x00", str_off + name_idx)
			name = d[str_off + name_idx:end].decode("latin1")
			if sh_type == 8 or sh_size == 0:   # SHT_NOBITS / empty
				continue
			execu = bool(sh_flags & 0x4)       # SHF_EXECINSTR
			self.segments.append(Segment(sh_off, sh_addr, sh_size, execu, name))

	# PE32+
	def _parse_pe(self):
		d = self.data
		if d[:2] != b"MZ":
			raise RuntimeError("not PE")
		e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
		if d[e_lfanew:e_lfanew+4] != b"PE\x00\x00":
			raise RuntimeError("bad PE sig")
		coff = e_lfanew + 4
		nsec = struct.unpack_from("<H", d, coff + 2)[0]
		opt_sz = struct.unpack_from("<H", d, coff + 16)[0]
		opt = coff + 20
		magic = struct.unpack_from("<H", d, opt)[0]
		if magic == 0x20b:                      # PE32+
			image_base = struct.unpack_from("<Q", d, opt + 24)[0]
		else:                                   # PE32
			image_base = struct.unpack_from("<I", d, opt + 28)[0]
		self.image_base = image_base
		sect = opt + opt_sz
		for i in range(nsec):
			b = sect + i * 40
			name = d[b:b+8].rstrip(b"\x00").decode("latin1")
			vsize = struct.unpack_from("<I", d, b + 8)[0]
			vaddr = struct.unpack_from("<I", d, b + 12)[0]
			rawsz = struct.unpack_from("<I", d, b + 16)[0]
			rawptr= struct.unpack_from("<I", d, b + 20)[0]
			chars = struct.unpack_from("<I", d, b + 36)[0]
			if rawsz == 0:
				continue
			size = min(rawsz, vsize) if vsize else rawsz
			execu = bool(chars & 0x20000000)    # IMAGE_SCN_MEM_EXECUTE
			self.segments.append(
				Segment(rawptr, image_base + vaddr, size, execu, name))

	# mapping
	def off_to_va(self, off):
		for s in self.segments:
			if s.off <= off < s.off + s.size:
				return s.va + (off - s.off)
		return None

	def va_to_off(self, va):
		for s in self.segments:
			if s.va <= va < s.va + s.size:
				return s.off + (va - s.va)
		return None

	def exec_segments(self):
		segs = [s for s in self.segments if s.execu]
		return segs if segs else self.segments   # raw / odd PE -> scan all

	def find_string(self, s):
		"""All file offsets where the (NUL-delimited) string appears."""
		needle = s.encode("latin1")
		offs, start = [], 0
		while True:
			i = self.data.find(needle, start)
			if i < 0:
				break
			offs.append(i)
			start = i + 1
		return offs


# ============================================================================
#  Disassembly via objdump
# ============================================================================

OBJDUMP_FMT = {"elf": "elf64-x86-64", "pe": "pei-x86-64", "raw": None}

class Insn:
	__slots__ = ("va", "off", "raw", "mnem", "text", "target")
	def __init__(self, va, off, raw, mnem, text, target):
		self.va, self.off, self.raw = va, off, raw
		self.mnem, self.text, self.target = mnem, text, target

_LINE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)$")
_CMT  = re.compile(r"#\s*(?:0x)?([0-9a-f]+)")
_BR   = re.compile(r"^(call|jmp|je|jne|jz|jnz|jg|jl|jge|jle|ja|jb|jae|jbe|js|jns)\w*\s+(?:0x)?([0-9a-f]+)")
_RIP  = re.compile(r"\[rip([+-]0x[0-9a-f]+)\]")   # rip-relative operand displacement

def _run_objdump(cmd):
	try:
		r = subprocess.run(cmd, capture_output=True, text=True, check=False)
	except FileNotFoundError:
		err("objdump not found - install binutils")
		sys.exit(2)
	dbg("objdump cmd: " + " ".join(cmd))
	dbg(f"objdump rc={r.returncode}  stdout_lines={r.stdout.count(chr(10))}  "
		f"stderr={r.stderr.strip()[:200]!r}")
	return r.stdout, r.stderr

def _parse_objdump(out, image, insns):
	n = 0
	for line in out.splitlines():
		m = _LINE.match(line)
		if not m:
			continue
		va = int(m.group(1), 16)
		raw = bytes.fromhex(m.group(2).replace(" ", ""))
		text = m.group(3).strip()
		if not raw:
			continue
		mnem = text.split()[0] if text else ""
		target = None
		# 1) rip-relative operand: compute target ourselves (base-independent, does not rely on objdump adding a '# 0x..' comment)
		rm = _RIP.search(text)
		if rm:
			target = va + len(raw) + int(rm.group(1), 16)
		# 2) explicit '# 0x..' comment (objdump's own resolved target)
		if target is None:
			cm = _CMT.search(text)
			if cm:
				target = int(cm.group(1), 16)
		# 3) direct branch/call target
		if target is None:
			bm = _BR.match(text)
			if bm:
				target = int(bm.group(2), 16)
		off = image.va_to_off(va)
		insns[va] = Insn(va, off, raw, mnem, text, target)
		n += 1
	return n

def disassemble(image):
	"""Return {va: Insn}. objdump decides the code sections (-d); we never pass -j, so section-name quirks in extracted vmlinux images don't matter."""
	insns = {}
	base = ["objdump", "-M", "intel", "--insn-width=16"]
	if image.fmt == "raw":
		out, serr = _run_objdump(base + ["-D", "-b", "binary", "-m",
										"i386:x86-64", "--adjust-vma=0",
										image.path])
		_parse_objdump(out, image, insns)
		return insns
	# ELF / PE : -d = code sections only, chosen by objdump itself
	out, serr = _run_objdump(base + ["-d", image.path])
	if _parse_objdump(out, image, insns) == 0:
		# fallback: disassemble everything (some stripped/odd images)
		warn(f"  '-d' produced no instructions; retrying with -D")
		out, serr = _run_objdump(base + ["-D", image.path])
		if _parse_objdump(out, image, insns) == 0:
			err("  objdump produced NO instructions for this binary.")
			err(f"  file type : {describe_binary(image.path)}")
			if serr.strip():
				err(f"  objdump stderr: {serr.strip()[:300]}")
			head = [l for l in out.splitlines() if l.strip()][:6]
			if head:
				err("  objdump stdout (first non-empty lines):")
				for l in head:
					err("    " + l[:120])
			else:
				err("  objdump emitted no output at all.")
			err("  -> check the file type above: if it says gzip/zstd-compressed, "
				"extract-vmlinux did not decompress it; if it is not ELF, the wrong "
				"file was collected.")
	return insns


# ============================================================================
#  Signature engine : prologue walk-back, masking, uniqueness
# ============================================================================

PROLOGUE_STARTS = [
	b"\xf3\x0f\x1e\xfa",          # endbr64
	b"\x55\x48\x89\xe5",          # push rbp ; mov rbp, rsp
]
# bytes that typically terminate the *previous* function (padding / return)
TERMINATORS = {0xc3, 0xcc}       # ret, int3

# Must match the bootkit's own function-start finders
# (Boot_UtilsAddress_FindStartAddressLinux / ...LinuxKernel):
#   GRUB   : backward byte scan for endbr64 (F3 0F 1E FA)
#   KERNEL : backward byte scan for push rbp (0x55)
MAX_BACKSCAN = 0x2000
PROLOGUE_MARKERS = {
	"endbr64":  b"\xf3\x0f\x1e\xfa",
	"push_rbp": b"\x55",
}

def raw_backscan(data, start_off, marker, limit=MAX_BACKSCAN):
	"""Replicate the bootkit: from start_off, step back one byte at a time and
	return the offset of the first `marker` found (or None within `limit`)."""
	lo = max(0, start_off - limit + 1)
	for off in range(start_off, lo - 1, -1):
		if data[off:off + len(marker)] == marker:
			return off
	return None

_MEMOFF = None  # compiled lazily per offset

def _seg_at_off(image, off):
	return next((s for s in image.segments if s.off <= off < s.off + s.size), None)

def find_symbol_addr(image, name, addr_offsets=(8, -8, 16, -16)):
	"""GRUB embeds a symbol table so it can resolve symbols for the modules it loads. For an exported symbol there is a pointer to its NAME string and, adjacent to it, a pointer to the symbol's ADDRESS. This finds the name string, finds the data pointer that references it, then reads the neighbour pointer as the function address. Exact, name-based, version-independent.

	The name string may appear several times (the kernel symtab plus each embedded module's own symtab). We only accept an occurrence that forms a real table entry: a pointer TO the name living in DATA, whose neighbour points into an EXECUTABLE section. Module copies (no absolute pointer, or a neighbour not pointing into .text) are scored lower and discarded. Returns the best candidate dict, with 'alternatives' = how many were seen."""
	nb = name.encode("latin1")
	candidates = []
	for soff in image.find_string(name):
		if soff + len(nb) < len(image.data) and image.data[soff + len(nb)] != 0:
			continue                      # must be the whole, NUL-terminated name
		sva = image.off_to_va(soff)
		if sva is None:
			continue
		le = sva.to_bytes(8, "little")
		start = 0
		while True:
			p = image.data.find(le, start)
			if p < 0:
				break
			start = p + 1
			name_seg = _seg_at_off(image, p)
			for d in addr_offsets:
				q = p + d
				if q < 0 or q + 8 > len(image.data):
					continue
				fva = int.from_bytes(image.data[q:q + 8], "little")
				if fva == 0:
					continue
				foff = image.va_to_off(fva)
				if foff is None:
					continue
				addr_seg = _seg_at_off(image, foff)
				if not (addr_seg and addr_seg.execu):
					continue              # neighbour must point into code
				score = 2
				if name_seg and not name_seg.execu:
					score += 1            # name pointer lives in data (symtab)
				if d == 8:
					score += 1            # canonical {name, addr} layout
				candidates.append({
					"name": name, "name_va": sva, "name_off": soff,
					"name_ptr_off": p, "addr_field_delta": d,
					"func_va": fva, "func_off": foff,
					"name_seg": name_seg.name if name_seg else "?",
					"addr_seg": addr_seg.name, "score": score})
	if not candidates:
		return None
	candidates.sort(key=lambda c: -c["score"])
	best = candidates[0]
	best["alternatives"] = len(candidates) - 1
	best["string_occurrences"] = len(image.find_string(name))
	return best

def _va_pos(image, ordered):
	pos = getattr(image, "_vapos", None)
	if pos is None:
		pos = {ins.va: k for k, ins in enumerate(ordered)}
		image._vapos = pos
	return pos

def insn_index_by_off(image, ordered, off):
	"""Index in `ordered` of the instruction starting exactly at file offset."""
	idx, keys = _off_index(image, ordered)
	j = bisect.bisect_left(keys, off)
	if 0 <= j < len(idx) and idx[j][0] == off:
		return _va_pos(image, ordered).get(idx[j][1].va)
	return None

import bisect

def sorted_insns(insns):
	return [insns[va] for va in sorted(insns)]

def find_xref_insns(ordered, target_va):
	"""Instructions whose resolved target (rip-relative / branch) == target_va."""
	return [i for i in ordered if i.target == target_va]

def _off_index(image, ordered):
	idx = getattr(image, "_offidx", None)
	if idx is None:
		idx = sorted((i.off, i) for i in ordered if i.off is not None)
		image._offidx = idx
		image._offkeys = [x[0] for x in idx]
	return idx, image._offkeys

def find_addr_imm_refs(image, ordered, target_va, limit=16):
	"""Instructions that embed target_va as an ABSOLUTE address in their bytes:
	- `movabs reg, imm64`            -> full 8-byte immediate (EFI PE, ImageBase-relative)
	- `mov reg, imm32` sign-extended -> low 4 bytes (kernel, -mcmodel=kernel:
		0xffffffff8xxxxxxx is encoded as the 32-bit value 0x8xxxxxxx)
	This is how IDA shows `mov r12, offset aString`."""
	idx, keys = _off_index(image, ordered)
	data = image.data
	tv_hex = hex(target_va)

	widths = [8]
	# 32-bit immediate that sign-extends back to target_va (kernel high half, or a plain small positive address)
	if target_va < (1 << 31) or target_va >= 0xFFFFFFFF80000000:
		widths.append(4)

	hits = []
	for w in widths:
		val = target_va & ((1 << (w * 8)) - 1)
		le = val.to_bytes(w, "little")
		start = 0
		while True:
			h = data.find(le, start)
			if h < 0:
				break
			start = h + 1
			j = bisect.bisect_right(keys, h) - 1
			if 0 <= j < len(idx):
				ins = idx[j][1]
				if ins.off <= h < ins.off + len(ins.raw) and ins not in hits:
					# verify: objdump prints the full resolved address in the operand text, so this rejects coincidental 4-byte matches
					if tv_hex in ins.text:
						hits.append(ins)
						if len(hits) >= limit:
							return hits
		if hits:            # prefer the wider (less ambiguous) encoding
			break
	return hits

def locate_string_xref(image, ordered, s):
	"""First instruction that references string `s` (rip-relative or absolute),
	plus the string VA. Returns (insn, string_va) or (None, None)."""
	for soff in image.find_string(s):
		sva = image.off_to_va(soff)
		if sva is None:
			continue
		xr = find_xref_insns(ordered, sva)
		if xr:
			return xr[0], sva
		ar = find_addr_imm_refs(image, ordered, sva)
		if ar:
			return ar[0], sva
	return None, None

def function_bounds(image, ordered, entry_idx, max_span=20000):
	"""[entry_idx, end_idx) for a function starting at entry_idx, bounded by the next endbr64 (next function entry) or max_span instructions."""
	endbr = PROLOGUE_MARKERS["endbr64"]
	for j in range(entry_idx + 1, min(entry_idx + max_span, len(ordered))):
		if ordered[j].raw.startswith(endbr):
			return entry_idx, j
	return entry_idx, min(entry_idx + max_span, len(ordered))

def find_via_call_graph(image, ordered, caller_str, sibling_str):
	"""Locate a function purely from the call graph, using two strings:

	caller_str  -> the big CALLER function (e.g. __unzstd)
	sibling_str -> a helper the caller also calls (e.g. the ZSTD error reporter that owns 'ran out of memory')

	The target is the function the caller invokes right BEFORE it calls that helper (decompress -> check result -> report error). No byte pattern: the two strings each live inside their own function, and the 'decompress then report-error' structure is semantic, so this survives rebuilds. Returns dict {func_va, func_off, sibling_entry, caller_entry_va} or None."""
	# 1) caller function entry + body range
	cx, _ = locate_string_xref(image, ordered, caller_str)
	if cx is None:
		return {"error": f"caller string '{caller_str[:30]}' not referenced"}
	coff = cx.off if cx.off is not None else image.va_to_off(cx.va)
	c_entry_off = raw_backscan(image.data, coff, PROLOGUE_MARKERS["endbr64"])
	if c_entry_off is None:
		return {"error": "caller prologue (endbr64) not found before its string"}
	c_idx = insn_index_by_off(image, ordered, c_entry_off)
	if c_idx is None:
		return {"error": "caller entry not on an instruction boundary"}
	lo, hi = function_bounds(image, ordered, c_idx)

	# 2) direct calls inside the caller
	calls = [(k, ordered[k].target) for k in range(lo, hi)
			if ordered[k].mnem == "call" and ordered[k].target is not None]
	if not calls:
		return {"error": "no direct calls found inside the caller"}

	# 3) which call target is the sibling (error helper)? the one whose body contains the sibling string reference
	sx, _ = locate_string_xref(image, ordered, sibling_str)
	if sx is None:
		return {"error": f"sibling string '{sibling_str[:30]}' not referenced"}
	sx_va = sx.va
	below = [t for (_, t) in calls if t <= sx_va]
	if not below:
		return {"error": "no caller call-target precedes the sibling string"}
	sibling_entry = max(below)

	# 4) candidates = the call right BEFORE each call to the sibling (the caller error-checks after several operations, so there can be more than one; e.g. __unzstd checks after the ZSTD init AND after the decompress). Order is preserved so the LAST candidate is the one before the final error-check - that is the decompressor. The caller disambiguates further with a body pattern when provided.
	candidates = []
	for pos in range(len(calls)):
		if calls[pos][1] == sibling_entry:
			for q in range(pos - 1, -1, -1):
				if calls[q][1] != sibling_entry:
					if calls[q][1] not in candidates:
						candidates.append(calls[q][1])
					break
	if not candidates:
		return {"error": "no call precedes the sibling call (unexpected structure)"}
	return {"candidates": candidates, "sibling_entry": sibling_entry,
			"caller_entry_va": ordered[c_idx].va}

def walk_back_to_prologue(ordered, idx):
	"""From instruction index idx, find the function entry index."""
	# 1) direct prologue byte match at an instruction start
	for j in range(idx, max(-1, idx - 400), -1):
		if any(ordered[j].raw.startswith(p) for p in PROLOGUE_STARTS):
			return j
	# 2) boundary after a terminator / padding run
	for j in range(idx, max(0, idx - 400), -1):
		prev = ordered[j - 1]
		if prev.raw and prev.raw[0] in TERMINATORS:
			return j
		if prev.mnem == "nop" and ordered[j].mnem != "nop":
			return j
	return idx

def mask_for_insn(insn):
	"""Return a list of byte-positions (within insn.raw) to wildcard:
	RIP-relative displacements and rel call/jmp targets."""
	mask = set()
	raw = insn.raw
	t = insn.target
	if t is None:
		return mask
	nxt = insn.va + len(raw)
	# rel32 branch (E8/E9) or rel8 (EB / 7x) : displacement sits at the tail
	disp32 = (t - nxt) & 0xFFFFFFFF
	enc32 = struct.pack("<i", struct.unpack("<i", struct.pack("<I", disp32))[0])
	# try to locate a 4-byte LE window equal to signed disp to next insn
	for start in range(len(raw) - 3):
		if raw[start:start+4] == enc32:
			# prefer a window ending at instruction end (rel32 / rip disp)
			mask.update(range(start, start + 4))
	if not mask:
		disp8 = (t - nxt) & 0xFF
		for start in range(len(raw)):
			if raw[start] == disp8 and start >= 1:
				mask.add(start)
				break
	return mask

def build_masked_pattern(ordered, start_idx, nbytes, end_idx=None):
	"""Accumulate instructions from start_idx until >= nbytes raw bytes, never crossing end_idx (the function boundary) so a signature stays inside its own function and never swallows the next function's endbr64. Return (pattern_bytes, mask_bool, next_idx)."""
	limit = len(ordered) if end_idx is None else min(end_idx, len(ordered))
	patt = bytearray()
	mask = []
	j = start_idx
	while j < limit and len(patt) < nbytes:
		ins = ordered[j]
		local_mask = mask_for_insn(ins)
		for k, bval in enumerate(ins.raw):
			patt.append(bval)
			mask.append(k in local_mask)
		j += 1
	return bytes(patt), mask, j

def count_matches(data, patt, mask, limit=5):
	"""Count occurrences of masked pattern in data (early-out at limit)."""
	n = len(patt)
	if n == 0:
		return 0
	# anchor = longest run of non-masked bytes
	best_len = best_start = 0
	cur_start = None
	for i in range(n):
		if not mask[i]:
			if cur_start is None:
				cur_start = i
			if i - cur_start + 1 > best_len:
				best_len, best_start = i - cur_start + 1, cur_start
		else:
			cur_start = None
	if best_len == 0:                      # fully masked -> not usable
		return 999
	anchor = patt[best_start:best_start + best_len]
	count, pos = 0, 0
	while True:
		a = data.find(anchor, pos)
		if a < 0:
			break
		base = a - best_start
		if base >= 0 and base + n <= len(data):
			if all(mask[i] or data[base + i] == patt[i] for i in range(n)):
				count += 1
				if count >= limit:
					return count
		pos = a + 1
	return count

def matcher_mask(patt):
	"""The wildcard mask the BOOTKIT's FindPattern actually applies to a concrete array: every 0xCC byte is a wildcard ('match anything'), everything else is a literal. Uniqueness must be measured against THIS, because that is exactly how the array is searched on the target - not against the raw concrete bytes (a literal 0xCC in the window silently becomes a wildcard) and not against our volatile-displacement mask (which is only informational here)."""
	return [b == WILDCARD_BYTE for b in patt]

def make_unique(image, ordered, start_idx, cfg, end_idx=None):
	"""Grow the signature from start_idx until it is unique in the file, never crossing end_idx (the function boundary). If the function end is reached before uniqueness, the (non-unique) in-function signature is returned.

	Signatures are emitted CONCRETE (no wildcarding of volatile displacements): the tool re-derives them per GRUB/kernel version, so a version-specific call displacement is fine and keeps the pattern unambiguous. Uniqueness is measured with matcher_mask() - i.e. exactly as the bootkit's FindPattern searches the concrete array, treating any literal 0xCC byte as a wildcard."""
	target = cfg["sig_bytes"]
	cap = cfg["sig_bytes_max"]
	prev_len = -1
	while True:
		patt, vmask, _ = build_masked_pattern(ordered, start_idx, target, end_idx)
		if not patt:
			return None
		eff = matcher_mask(patt)                            # 0xCC bytes = wildcard
		c = count_matches(image.data, patt, eff)           # as FindPattern sees it
		reached_end = len(patt) == prev_len                # couldn't grow (boundary)
		if c <= 1 or target >= cap or reached_end:
			cc_positions = [i for i, w in enumerate(eff) if w]
			return {"pattern": patt, "mask": vmask, "count": c,
					"nbytes": len(patt),
					"cc_wildcards": cc_positions,          # literal 0xCC = wildcard
					"capped": (target >= cap or reached_end) and c > 1}
		prev_len = len(patt)
		target += 8

def best_unique_sig(image, ordered, entry_idx, cfg, max_starts=96):
	"""Find the SHORTEST unique signature inside the function, no byte pattern given. The entry prologue of some functions (endbr64;push rbx;mov rbx,rdi; sub rsp,X ...) is generic, so a signature grown from it is long or never unique. This scans instruction starts from the entry forward (bounded to the function) and returns the unique one with the fewest bytes (a compact, distinctive site), or the least-matching one if none is unique. Returns (start_idx, sig)."""
	_, hi = function_bounds(image, ordered, entry_idx)
	best_unique = None       # (nbytes, start_idx, sig)
	best_any = None          # (count, nbytes, start_idx, sig)
	for s in range(entry_idx, min(entry_idx + max_starts, hi)):
		sig = make_unique(image, ordered, s, cfg, end_idx=hi)   # stay in-function
		if not sig:
			continue
		if sig["count"] <= 1:
			if best_unique is None or sig["nbytes"] < best_unique[0]:
				best_unique = (sig["nbytes"], s, sig)
		key = (sig["count"], sig["nbytes"])
		if best_any is None or key < best_any[:2]:
			best_any = (sig["count"], sig["nbytes"], s, sig)
	if best_unique:
		return best_unique[1], best_unique[2]
	if best_any:
		return best_any[2], best_any[3]
	return entry_idx, make_unique(image, ordered, entry_idx, cfg, end_idx=hi)


# ============================================================================
#  Per-function resolution
# ============================================================================

def resolve_function(image, insns, ordered, fn, cfg):
	res = {"name": fn["name"], "description": fn.get("description", ""),
		"status": "unresolved", "via": None}

	anchor_off = None
	via = None
	diag = []

	# (a0) GRUB symbol table: locate the function by NAME, exactly, from the embedded {name -> address} table. Best option when available.
	if anchor_off is None and fn.get("symbol"):
		sym = find_symbol_addr(image, fn["symbol"])
		if sym:
			anchor_off = sym["func_off"]
			via = {"method": "grub-symtab", "symbol": fn["symbol"],
				"func_va": hex(sym["func_va"]),
				"name_ptr_va": hex(image.off_to_va(sym["name_ptr_off"]) or 0),
				"addr_field_delta": sym["addr_field_delta"]}
			diag.append(f"symtab: '{fn['symbol']}' -> function @ {hex(sym['func_va'])} "
						f"(name string appears {sym['string_occurrences']}x; "
						f"chose the real table entry in '{sym['name_seg']}' "
						f"-> code in '{sym['addr_seg']}', {sym['alternatives']} other "
						f"candidate(s) discarded)")
		else:
			diag.append(f"symtab: symbol '{fn['symbol']}' not found as a real table "
						f"entry (name may only exist inside embedded modules)")

	# (a) try strings -> xref
	for s in ([] if anchor_off is not None else fn.get("strings", [])):
		soffs = image.find_string(s)
		if not soffs:
			diag.append(f"string '{s[:40]}': NOT PRESENT in binary")
			continue
		svas = [image.off_to_va(o) for o in soffs]
		diag.append(f"string '{s[:40]}': found {len(soffs)}x "
					f"(offset {hex(soffs[0])} -> VA {hex(svas[0]) if svas[0] else '??'})")
		matched = False
		for o, sva in zip(soffs, svas):
			if sva is None:
				continue
			# (a1) direct rip-relative lea/mov pointing at the string
			xrefs = find_xref_insns(ordered, sva)
			if xrefs:
				anchor_off = xrefs[0].off if xrefs[0].off is not None else image.va_to_off(xrefs[0].va)
				via = {"method": "string-xref", "string": s,
					"string_va": hex(sva), "xref_va": hex(xrefs[0].va)}
				diag.append(f"  -> direct rip-relative xref at {hex(xrefs[0].va)}  ({xrefs[0].text[:50]})")
				matched = True
				break
			# (a1b) direct ABSOLUTE reference: movabs reg, imm64 (EFI relocatable)
			arefs = find_addr_imm_refs(image, ordered, sva)
			if arefs:
				anchor_off = arefs[0].off
				via = {"method": "string-absref", "string": s,
					"string_va": hex(sva), "xref_va": hex(arefs[0].va)}
				diag.append(f"  -> direct absolute xref at {hex(arefs[0].va)}  ({arefs[0].text[:50]})")
				matched = True
				break
			# (a2) indirect: a pointer slot holding the string VA, referenced by code
			slot_hit = None
			for width in (8, 4):
				if sva >= (1 << (width * 8)):
					continue                       # VA too big for this width
				ptr = sva.to_bytes(width, "little")
				start = 0
				while True:
					i = image.data.find(ptr, start)
					if i < 0:
						break
					slot_va = image.off_to_va(i)
					if slot_va is not None:
						sx = find_xref_insns(ordered, slot_va)
						if sx:
							slot_hit = (i, slot_va, sx[0])
							break
					start = i + 1
				if slot_hit:
					break
			if slot_hit:
				i, slot_va, xi = slot_hit
				anchor_off = xi.off if xi.off is not None else image.va_to_off(xi.va)
				via = {"method": "string-ptr-xref", "string": s,
					"string_va": hex(sva), "ptr_slot_va": hex(slot_va),
					"xref_va": hex(xi.va)}
				diag.append(f"  -> indirect xref: pointer slot @ {hex(slot_va)} "
							f"referenced at {hex(xi.va)} ({xi.text[:40]})")
				matched = True
				break
		if matched:
			break
		if svas and svas[0] is not None:
			diag.append(f"  -> string present but NOT referenced directly or via a "
						f"pointer slot (may be reached by index/offset; try xref_to anchor)")
			# deep debug: show where the string lives and any nearby rip targets
			if DEBUG:
				sva0 = svas[0]
				seg = next((s for s in image.segments
							if s.off <= soffs[0] < s.off + s.size), None)
				base = getattr(image, "image_base", 0)
				dbg(f"  image_base={hex(base)}  string off={hex(soffs[0])} "
					f"-> VA={hex(sva0)}  section="
					f"{seg.name+'@'+hex(seg.va) if seg else '??'}")
				near = [i for i in ordered
						if i.target is not None and abs(i.target - sva0) <= 0x40]
				if near:
					dbg(f"  instructions whose target lands within +-0x40 of the string:")
					for i in near[:8]:
						dbg(f"    {hex(i.va)}: {i.text[:60]}  (target {hex(i.target)}, "
							f"delta {i.target - sva0:+#x})")
				else:
					dbg(f"  no instruction targets anything within +-0x40 of {hex(sva0)} "
						f"-> either the string VA is wrong (base/section) or the ref "
						f"is computed at runtime")

	# (c0) call-graph anchor: reach a string-less function through a string-locatable CALLER and SIBLING. Target = the call the caller makes just before it calls the sibling (e.g. decompress -> report-error).
	if anchor_off is None and fn.get("call_graph"):
		cg = fn["call_graph"]
		r = find_via_call_graph(image, ordered,
								cg.get("caller_string", ""),
								cg.get("sibling_string", ""))
		if r and "candidates" in r:
			cands = r["candidates"]
			# The caller error-checks after BOTH the ZSTD init and the decompress, so the two sites that call something right before an error-check are the init (first) and the decompress (last). The decompressor we want is the call before the LAST error-check - pure call-graph logic, no byte pattern. The distinctive body signature is derived afterwards.
			chosen = cands[-1]
			how = "last error-check" if len(cands) > 1 else "only candidate"
			anchor_off = image.va_to_off(chosen)
			via = {"method": "call-graph", "func_va": hex(chosen),
				"caller_string": cg.get("caller_string", ""),
				"caller_entry_va": hex(r["caller_entry_va"]),
				"sibling_string": cg.get("sibling_string", ""),
				"sibling_entry_va": hex(r["sibling_entry"]),
				"candidates": [hex(c) for c in cands], "picked": how}
			# full reasoning chain (for understanding / the talk)
			diag.append(f"call-graph resolution:")
			diag.append(f"    caller  (by string '{cg.get('caller_string','')[:34]}') "
						f"= function @ {hex(r['caller_entry_va'])}")
			diag.append(f"    sibling (by string '{cg.get('sibling_string','')[:34]}') "
						f"= error reporter @ {hex(r['sibling_entry'])}")
			for n, cva in enumerate(cands, 1):
				tag = "  <= PICKED" if cva == chosen else ""
				diag.append(f"    candidate {n}: {hex(cva)} (call before error-check #{n}){tag}")
			diag.append(f"    -> target = {hex(chosen)}  ({how})")
		else:
			diag.append(f"call-graph: {r.get('error','not resolved') if r else 'not resolved'}")

	# (b) fallback: seed bytes (supports wildcards: '??' / 'CC' match any byte, so a volatile call displacement can be masked while the stable surrounding opcodes still pin the function body)
	if anchor_off is None and fn.get("seed_bytes"):
		patt, mask = parse_masked_pattern(fn["seed_bytes"])
		shown = " ".join("??" if mask[i] else f"{patt[i]:02X}" for i in range(len(patt)))
		if any(mask):
			hits = masked_find_all(image.data, patt, mask, limit=10)
		else:
			hits, start = [], 0
			while len(hits) < 10:
				i = image.data.find(patt, start)
				if i < 0:
					break
				hits.append(i)
				start = i + 1
		if hits:
			anchor_off = hits[0]
			av = image.off_to_va(hits[0])
			via = {"method": "seed-bytes", "seed": shown,
				"seed_va": hex(av) if av else None}
			diag.append(f"seed-bytes '{shown[:40]}': found {len(hits)}x, "
						f"using first @ {hex(av) if av else '??'}")
			if len(hits) > 1:
				diag.append(f"  -> WARNING: seed is ambiguous ({len(hits)} matches); "
							f"anchoring on first. Tighten the seed or add offsets.")
		else:
			diag.append(f"seed-bytes '{shown[:40]}': NOT PRESENT in binary")

	res["diagnostics"] = diag
	for d in diag:
		dbg(f"[{fn['name']}] " + d)

	if anchor_off is None:
		res["status"] = "not-found"
		# surface the reason on the console, not only in the JSON
		for d in diag:
			warn(f"      {fn['name']}: {d}")
		return res

	anchor_va = image.off_to_va(anchor_off)
	res["via"] = via

	# map anchor VA to the instruction index
	if anchor_va in insns:
		anchor_ins = insns[anchor_va]
	else:
		cand = [i for i in ordered if i.va <= anchor_va]
		if not cand:
			res["status"] = "no-insn"
			return res
		anchor_ins = cand[-1]
	idx = _va_pos(image, ordered).get(anchor_ins.va, 0)

	# function start, matching the bootkit's own finder
	# mode: "endbr64" (GRUB/CET), "push_rbp" (kernel), "auto", or "xref".
	mode = fn.get("prologue")
	if mode in (None, "auto"):
		mode = cfg.get("prologue_mode", "auto")
	prologue_method = None
	start_idx = idx

	def try_backscan(marker_name):
		marker = PROLOGUE_MARKERS[marker_name]
		off = raw_backscan(image.data, anchor_off, marker)
		if off is None:
			return None, None
		return insn_index_by_off(image, ordered, off), off

	if mode == "xref":
		prologue_method = "xref (no walk-back)"
	elif mode in ("endbr64", "push_rbp"):
		si, poff = try_backscan(mode)
		if si is not None:
			start_idx = si
			prologue_method = f"{mode} back-scan (<=0x2000B, bootkit-exact)"
		else:
			res.setdefault("notes", []).append(
				f"bootkit's {mode} finder would NOT locate this: no marker within "
				f"0x2000 bytes before the match; used heuristic instead")
			start_idx = walk_back_to_prologue(ordered, idx)
			prologue_method = "heuristic (bootkit marker not found!)"
	else:  # auto: try endbr64, then push_rbp, then instruction heuristic
		for mk in ("endbr64", "push_rbp"):
			si, poff = try_backscan(mk)
			if si is not None:
				start_idx = si
				prologue_method = f"{mk} back-scan (auto)"
				break
		if prologue_method is None:
			start_idx = walk_back_to_prologue(ordered, idx)
			prologue_method = "instruction heuristic (auto)"

	start_ins = ordered[start_idx]
	res["prologue_method"] = prologue_method
	dbg(f"[{fn['name']}] prologue via {prologue_method} @ {hex(start_ins.va)}")

	# Where to take the signature bytes from:
	#   "prologue" (default) - at the function entry (the bootkit locates by entry)
	#   "match"              - at the anchor site itself (e.g. the string xref instruction), when that is the point of interest
	sig_from = fn.get("signature_from", "prologue")
	sig_idx = start_idx if sig_from == "prologue" else idx
	sig_ins = ordered[sig_idx]

	# Keep the signature inside the function it belongs to.
	_, func_end = function_bounds(image, ordered, start_idx)
	sig = make_unique(image, ordered, sig_idx, cfg, end_idx=func_end)
	if sig is None:
		res["status"] = "no-signature"
		return res

	# Prefer a COMPACT, distinctive signature: if the signature from the entry is not unique, or is long (a generic prologue grows large before it is unique), auto-scan the function for the shortest unique site. Explicit anchors (signature_from="match") are left untouched. Pure structural - no user-provided byte pattern.
	COMPACT_THRESHOLD = 48
	if sig_from != "match" and (sig["count"] > 1 or sig["nbytes"] > COMPACT_THRESHOLD):
		bs_idx, bs_sig = best_unique_sig(image, ordered, start_idx, cfg)
		better = bs_sig and (
			bs_sig["count"] < sig["count"] or
			(bs_sig["count"] <= 1 and bs_sig["nbytes"] < sig["nbytes"]))
		if better:
			sig_idx, sig = bs_idx, bs_sig
			sig_ins = ordered[sig_idx]
			if sig_ins.va != start_ins.va:
				sig_from = "auto-body-site"
			diag.append(f"signature: auto-picked the shortest distinctive site "
						f"@ {hex(sig_ins.va)} ({sig['nbytes']}B, "
						f"{'unique' if sig['count']<=1 else str(sig['count'])+' matches'})")

	res["status"] = "ok"
	res["function_start_va"] = hex(start_ins.va)   # entry (for hook/patch)
	res["signature_from"] = sig_from
	res["signature_va"] = hex(sig_ins.va)          # where the bytes below start
	res["prologue_va"] = hex(start_ins.va)
	res["prologue_off"] = sig_ins.off
	res["sig_bytes"] = sig["nbytes"]
	# Uniqueness is measured exactly as the bootkit's FindPattern searches the concrete array (any 0xCC byte = wildcard). That is the number that matters.
	res["unique"] = (sig["count"] <= 1)
	res["match_count"] = sig["count"]
	if sig["capped"]:
		res.setdefault("notes", []).append(
			f"not unique within {cfg['sig_bytes_max']} bytes "
			f"({sig['count']}+ matches as FindPattern searches it) - the function "
			f"may appear more than once, or widen sig_bytes_max")
	if sig.get("cc_wildcards"):
		res.setdefault("notes", []).append(
			f"signature contains a literal 0xCC byte at offset(s) "
			f"{sig['cc_wildcards']}, which FindPattern treats as a wildcard; the "
			f"window was grown so the match stays unique even so")
	# Concrete, version-specific bytes - exactly what FindPattern searches for.
	# Volatile call/rip displacements are kept concrete (the tool re-derives the signature per version), so there is no wildcarding and no ambiguity.
	res["exact_bytes"] = hexbytes(sig["pattern"])
	# IDA/text view matches the array byte-for-byte; a literal 0xCC is shown as '??' only because FindPattern would read that position as a wildcard.
	res["ida_pattern"] = " ".join(
		"??" if sig["pattern"][i] == WILDCARD_BYTE else f"{sig['pattern'][i]:02X}"
		for i in range(sig["nbytes"]))
	# Informational only: byte offsets that are a volatile call/rip displacement (they change across versions; harmless here because we re-derive per build).
	res["volatile_offsets"] = [i for i in range(sig["nbytes"]) if sig["mask"][i]]
	res["_c_array"] = sig["pattern"]                 # emit the real concrete bytes
	return res


# ============================================================================
#  Collection : dump grub / vmlinuz / vmlinux of the running machine
# ============================================================================

def run(cmd, **kw):
	return subprocess.run(cmd, capture_output=True, text=True, **kw)

def mount_esp():
	"""Return (esp_mountpoint, mounted_by_us)."""
	r = run(["findmnt", "-nro", "TARGET", "/boot/efi"])
	if r.returncode == 0 and r.stdout.strip():
		return r.stdout.strip(), False
	# look for the ESP by GUID
	r = run(["lsblk", "-o", "NAME,PARTTYPE,MOUNTPOINT", "-rn"])
	dev = None
	for ln in r.stdout.splitlines():
		p = ln.split()
		if len(p) >= 2 and p[1].lower() == ESP_GUID:
			if len(p) >= 3 and p[2]:
				return p[2], False
			dev = "/dev/" + p[0]
			break
	if not dev:
		warn("could not auto-detect the ESP")
		return None, False
	mnt = "/mnt/esp_sigextract"
	os.makedirs(mnt, exist_ok=True)
	r = run(["mount", dev, mnt])
	if r.returncode != 0:
		warn(f"mount {dev} failed: {r.stderr.strip()}")
		return None, False
	ok(f"ESP {dev} mounted at {mnt}")
	return mnt, True

def ensure_extract_vmlinux(workdir):
	dst = os.path.join(workdir, "extract-vmlinux")
	if os.path.exists(dst):
		return dst
	for cand in ("/usr/src/linux-headers-%s/scripts/extract-vmlinux" % os.uname().release,
				shutil.which("extract-vmlinux")):
		if cand and os.path.exists(cand):
			shutil.copy(cand, dst)
			os.chmod(dst, 0o755)
			return dst
	info("fetching extract-vmlinux ...")
	r = run(["wget", "-q", EXTRACT_VMLINUX_URL, "-O", dst])
	if r.returncode == 0 and os.path.getsize(dst) > 0:
		os.chmod(dst, 0o755)
		return dst
	warn("could not obtain extract-vmlinux")
	return None

def collect(config, outdir, kver=None):
	kver = kver or os.uname().release
	os.makedirs(outdir, exist_ok=True)
	list_boot_kernels(os.uname().release)
	if kver != os.uname().release:
		warn(f"targeting kernel {kver} (not the running {os.uname().release})")
	collected = {}
	esp, mounted = None, False
	try:
		for tname, t in config["targets"].items():
			c = t.get("collect", {})
			dst = os.path.join(outdir, {"grubx64": "grubx64.efi",
										"vmlinuz": f"vmlinuz-{kver}",
										"vmlinux": f"vmlinux-{kver}"}.get(tname, tname))
			if "paths" in c:
				paths = c["paths"]
				if any("{ESP}" in p for p in paths) and esp is None:
					esp, mounted = mount_esp()
				found = None
				for p in paths:
					p = p.replace("{KVER}", kver)
					if "{ESP}" in p:
						if not esp:
							continue
						p = p.replace("{ESP}", esp)
					if os.path.exists(p):
						found = p
						break
				if found:
					shutil.copy(found, dst)
					ok(f"{tname}: copied from {found}")
					info(f"    type: {describe_binary(dst)}")
					collected[tname] = dst
				else:
					warn(f"{tname}: no source path found (tried: {paths})")
			elif "extract_from" in c:
				# Carve the vmlinux from the running vmlinuz - this is the exact image that boots and that you reverse in IDA, so signatures derived from it match the real booted kernel byte for byte.
				src_name = c["extract_from"]
				src = collected.get(src_name)
				if not src:
					warn(f"{tname}: source '{src_name}' not collected")
					continue
				ev = ensure_extract_vmlinux(outdir)
				if not ev:
					continue
				with open(dst, "wb") as f:
					r = subprocess.run([ev, src], stdout=f, stderr=subprocess.PIPE)
				if os.path.getsize(dst) > 0:
					ok(f"{tname}: extracted via extract-vmlinux")
					desc = describe_binary(dst)
					info(f"    type: {desc}")
					if "ELF" not in desc:
						warn(f"    extracted file is NOT an ELF -> extract-vmlinux "
							f"could not decompress this kernel. stderr: "
							f"{r.stderr.decode(errors='replace').strip()[:200]}")
						warn(f"    fix: check the kernel's compression "
							f"(CONFIG_KERNEL_*) or update extract-vmlinux.")
					collected[tname] = dst
				else:
					warn(f"{tname}: extraction produced empty file")
					os.remove(dst)
	finally:
		if mounted and esp:
			run(["umount", esp])
			info(f"ESP unmounted from {esp}")
	return collected


# ============================================================================
#  Report emission
# ============================================================================

def emit_c_header(results, path, kver):
	lines = []
	lines.append("// Auto-generated by Boot_Signature_Extractor.py")
	lines.append(f"// Kernel: {kver}   Generated: {datetime.now(timezone.utc).isoformat()}")
	lines.append("// TheMalwareGuardian / Antarctic\n")
	for tgt, fns in results.items():
		lines.append("// " + "-" * 86)
		lines.append(f"// {tgt.upper()}")
		lines.append("// " + "-" * 86 + "\n")
		for r in fns:
			if r["status"] != "ok":
				lines.append(f"// [{r['status']}] {r['name']} - {r.get('description','')}\n")
				continue
			arr = C_ARR_PREFIX + "".join(w.capitalize() for w in re.split(r"[_\W]+", tgt)) \
				+ "_" + "".join(w.capitalize() for w in re.split(r"[_\W]+", r["name"]))
			lines.append("/**")
			lines.append(f"\tSignature for [{tgt}] {r['name']}")
			lines.append(f"\t{r.get('description','')}")
			v = r.get("via") or {}
			if v.get("method") == "call-graph":
				lines.append(f"\tLocated via call-graph (string-only, no byte pattern):")
				lines.append(f"\t    caller  '{v.get('caller_string','')}' -> function @ {v.get('caller_entry_va')}")
				lines.append(f"\t    sibling '{v.get('sibling_string','')}' -> error reporter @ {v.get('sibling_entry_va')}")
				lines.append(f"\t    candidates (call before each error-check): {v.get('candidates')}")
				lines.append(f"\t    target = {v.get('func_va')}  (picked: {v.get('picked')})")
			elif v:
				lines.append(f"\tLocated via {v.get('method')}: {v}")
			lines.append(f"\tFunction start (hook/patch addr): {r.get('function_start_va', r.get('prologue_va'))} via {r.get('prologue_method')}")
			if r.get("signature_from") in ("match", "auto-body-site") and r.get("signature_va") != r.get("function_start_va"):
				lines.append(f"\tSignature taken at: {r.get('signature_va')} (distinctive body site, not the entry)")
			lines.append(f"\tUnique (as FindPattern searches it): {r.get('unique')} ({r.get('match_count')} match)")
			vo = r.get("volatile_offsets")
			if vo:
				lines.append(f"\tConcrete bytes (a call/rip displacement at offset(s) {vo} is version-specific; re-derived each build)")
			for n in r.get("notes", []):
				lines.append(f"\tNote: {n}")
			lines.append(f"\tIDA pattern: {r['ida_pattern']}")
			lines.append("**/")
			lines.append(f"// {kver}")
			lines.append(f"STATIC CONST UINT8 {arr}[] = {{")
			body = ", ".join(f"0x{b:02X}" for b in r["_c_array"])
			lines.append("\t" + body)
			lines.append("};\n")
	with open(path, "w") as f:
		f.write("\n".join(lines))

def emit_json(results, path, kver):
	clean = {}
	for tgt, fns in results.items():
		clean[tgt] = []
		for r in fns:
			rr = {k: v for k, v in r.items() if not k.startswith("_")}
			clean[tgt].append(rr)
	with open(path, "w") as f:
		json.dump({"kernel": kver,
				"generated": datetime.now(timezone.utc).isoformat(),
				"results": clean}, f, indent=2)


# ============================================================================
#  Analysis driver
# ============================================================================

def analyze(config, files, outdir, kver):
	results = {}
	for tname, t in config["targets"].items():
		path = files.get(tname)
		if not path or not os.path.exists(path):
			warn(f"{tname}: binary not available, skipping")
			continue
		info(f"analysing {tname} ({path})")
		info(f"  type: {describe_binary(path)}")
		try:
			image = Image(path, t.get("format", "elf"))
		except Exception as e:
			err(f"{tname}: parse failed: {e}")
			continue
		execs = [s for s in image.segments if s.execu]
		if image.fmt != "raw":
			if execs:
				dbg(f"exec sections: " + ", ".join(
					f"{s.name}@{hex(s.va)}(+{s.size:#x})" for s in execs))
			else:
				warn(f"  no sections flagged executable; objdump -d will decide")
		insns = disassemble(image)
		ordered = sorted_insns(insns)
		info(f"  {len(ordered)} instructions, {len(image.segments)} segments")
		if not ordered:
			warn(f"  {tname}: nothing to analyse (no instructions) - skipping functions")
			results[tname] = [{"name": fn["name"], "status": "no-disasm",
							"description": fn.get("description", "")}
							for fn in t["functions"]]
			continue
		cfg = {"sig_bytes": t.get("sig_bytes", config.get("sig_bytes", 24)),
			"sig_bytes_max": t.get("sig_bytes_max", config.get("sig_bytes_max", 96)),
			"prologue_mode": t.get("prologue_mode", "auto")}
		fns = []
		for fn in t["functions"]:
			r = resolve_function(image, insns, ordered, fn, cfg)
			if r["status"] == "ok":
				v = r.get("via", {}) or {}
				how = v.get("method", "?")
				detail = v.get("xref_va") or v.get("seed_va") or v.get("func_va") or ""
				ok(f"  {fn['name']}: {r['sig_bytes']}B unique={r['unique']} "
				f"@ {r['prologue_va']}  (via {how} {detail})")
			else:
				warn(f"  {fn['name']}: {r['status']}")
			fns.append(r)
		results[tname] = fns
	jpath = os.path.join(outdir, "signatures.json")
	cpath = os.path.join(outdir, "UtilsSignatures.generated.h")
	emit_json(results, jpath, kver)
	emit_c_header(results, cpath, kver)
	ok(f"report  -> {jpath}")
	ok(f"C header -> {cpath}")
	return results


# ============================================================================
#  main
# ============================================================================

def load_config(args):
	if args.config:
		with open(args.config) as f:
			return json.load(f)
	return json.loads(json.dumps(DEFAULT_CONFIG))  # deep copy

def main():
	ap = argparse.ArgumentParser(
		description="Boot signature extractor for the Antarctic UEFI bootkit research environment.")
	ap.add_argument("--config", help="external JSON config (defaults to the embedded one)")
	ap.add_argument("--write-config", metavar="FILE",
					help="dump the embedded JSON config and exit")
	ap.add_argument("--analysis-dir", help="output / analysis folder")
	ap.add_argument("--no-collect", action="store_true",
					help="skip dumping; analyse files already in the analysis dir")
	ap.add_argument("--file", action="append", default=[], metavar="NAME=PATH",
					help="use an explicit binary, e.g. --file vmlinux=/path/vmlinux (repeatable)")
	ap.add_argument("--kver", help="target a specific kernel version instead of `uname -r`")
	ap.add_argument("--debug", action="store_true",
					help="verbose diagnostics (objdump commands, xref search, sections)")
	args = ap.parse_args()

	global DEBUG
	DEBUG = args.debug

	if args.write_config:
		with open(args.write_config, "w") as f:
			json.dump(DEFAULT_CONFIG, f, indent=2)
		ok(f"config written to {args.write_config}")
		return

	config = load_config(args)
	outdir = args.analysis_dir or config.get("analysis_dir", "ABR_Signature_Analysis")
	os.makedirs(outdir, exist_ok=True)

	explicit = {}
	for spec in args.file:
		if "=" in spec:
			k, v = spec.split("=", 1)
			explicit[k] = v

	kver = args.kver or os.uname().release
	if args.no_collect or explicit:
		files = {}
		for tname in config["targets"]:
			if tname in explicit:
				files[tname] = explicit[tname]
			else:
				# probe conventional names in the analysis dir
				for cand in (f"{tname}.efi", f"{tname}-{kver}", tname,
							"grubx64.efi" if tname == "grubx64" else None,
							f"vmlinuz-{kver}" if tname == "vmlinuz" else None,
							f"vmlinux-{kver}" if tname == "vmlinux" else None):
					if cand and os.path.exists(os.path.join(outdir, cand)):
						files[tname] = os.path.join(outdir, cand)
						break
	else:
		if os.geteuid() != 0:
			warn("collection usually needs root (ESP mount). Re-run with sudo, or use --no-collect / --file.")
		files = collect(config, outdir, kver)

	analyze(config, files, outdir, kver)
	relax_permissions(outdir)


if __name__ == "__main__":
	main()
