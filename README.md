# ***🧭 Linux Boot Signature Extractor: Auto-Deriving Hook Signatures Across the Boot Chain***



![Black Hat Europe 2026](https://img.shields.io/badge/Black%20Hat%20Europe%202026-Briefings-black?style=for-the-badge)
![Antarctic](https://img.shields.io/badge/Antarctic-Companion%20Tool-blue?style=for-the-badge&logo=linux)
![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)



<p align="center">
	<img src="Images/Analysis.png">
</p>



<p align="center">
	<i>
		Linux Boot Signature Extractor dumps the boot-chain binaries from a running machine, relocates a configured set of target functions by logic and strings instead of fragile byte patterns, and regenerates up-to-date C signatures plus the exact entry address each hook or patch will land on.
	</i>
</p>



---
---
---



## ***📑 Table of Contents***

* [What is this?](#WhatIsThis)
* [Location Pipeline](#LocationPipeline)
* [Targets](#Targets)

---

* [Getting Started](#GettingStarted)
* [Output](#Output)
* [Using the Output in the Bootkit](#Integration)

---

* [Concrete Signatures](#ConcreteSignatures)
* [Adding a Function](#AddingAFunction)
* [Notes & Caveats](#Notes)

---

* [Research & Case Studies](#research)



---
---
---



<div id='WhatIsThis'/>

## ***📘 What is this?***

A UEFI bootkit that hooks GRUB and the Linux kernel has to locate its targets inside `grubx64.efi`, `vmlinuz` and `vmlinux`, and derive each function's entry point with a backward scan (`endbr64` for the CET-marked GRUB and decompressor stub, `push rbp` for the kernel).

The problem is that every `grub` or `linux-image` update recompiles those binaries and shifts every offset, so hardcoded byte signatures rot on the next `apt upgrade`. Re-deriving them by hand in IDA after each bump is slow and error-prone, and there are far too many GRUB and kernel builds in the wild to maintain a static pattern per version.

***Linux Boot Signature Extractor automates the entire loop.***

Point it at the booted machine and it collects the three binaries, relocates each function, verifies uniqueness exactly as the bootkit's matcher will, and regenerates the signature header for *this* build. It was written as the signature companion for the [Antarctic](https://github.com/TheMalwareGuardian/Antarctic) Linux UEFI bootkit, but the approach is general.

The core idea is to stop relying on byte patterns and locate functions the way a human reverse engineer does: by the symbols, strings and call-graph relationships that survive a rebuild, falling back to a byte pattern only as a last resort.



---
---
---



<div id='LocationPipeline'/>

## ***🔁 Location Pipeline***

Each target is resolved through an **anchor pipeline**, best method first. A target falls through to the next method only if the previous one fails.

```text
		Target Function
				|
				v
	1. symbol   (exact, by name)
				|  (fail)
				v
	2. string   (xref to a string inside the function)
				|  (fail)
				v
	3. call_graph  (caller + sibling, by structure)
				|  (fail)
				v
	4. seed_bytes  (byte pattern, last resort)
				|
				v
	Backward scan -> prologue (endbr64 / push rbp)
				|
				v
	Entry address (hook / patch target)
```

### ***🏷️ 1. Symbol***

GRUB embeds a `{name -> address}` table to resolve module symbols. For an exported function this gives the entry address *by name*, exactly, with no byte pattern and independent of version.

### ***🔤 2. String***

Find a reference string that lives **inside** the target function, then the instruction that references it:

- rip-relative `lea` / `mov` (`string-xref`)
- an absolute immediate address (`string-absref`: `movabs reg,imm64` in EFI PEs; sign-extended `mov reg,imm32` in the `-mcmodel=kernel` vmlinux)
- a data pointer slot holding the string VA (indirect)

The string must be inside the target. A string that only lives in a neighbouring helper would anchor the wrong function.

### ***🕸️ 3. Call Graph***

Reach a string-less function through a string-locatable **caller** plus a **sibling** error-check, picking the call site by call-graph structure. Used for the ZSTD decompressor, which carries no string of its own.

### ***🧩 4. Seed Bytes***

A body byte pattern. ***Last-resort fallback only.*** It runs solely when every logic/string anchor above fails, and the report records `via seed-bytes` so a fragile match is obvious when testing a new version.

Once anchored *anywhere* inside the function, the entry point is found exactly as the bootkit does it: a backward byte scan (≤ `0x2000` bytes) for that binary's prologue marker. The reported `function_start_va` is the address the bootkit will hook or patch.



---
---
---



<div id='Targets'/>

## ***🎯 Targets***

The default configuration resolves five functions across the boot chain:

| Binary | Function | Located via | Purpose |
|---|---|---|---|
| `grubx64.efi` | `grub_efi_start_image` | symbol | UEFI `StartImage()` - interception point for every EFI image GRUB launches |
| `grubx64.efi` | `grub_verifiers_open` | string | Entry of the verifier chain (shim lock under Secure Boot) - patch point to bypass signature checks |
| `vmlinuz` | `zstd_decompress_dctx` | call-graph | ZSTD decompressor wrapper - hook to reach the decompressed vmlinux in memory before any kernel code runs |
| `vmlinuz` | `__unzstd` | string | Higher-level ZSTD wrapper - earlier interception point than `zstd_decompress_dctx` |
| `vmlinux` | `module_sig_check` | string | Verifies every LKM signature - patch (`xor eax,eax; ret`) to accept unsigned modules even with `CONFIG_MODULE_SIG_FORCE` |

New targets are added through the embedded `DEFAULT_CONFIG` or an external `--config` JSON (see [Adding a Function](#AddingAFunction)).



---
---
---



<div id='GettingStarted'/>

## ***💻 Getting Started***

### ***📦 Requirements***

- Linux, Python 3.8+
- `binutils` (`objdump`) - the only disassembly engine; ***no pip dependencies***
- `extract-vmlinux` (auto-located from kernel headers, or fetched if absent) to carve `vmlinux` from `vmlinuz`
- `root` for collection (mounting and reading the ESP and `/boot`)

Pure-Python ELF64 / PE32+ / raw parsing - nothing to install beyond binutils.

### ***⚙️ Usage***

```bash
# Collect from the running machine and analyse (needs root for the ESP)
sudo python3 Boot_Signature_Extractor.py

# Re-analyse binaries already in the analysis dir (no root needed)
python3 Boot_Signature_Extractor.py --no-collect

# Point at explicit files
python3 Boot_Signature_Extractor.py --file vmlinux=./vmlinux --file grubx64=./grubx64.efi

# Custom target set
python3 Boot_Signature_Extractor.py --config my.json
python3 Boot_Signature_Extractor.py --write-config my.json   # dump the built-in config
```

| Flag | Effect |
|---|---|
| `--no-collect` | Skip dumping; analyse files already present in the analysis dir |
| `--file NAME=PATH` | Use an explicit binary (repeatable) |
| `--config FILE` | Load an external JSON target config |
| `--write-config FILE` | Write the embedded config to a file and exit |
| `--analysis-dir DIR` | Output / analysis folder (default `ABR_Signature_Analysis`) |
| `--kver VERSION` | Target a specific kernel version instead of `uname -r` |
| `--debug` | Verbose diagnostics (objdump commands, xref search, section map) |



---
---
---



<div id='Output'/>

## ***📂 Output***

Written to the analysis directory (default `ABR_Signature_Analysis/`):

- ***`signatures.json`*** - machine-readable report: how each function was located, the entry address, uniqueness, the concrete bytes, and the diagnostic reasoning chain.
- ***`UtilsSignatures.generated.h`*** - ready-to-paste C arrays for the bootkit.

Example entry:

```c
/**
	Signature for [vmlinuz] zstd_decompress_dctx
	Located via call-graph (string-only, no byte pattern):
		caller  'Out of memory while allocating zstd_dct' -> function @ 0xf6e680
		sibling 'ZSTD decompressor ran out of memory'     -> error reporter @ 0xf527e0
		candidates (call before each error-check): ['0xf68170', '0xf6cb70']
		target = 0xf6cb70  (picked: last error-check)
	Function start (hook/patch addr): 0xf6cb70 via endbr64 back-scan
	Unique (as FindPattern searches it): True (1 match)
**/
STATIC CONST UINT8 Global_UtilsSignatures_Signature_Vmlinuz_ZstdDecompressDctx[] = {
	0xE8, 0xE9, 0xF7, 0xFF, 0xFF, 0x48, 0x83, 0xC4, 0x30, 0x5B, 0xC3, 0x0F, 0x1F, 0x00
};
```



---
---
---



<div id='Integration'/>

## ***🔗 Using the Output in the Bootkit***

The generated arrays plug straight into the Antarctic workflow:

```text
FindPattern(image, signature)
		|
		v
Byte inside the target function
		|
		v
FindStartAddressLinux / FindStartAddressLinuxKernel
(backward scan -> endbr64 / push rbp)
		|
		v
Function entry  ==  function_start_va
		|
		v
	Hook / Patch
```

1. `FindPattern(image, signature)` locates a byte in the target function.
2. `FindStartAddressLinux` / `FindStartAddressLinuxKernel` back-scans to the prologue - the same scan this tool reports as `function_start_va`.
3. Hook or patch at that entry.

Because the tool measures uniqueness the way `FindPattern` searches (0xCC = wildcard), a signature reported as unique is unique for the bootkit too.



---
---
---



<div id='ConcreteSignatures'/>

## ***🧬 Concrete Signatures***

Signatures are emitted as ***concrete, version-specific bytes*** and are re-derived on every run. A volatile call/rip displacement is reported (`volatile_offsets`) but kept concrete rather than wildcarded, because:

- The bootkit's `FindPattern` treats any `0xCC` byte in a pattern array as a ***wildcard***. Wildcarding a call displacement (`E8 CC CC CC CC ...`) can silently make a pattern match more than one place and send the hook to the wrong function.
- Since the tool regenerates per build, a concrete displacement is never stale in practice, and it stays unambiguous.

Uniqueness is therefore measured ***exactly as `FindPattern` searches the array*** - any literal `0xCC` byte counted as a wildcard. If a concrete window happens to contain a real `0xCC`, the tool grows the window until the match is unique even so.



---
---
---



<div id='AddingAFunction'/>

## ***➕ Adding a Function***

Edit `DEFAULT_CONFIG` (or an external `--config` JSON). A target needs a name, a description, and one or more anchors:

```python
{
	"name": "my_function",
	"description": "What it does / why it is a hook target.",
	"strings": ["a string that lives inside the function"],  # preferred
	"seed_bytes": "48 89 F9 49 89 D0",                        # optional fallback
	"prologue": "endbr64",                                    # or "push_rbp"
}
```

Prefer a string that is referenced ***from inside*** the target. A string that only lives in a neighbouring helper will anchor the wrong function - for that case use a `call_graph` anchor (see `zstd_decompress_dctx` in the config).



---
---
---



<div id='research'/>

## ***📚 Research & Case Studies***

This tool is part of a broader body of UEFI boot-chain research and exploit development.

### ***🧊 Antarctic***

[***Antarctic: Linux UEFI Bootkit Framework***](https://github.com/TheMalwareGuardian/Antarctic)

The first public Linux UEFI bootkit framework, and the project this signature extractor was built to support. It hooks GRUB and the Linux kernel across the boot chain using the signatures and entry addresses this tool regenerates.

### ***🦣 Behemoth***

[***Behemoth: Hunting UEFI Firmware Vulnerabilities Across the Boot Chain***](https://github.com/TheMalwareGuardian/Behemoth)

A Ghidra-based UEFI vulnerability research framework that builds its knowledge directly from EDK2 source, reconstructs firmware semantics, hunts for security-relevant behaviors, and assists the researcher in investigating potential vulnerabilities.

### ***🧪 Bootkits & Rootkits Development Environment***

[***Bootkits & Rootkits Development Environment***](https://github.com/TheMalwareGuardian/Bootkits-Rootkits-Development-Environment)

The development environment for building, compiling, and debugging bootkits and rootkits, including the setup scripts used to prepare the toolchain and test machines that this signature extractor runs against.

### ***🔬 UEFI Vulnerability Research and Exploit Development***

[***UEFI Vulnerability Research and Exploit Development***](https://github.com/TheMalwareGuardian/UEFI-Vulnerability-Research-and-Exploit-Development)

A collection of UEFI vulnerability research covering real vulnerabilities, reverse engineering, vulnerability discovery, and exploit development.

### ***🎯 Bring Your Own Vulnerable UEFI Application***

[***Awesome Bring Your Own Vulnerable UEFI Application***](https://github.com/TheMalwareGuardian/Awesome-Bring-Your-Own-Vulnerable-UEFI-Application)

A curated collection of resources focused on UEFI vulnerabilities, bringing together research, write-ups, vulnerable applications, exploitation techniques, and other material useful for studying vulnerability discovery and exploitation in the UEFI ecosystem.
