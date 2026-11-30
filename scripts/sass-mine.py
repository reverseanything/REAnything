#!/usr/bin/env python3
"""sass-mine — NVIDIA SASS (GPU machine code) inventory + disassembly.

REA's own doc (docs/gpu-code-objects.md) puts SASS disassembly
outside its coverage: "GPU execution, SASS disassembly and host
launch correlation remain outside coverage." This miner is the
fill: it inventories the SASS code sections of a CUDA cubin or
fatbin in pure Python, and disassembles them when a real SASS
decoder is available — `nvdisasm` (CUDA Toolkit, or the free
`nvidia-cuda-nvdisasm` pip wheel) or `cuobjdump -sass` (CUDA
Toolkit). Without a decoder it still reports the inventory and
the exact install command; it never invents instructions.

What it reads (never executes, never launches a kernel):
  * a standalone CUBIN (ELF, e_machine = EM_CUDA 190),
  * a CUDA fatbinary container (magic 0xba55ed50) holding CUBIN
    entries, each with its SM target,
  * an ELF carrying `.nv_fatbin` sections (embedded fatbins).

Per cubin it lists the `.text.*` SASS sections (offset, size),
the kernels (from `.nv.info.<kernel>`), and — when decoded —
per-function instruction counts and a mnemonic histogram.

Verified on a real sm_80 cubin built with ptxas from a 5-line
PTX kernel of our own (see examples/make-test-cubin.py):
1 cubin, 1 SASS section (384 bytes), 1 kernel, 24 instructions
decoded by nvdisasm 13.5 (10 NOP, 4 IMAD, 3 MOV, 2 LDG, ...).

Usage:
    python3 scripts/sass-mine.py <file.cubin|file.fatbin|file.elf>
    python3 scripts/sass-mine.py <file> --out report.md
"""

import argparse
import glob
import hashlib
import os
import re
import struct
import subprocess
import sys
import sysconfig
import tempfile

FATBIN_MAGIC = 0xBA55ED50
EM_CUDA = 190
SHF_EXECINSTR = 0x4

FUNC_RE = re.compile(r"^\s*Function\s*:\s*(\S+)\s*$")
# nvdisasm prints the function as a bare label (`add_kernel:`) after
# the `.text.<name>:` line; `.L_*` local labels start with a dot and
# are excluded by the leading-letter class.
LABEL_RE = re.compile(r"^([A-Za-z_][\w.$]*):\s*$")
INSTR_RE = re.compile(r"^\s*/\*[0-9a-fA-F]+\*/\s+(\S+)")
TARGET_RE = re.compile(r"\.target\s+(sm_\d+[a-z]*)")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_nvdisasm():
    """nvdisasm: PATH, then the pip wheel location, then the dev-VM tools dir."""
    import shutil
    p = shutil.which("nvdisasm")
    if p:
        return ("nvdisasm", p)
    try:
        purelib = sysconfig.get_paths()["purelib"]
        for cand in glob.glob(os.path.join(
                purelib, "nvidia", "cu*", "bin", "nvdisasm")):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return ("nvdisasm", cand)
    except Exception:
        pass
    cand = os.path.expanduser(
        "~/workspace/app-venture/tools/cuda/nvidia/cu13/bin/nvdisasm")
    if os.path.isfile(cand) and os.access(cand, os.X_OK):
        return ("nvdisasm", cand)
    return (None, None)


def find_cuobjdump():
    import shutil
    p = shutil.which("cuobjdump")
    return ("cuobjdump", p) if p else (None, None)


# --- ELF64 (little-endian) ---------------------------------------

def parse_elf_sections(data):
    """Return (machine, [(name, type, flags, offset, size, link, info)])."""
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF")
    machine = struct.unpack_from("<H", data, 18)[0]
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if shoff == 0 or shnum == 0 or shoff + shnum * shentsize > len(data):
        raise ValueError("no section headers")
    secs = []
    for i in range(shnum):
        off = shoff + i * shentsize
        vals = struct.unpack_from("<IIQQQQIIQQ", data, off)
        secs.append(vals)
    str_off = secs[shstrndx][4]

    def name(n):
        end = data.index(b"\x00", str_off + n)
        return data[str_off + n:end].decode("utf-8", "replace")

    return machine, [(name(s[0]), s[1], s[2], s[4], s[5], s[6], s[7])
                     for s in secs]


def cubin_inventory(data, origin):
    """Inventory one cubin ELF blob. Returns a dict or raises ValueError."""
    machine, secs = parse_elf_sections(data)
    if machine != EM_CUDA:
        raise ValueError(f"ELF machine {machine} is not EM_CUDA (190)")
    sass = []
    kernels = []
    for (nm, typ, flags, off, size, link, info) in secs:
        if nm.startswith(".text.") and flags & SHF_EXECINSTR:
            sass.append({"section": nm, "offset": off, "size": size})
        if nm.startswith(".nv.info.") and len(nm) > len(".nv.info."):
            kernels.append(nm[len(".nv.info."):])
    return {"origin": origin, "machine": machine, "sections": secs,
            "sass": sass, "kernels": kernels,
            "sass_bytes": sum(s["size"] for s in sass)}


# --- fatbin container --------------------------------------------

def parse_fatbin(data):
    """Parse a fatbinary container. Returns a list of cubin dicts."""
    if len(data) < 16:
        raise ValueError("file too small for a fatbin header")
    magic, _ver, hdr_size = struct.unpack_from("<IHH", data, 0)
    if magic != FATBIN_MAGIC:
        raise ValueError("not a fatbin container")
    payload_len = struct.unpack_from("<Q", data, 8)[0]
    cubins = []
    pos = hdr_size
    end = min(len(data), 16 + payload_len) if payload_len else len(data)
    idx = 0
    while pos + 64 <= end:
        kind, _ver2, ehdr, padded = struct.unpack_from("<HHIQ", data, pos)
        enc_size = struct.unpack_from("<I", data, pos + 16)[0]
        sm = struct.unpack_from("<I", data, pos + 28)[0]
        flags = struct.unpack_from("<Q", data, pos + 40)[0]
        if kind == 0 and ehdr == 0 and padded == 0:
            break
        if kind == 2:  # CUBIN
            payload_off = pos + ehdr
            size = enc_size if (flags & 0xB000) else padded
            blob = data[payload_off:payload_off + size]
            try:
                inv = cubin_inventory(blob, f"fatbin entry {idx} (sm_{sm})")
                inv["sm"] = sm
                inv["compressed"] = bool(flags & 0xB000)
                inv["_blob"] = blob
                cubins.append(inv)
            except ValueError as e:
                cubins.append({"origin": f"fatbin entry {idx} (sm_{sm})",
                               "error": str(e), "sm": sm,
                               "compressed": bool(flags & 0xB000)})
        pos += ehdr + padded
        idx += 1
    return cubins


def find_fatbins_in_elf(data):
    """Embedded fatbins: .nv_fatbin sections of a host ELF."""
    _machine, secs = parse_elf_sections(data)
    out = []
    for (nm, _typ, _flags, off, size, _link, _info) in secs:
        if nm in (".nv_fatbin", ".hip_fatbin"):
            out.append((nm, data[off:off + size]))
    return out


# --- SASS decode -------------------------------------------------

def decode_cubin(blob, tool, tool_path):
    """Run nvdisasm / cuobjdump on one cubin blob. Returns (arch, funcs)."""
    with tempfile.NamedTemporaryFile(suffix=".cubin", delete=False) as tf:
        tf.write(blob)
        tmp = tf.name
    try:
        if tool == "nvdisasm":
            cmd = [tool_path, "-c", tmp]
        else:
            cmd = [tool_path, "-sass", tmp]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        text = p.stdout + p.stderr
    finally:
        os.unlink(tmp)
    arch = None
    m = TARGET_RE.search(text)
    if m:
        arch = m.group(1)
    funcs = {}
    cur = None
    for line in text.splitlines():
        fm = FUNC_RE.match(line) or LABEL_RE.match(line)
        if fm:
            cur = fm.group(1)
            funcs.setdefault(cur, {"instructions": 0, "mnemonics": {}})
            continue
        im = INSTR_RE.match(line)
        if im and cur is not None:
            mnem = im.group(1).rstrip(";").split(".")[0]
            funcs[cur]["instructions"] += 1
            funcs[cur]["mnemonics"][mnem] = \
                funcs[cur]["mnemonics"].get(mnem, 0) + 1
    return arch, funcs


# --- main ----------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(
        description="SASS inventory + disassembly for CUDA cubins/fatbins.")
    ap.add_argument("target", help="cubin, fatbin, or ELF with .nv_fatbin")
    ap.add_argument("--out", help="write the report to this file")
    args = ap.parse_args()

    data = open(args.target, "rb").read()
    size = len(data)
    digest = sha256_file(args.target)
    cubins = []
    container = None
    errors = []
    if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == FATBIN_MAGIC:
        container = "fatbin"
        try:
            cubins = parse_fatbin(data)
        except ValueError as e:
            errors.append(str(e))
    elif data[:4] == b"\x7fELF":
        try:
            machine, _secs = parse_elf_sections(data)
        except ValueError as e:
            print(f"sass-mine: {e}", file=sys.stderr)
            return 1
        if machine == EM_CUDA:
            container = "cubin (standalone ELF)"
            try:
                inv = cubin_inventory(data, "standalone cubin")
                inv["_blob"] = data
                cubins = [inv]
            except ValueError as e:
                errors.append(str(e))
        else:
            container = "host ELF"
            try:
                for nm, blob in find_fatbins_in_elf(data):
                    try:
                        cubins.extend(parse_fatbin(blob))
                    except ValueError as e:
                        errors.append(f"{nm}: {e}")
            except ValueError as e:
                errors.append(str(e))
    else:
        print("sass-mine: not a fatbin, cubin, or ELF file", file=sys.stderr)
        return 1

    if not cubins:
        print("sass-mine: no CUBIN found in target"
              + (f" ({'; '.join(errors)})" if errors else ""),
              file=sys.stderr)
        return 1

    tool, tool_path = find_nvdisasm()
    if tool is None:
        tool, tool_path = find_cuobjdump()
    tool_version = None
    if tool_path:
        p = subprocess.run([tool_path, "--version"],
                           capture_output=True, text=True, timeout=30)
        tool_version = (p.stdout + p.stderr).strip().splitlines()
        tool_version = tool_version[0] if tool_version else tool

    # Decode each cubin that has SASS sections.
    decoded_total = 0
    for c in cubins:
        c["decode"] = None
        c["arch"] = c.get("sm") and f"sm_{c['sm']}" or None
        if tool_path and not c.get("error") and c.get("sass"):
            blob = c.get("_blob")
            if blob is not None:
                arch, funcs = decode_cubin(blob, tool, tool_path)
                c["decode"] = {"arch": arch, "functions": funcs}
                if arch:
                    c["arch"] = arch
                decoded_total += sum(f["instructions"]
                                     for f in funcs.values())

    L = []
    L.append(f"# SASS mine — {os.path.basename(args.target)}")
    L.append("")
    L.append("> Behaviour research only. Inventory of GPU code you own or")
    L.append("> are authorized to examine. Nothing is executed, no kernel")
    L.append("> is launched. SASS disassembly needs `nvdisasm` or")
    L.append("> `cuobjdump -sass` (CUDA Toolkit, free) — without one,")
    L.append("> this report is inventory only and says so.")
    L.append("")
    L.append("| Field | Value |")
    L.append("|---|---|")
    L.append(f"| Size | {size:,} bytes |")
    L.append(f"| SHA-256 | `{digest}` |")
    L.append(f"| Container | {container} |")
    L.append(f"| CUBINs | {len(cubins)} |")
    L.append(f"| SASS sections | {sum(len(c.get('sass', [])) for c in cubins)} |")
    L.append(f"| SASS bytes | {sum(c.get('sass_bytes', 0) for c in cubins):,} |")
    L.append(f"| Kernels | {sum(len(c.get('kernels', [])) for c in cubins)} |")
    L.append(f"| Decoded instructions | {decoded_total} |")
    if tool:
        L.append(f"| Decoder | {tool} ({tool_version}) |")
    else:
        L.append("| Decoder | absent — inventory only (see Limitations) |")
    L.append("")
    for c in cubins:
        L.append(f"## CUBIN — {c.get('origin', '?')} [LAYOUT]")
        L.append("")
        if c.get("error"):
            L.append(f"- Error: {c['error']}")
            L.append("")
            continue
        if c.get("compressed"):
            L.append("- Entry is compressed — the inner ELF is not "
                     "inventoried without decompression.")
            L.append("")
        L.append("| Kernel | SASS section | Offset | Size |")
        L.append("|---|---|---|---|")
        sass_by_kernel = {s["section"][len(".text."):]: s
                          for s in c.get("sass", [])}
        for k in c.get("kernels", []):
            s = sass_by_kernel.get(k)
            if s:
                L.append(f"| `{k}` | `{s['section']}` | {s['offset']:#x} "
                         f"| {s['size']} |")
            else:
                L.append(f"| `{k}` | — | — | — |")
        for s in c.get("sass", []):
            if s["section"][len(".text."):] not in c.get("kernels", []):
                L.append(f"| — | `{s['section']}` | {s['offset']:#x} "
                         f"| {s['size']} |")
        L.append("")
        dec = c.get("decode")
        if dec:
            L.append("## Decoded SASS [DEC-TARGET]")
            L.append("")
            L.append(f"- Arch: `{dec['arch'] or c.get('arch') or 'unknown'}`")
            L.append("")
            L.append("| Function | Instructions | Top mnemonics |")
            L.append("|---|---|---|")
            for fn, fd in dec["functions"].items():
                top = ", ".join(
                    f"{m}×{n}" for m, n in sorted(
                        fd["mnemonics"].items(), key=lambda kv: -kv[1])[:5])
                L.append(f"| `{fn}` | {fd['instructions']} | {top} |")
            L.append("")
        elif tool is None:
            L.append("- Not decoded: no `nvdisasm` or `cuobjdump` found.")
            L.append("")
    L.append("## Limitations")
    L.append("")
    L.append("- Instruction counts and mnemonics come from the decoder's")
    L.append("  output (cuobjdump `Function :` headers or nvdisasm")
    L.append("  `name:` labels, plus `/*addr*/` lines); the miner does")
    L.append("  not decode SASS encodings itself.")
    L.append("- A standalone cubin's SM target is only known after a")
    L.append("  decode (the ELF header carries no arch); fatbin entries")
    L.append("  carry it in the entry header.")
    L.append("- Compressed fatbin entries are listed, not inventoried.")
    if tool is None:
        L.append("- To decode, install the CUDA Toolkit (free,")
        L.append("  developer.nvidia.com/cuda-downloads) or the pip")
        L.append("  wheel: `pip install nvidia-cuda-nvdisasm`.")
    text = "\n".join(L) + "\n"
    if args.out:
        with open(args.out, "w") as f:
            f.write(text)
        print(f"sheet written to {args.out} "
              f"({len(cubins)} cubin(s), {decoded_total} instructions)")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
