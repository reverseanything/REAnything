#!/usr/bin/env python3
"""Build the SASS test cubin: a real sm_80 cubin from a 5-line PTX kernel.

The PTX source below is ours (add two ints, store the result). It is
assembled with ptxas from the CUDA Toolkit — or from the free
`nvidia-cuda-nvcc` pip wheel, which ships ptxas:

    pip install nvidia-cuda-nvcc   # provides ptxas (and nvcc, fatbinary)

The builder looks for ptxas on PATH, then in the pip wheel location
(site-packages/nvidia/cu*/bin/ptxas), then in the dev-VM tools dir
(~/workspace/app-venture/tools/cuda/nvidia/cu13/bin/ptxas).

The committed fixture `tests/tiny-sm80.cubin` (3,240 bytes) is the
output of this builder: 1 cubin, 1 SASS section (384 bytes),
1 kernel (`add_kernel`), 24 instructions when decoded with
nvdisasm 13.5. Rebuild it any time with:

    python3 examples/make-test-cubin.py --out tests/tiny-sm80.cubin

A matching fatbin (for the fatbin branch) is built with:

    fatbinary --create tiny.fatbin \\
        --image3 kind=elf,sm=80,file=tiny-sm80.cubin --compress-mode none
"""

import argparse
import glob
import os
import shutil
import subprocess
import sys
import sysconfig

PTX = """// Tiny PTX kernel: add two ints, store the result.
// Written for this fixture (sm_80). No NVIDIA code.
.version 8.3
.target sm_80
.address_size 64

.visible .entry add_kernel(
\t.param .u64 add_kernel_param_0,
\t.param .u64 add_kernel_param_1,
\t.param .u64 add_kernel_param_2
)
{
\t.reg .s32 \t%r<4>;
\t.reg .b64 \t%rd<7>;

\tld.param.u64 \t%rd1, [add_kernel_param_0];
\tld.param.u64 \t%rd2, [add_kernel_param_1];
\tld.param.u64 \t%rd3, [add_kernel_param_2];
\tld.global.s32 \t%r1, [%rd1];
\tld.global.s32 \t%r2, [%rd2];
\tadd.s32 \t%r3, %r1, %r2;
\tst.global.s32 \t[%rd3], %r3;
\tret;
}
"""


def find_ptxas():
    p = shutil.which("ptxas")
    if p:
        return p
    try:
        purelib = sysconfig.get_paths()["purelib"]
        for cand in glob.glob(os.path.join(
                purelib, "nvidia", "cu*", "bin", "ptxas")):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    except Exception:
        pass
    cand = os.path.expanduser(
        "~/workspace/app-venture/tools/cuda/nvidia/cu13/bin/ptxas")
    if os.path.isfile(cand) and os.access(cand, os.X_OK):
        return cand
    return None


def main():
    ap = argparse.ArgumentParser(description="Build the SASS test cubin.")
    ap.add_argument("--out", default="tests/tiny-sm80.cubin",
                    help="output .cubin path")
    args = ap.parse_args()
    ptxas = find_ptxas()
    if not ptxas:
        print("make-test-cubin: no ptxas found. Install the CUDA Toolkit",
              file=sys.stderr)
        print("  (free) or: pip install nvidia-cuda-nvcc", file=sys.stderr)
        return 1
    tmp = args.out + ".ptx"
    with open(tmp, "w") as f:
        f.write(PTX)
    p = subprocess.run([ptxas, "-arch=sm_80", tmp, "-o", args.out],
                       capture_output=True, text=True)
    os.unlink(tmp)
    if p.returncode != 0:
        print(f"make-test-cubin: ptxas failed:\n{p.stdout}{p.stderr}",
              file=sys.stderr)
        return 1
    import hashlib
    d = open(args.out, "rb").read()
    print(f"wrote {args.out} ({len(d):,} bytes, "
          f"sha256 {hashlib.sha256(d).hexdigest()[:16]}…)")
    print("cross-check: run `python3 scripts/sass-mine.py "
          f"{args.out}` — expect 1 cubin, 1 SASS section (384 bytes), "
          "1 kernel, 24 instructions with nvdisasm")
    return 0


if __name__ == "__main__":
    sys.exit(main())
