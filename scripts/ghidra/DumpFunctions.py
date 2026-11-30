# -*- coding: utf-8 -*-
# DumpFunctions.py - GhidraScript for scripts/ghidra-mine.py
# @author REAnything
# @category Analysis
#
# Dumps the function inventory of the current program to a text file
# (path = first script argument), one line per function:
#   name|address|size
# then decompiles the largest function and writes its signature line
# and decompiled line count:
#   DECOMPILED|<signature>|<lines>
#
# Run via analyzeHeadless -postScript, never by hand in the GUI.

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

out_path = getScriptArgs()[0]
fm = currentProgram.getFunctionManager()
funcs = list(fm.getFunctions(True))

with open(out_path, "w") as out:
    for f in funcs:
        out.write("%s|%s|%d\n" % (f.getName(), f.getEntryPoint(), f.getBody().getNumAddresses()))
    if funcs:
        biggest = max(funcs, key=lambda f: f.getBody().getNumAddresses())
        decomp = DecompInterface()
        decomp.openProgram(currentProgram)
        res = decomp.decompileFunction(biggest, 60, ConsoleTaskMonitor())
        if res and res.getDecompiledFunction():
            code = res.getDecompiledFunction().getC()
            # first real code line is the signature; Ghidra often leads
            # with blank lines or /* WARNING ... */ comments
            sig = next((l.strip() for l in code.split("\n")
                        if l.strip() and not l.strip().startswith("/*")
                        and "(" in l), "?")
            out.write("DECOMPILED|%s|%d\n" % (sig, code.count("\n")))
        decomp.dispose()
