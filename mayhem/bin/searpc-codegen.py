#!/usr/bin/env python3
# Debian's libsearpc-dev installs the RPC code generator as /usr/bin/searpc-codegen; seafile's
# lib/Makefile.am looks it up as `searpc-codegen.py` on PATH. mayhem/build.sh puts this directory
# first on PATH for the build only.
import runpy, sys
sys.argv[0] = "/usr/bin/searpc-codegen"
runpy.run_path("/usr/bin/searpc-codegen", run_name="__main__")
