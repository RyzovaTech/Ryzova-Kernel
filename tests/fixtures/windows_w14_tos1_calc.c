/* SPDX-License-Identifier: GPL-3.0-only */
/* Independent compiler-built DLL. No runtime, entry point or dependencies. */
__attribute__((ms_abi)) int Add(int x,int y) { return x+y; }
__attribute__((ms_abi)) int Value(void) { return 73; }
