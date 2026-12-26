/* SPDX-License-Identifier: GPL-3.0-only */
/* The PE linker supplies the import thunks through the DLL's import library. */
__attribute__((ms_abi)) extern int Add(int,int);
__attribute__((ms_abi)) extern int Value(void);

__attribute__((ms_abi)) int start(void) {
    int value=Value();
    return Add(value,29);
}
