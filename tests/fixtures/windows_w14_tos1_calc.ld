/* SPDX-License-Identifier: GPL-3.0-only */
/* The fixture consists solely of two leaf functions and the export directory.
   Avoid linker-specific synthetic import sections for a DLL with no imports. */
SECTIONS
{
  .text __image_base__ + 0x1000 : { *(.text .text.*) }
  .edata ALIGN(0x1000) (READONLY) : { *(.edata) }
}
