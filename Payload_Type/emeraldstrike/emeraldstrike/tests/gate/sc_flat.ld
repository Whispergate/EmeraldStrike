OUTPUT_FORMAT(pei-x86-64)
ENTRY(_start)
SECTIONS
{
  . = 0x400000;
  .text : {
    *(.text.start*)
    *(.text*)
    *(SCSTR*)
    *(.rdata*)
    *(.data*)
  }
}
