SECTIONS
{
    .text :
    {
        *(.text$A);        /* rdi_entry */
        *(.text$B);        /* rdi_main helper ordering if needed */
        *(.text*);
        *(.rodata*);
        *(.rdata*);
        . = ALIGN(16);
        _rdi_stage_end = .;
    }
}