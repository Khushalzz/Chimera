/* Separate executable/readonly and writable segments for the owned ARM guest. */
ENTRY(_start)
PHDRS {
    text PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x400000;
    .text : { *(.text*) } :text
    .rodata : { *(.rodata*) } :text
    . = 0x500000;
    .data : { *(.data*) *(.bss*) } :data
}
