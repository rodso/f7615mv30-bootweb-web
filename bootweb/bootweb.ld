ENTRY(_start)

MEMORY
{
	RAM (rwx) : ORIGIN = 0x8f000000, LENGTH = 0x00400000
}

SECTIONS
{
	. = 0x8f000000;

	.text.boot : {
		KEEP(*(.text.boot))
	} > RAM

	.text : ALIGN(8) {
		*(.text .text.*)
	} > RAM

	.rodata : ALIGN(8) {
		*(.rodata .rodata.*)
	} > RAM

	.data : ALIGN(8) {
		*(.data .data.*)
	} > RAM

	. = ALIGN(16);
	__bss_start = .;
	.bss (NOLOAD) : {
		*(.bss .bss.*)
		*(COMMON)
	} > RAM
	. = ALIGN(16);
	__bss_end = .;

	. = ALIGN(64);
	_stack_bottom = .;
	. += 0x10000;
	_stack_top = .;

	_image_end = .;
}
