/* Leaves out .pdr, a table for debuggers with an entry for every function:
   it is never loaded, and it takes about 130 KB of the file. */
SECTIONS { /DISCARD/ : { *(.pdr) } } INSERT AFTER .bss;
