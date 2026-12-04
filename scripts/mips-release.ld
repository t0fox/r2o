/* Отладочные дескрипторы MIPS остаются в сборках с символами. */
SECTIONS
{
    /DISCARD/ : { *(.pdr) }
}
INSERT AFTER .text;
