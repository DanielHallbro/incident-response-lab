rule Webshell_PHP_c99_and_generic
{
    meta:
        description = "Detects c99/r57 and generic PHP webshell indicators"
        author = "Daniel Hallbro, CS25 IDR50"
        reference = "Post-incident sweep after c99 detection (Ovning 6)"
        date = "2026-12-04"
    strings:
        // c99 / r57 family markers
        $c99a = "c99shell" nocase
        $c99b = "c99madshell" nocase
        $c99c = "!C99Shell" nocase
        $filesman = "FilesMan" nocase
        $r57 = "r57shell" nocase
        // generic webshell behaviour: remote command execution primitives
        $g1 = "eval(base64_decode(" nocase
        $g2 = "shell_exec(" nocase
        $g3 = "passthru(" nocase
        $g4 = "system(" nocase
        $g5 = "proc_open(" nocase
        $g6 = "$_POST[" nocase
        $g7 = "$_GET[" nocase
    condition:
        // a named shell family, or several command-exec primitives together
        any of ($c99a, $c99b, $c99c, $filesman, $r57)
        or (filesize < 3MB and 3 of ($g*))
}
