rule EICAR
{
    meta:
        description = "Detects the EICAR antivirus test file"
        author = "Daniel Hallbro"
        reference = "https://www.eicar.org/"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii

    condition:
        $eicar
}
