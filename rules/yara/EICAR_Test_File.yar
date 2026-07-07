/*
    Regla propia de SGCA-Ciber (no vendorizada de YARA-Rules): detecta el
    archivo de prueba estandar EICAR, usado para validar el pipeline de
    deteccion sin manipular malware real.
    Referencia: https://www.eicar.org/download-anti-malware-testfile/
*/

rule EICAR_Test_File
{
    meta:
        description = "Archivo de prueba estandar EICAR (benigno, no es malware real)"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
