rule EICAR_Test_File {
  meta: score = 100 description = "Standard AV test file"
  strings: $s = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
  condition: $s
}

rule Ransomware_Shadow_Copy_Deletion {
  meta: score = 60 description = "Deletes Volume Shadow Copies"
  strings:
    $a = "vssadmin delete shadows" nocase
    $b = "vssadmin.exe delete shadows" nocase
    $c = "wmic shadowcopy delete" nocase
  condition: any of them
}

rule Ransom_Note_Language {
  meta: score = 30
  strings:
    $a = "your files have been encrypted" nocase
    $b = "bitcoin" nocase
    $c = "decrypt" nocase
  condition: $a and ($b or $c)
}
