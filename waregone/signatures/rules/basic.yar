rule EICAR_Test_File {
  meta: score = 100 description = "Standard AV test file" full_context = "any"
  strings:
    // The full 68-byte EICAR string, at the start of the file. A file that only
    // mentions the name "EICAR-STANDARD-..." must not match.
    $s = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
  condition: $s at 0 and filesize <= 128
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
  meta: score = 30 full_context = "text,script"
  strings:
    $a = "your files have been encrypted" nocase
    $b = "bitcoin" nocase
    $c = "decrypt" nocase
  condition: $a and ($b or $c)
}
