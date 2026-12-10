
rule EICAR_Test_File { meta: severity = 90
  strings: $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" condition: $a }
rule Suspicious_PowerShell_Downloader { meta: severity = 45
  strings: $p = "powershell" nocase $e = "-enc" nocase $d = "DownloadString" nocase $b = "FromBase64String" nocase
  condition: $p and 2 of ($e, $d, $b) }
rule Ransom_Note_Keywords { meta: severity = 50
  strings: $a = "your files have been encrypted" nocase $b = "bitcoin" nocase $c = "decrypt" nocase
  condition: $a and ($b or $c) }
rule Process_Injection_APIs { meta: severity = 35
  strings: $a = "VirtualAllocEx" $b = "WriteProcessMemory" $c = "CreateRemoteThread"
  condition: uint16(0) == 0x5A4D and all of them }
