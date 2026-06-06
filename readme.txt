======================================================================
  Coffee Fix v1.0 — System Early Warning Report
  Developer: ExEintel
======================================================================

DESCRIPTION
-----------
Coffee Fix is a Windows system file integrity and disk health
checking utility. It is an analog of SFC (System File Checker)
with extended diagnostics.

The utility checks:
  * Kernel files (ntoskrnl.exe, hal.dll, win32k.sys, etc.)
  * WINAPI libraries (kernel32.dll, ntdll.dll, user32.dll, etc.)
  * System processes (csrss.exe, winlogon.exe, explorer.exe, etc.)
  * Recovery tools (DISM, SFC, CHKDSK, MRT)
  * WinSxS component store
  * Disk health (SMART via WMI, free space, file system)

PROJECT FILES
-------------
coffeefix.exe   — compiled utility
main.c          — C source code
readme.txt      — this documentation file

For recompilation, you will also need:
  resource.rc    — resource script with admin manifest (see build notes)

LOG FILE
--------
Results are saved to a .Lt (Log Text) file.
Format: CoffeeFix_YYYY-MM-DD_HH-MM-SS.Lt
The file is created in the utility's directory.

BUILD FROM SOURCE
-----------------
Requirements: MinGW-w64 GCC (https://www.mingw-w64.org)

1. Create resource.rc with the following content:

   #define RT_MANIFEST 24
   #define APP_MANIFEST 1
   APP_MANIFEST RT_MANIFEST "coffeefix.exe.manifest"

2. Create coffeefix.exe.manifest:

   <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
   <assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
     <assemblyIdentity name="CoffeeFix" version="1.0.0.0"
       processorArchitecture="*" type="win32"/>
     <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">
       <security>
         <requestedPrivileges>
           <requestedExecutionLevel level="requireAdministrator"
             uiAccess="false"/>
         </requestedPrivileges>
       </security>
     </trustInfo>
   </assembly>

3. Compile:

   windres resource.rc -o resource.o
   gcc main.c resource.o -o coffeefix.exe -lversion -lcrypt32 -lwintrust -lole32 -loleaut32 -lwbemuuid -static -O2 -s

REQUIREMENTS
------------
* OS: Windows 7 / 8 / 10 / 11
* Administrator privileges (requested via UAC)
* Compilation: MinGW-w64 GCC

NOTES
-----
* The utility requests admin rights via UAC on startup
  (embedded in the executable manifest).
* SMART diagnostics require WMI access.
* This utility only checks files — it does not modify them.
* Run from Command Prompt or PowerShell for real-time output.

EXIT CODES
----------
0 — All checks passed
1 — Warnings detected
2 — Critical errors detected

LICENSE
-------
Freeware. Distributed freely.
Author: ExEintel
