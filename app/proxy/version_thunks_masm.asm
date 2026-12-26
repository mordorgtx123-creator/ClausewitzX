option casemap:none

extern g_orig_GetFileVersionInfoA:qword
extern g_orig_GetFileVersionInfoByHandle:qword
extern g_orig_GetFileVersionInfoExA:qword
extern g_orig_GetFileVersionInfoExW:qword
extern g_orig_GetFileVersionInfoSizeA:qword
extern g_orig_GetFileVersionInfoSizeExA:qword
extern g_orig_GetFileVersionInfoSizeExW:qword
extern g_orig_GetFileVersionInfoSizeW:qword
extern g_orig_GetFileVersionInfoW:qword
extern g_orig_VerFindFileA:qword
extern g_orig_VerFindFileW:qword
extern g_orig_VerInstallFileA:qword
extern g_orig_VerInstallFileW:qword
extern g_orig_VerLanguageNameA:qword
extern g_orig_VerLanguageNameW:qword
extern g_orig_VerQueryValueA:qword
extern g_orig_VerQueryValueW:qword

.code

Proxy_GetFileVersionInfoA PROC
    jmp qword ptr [g_orig_GetFileVersionInfoA]
Proxy_GetFileVersionInfoA ENDP

Proxy_GetFileVersionInfoByHandle PROC
    jmp qword ptr [g_orig_GetFileVersionInfoByHandle]
Proxy_GetFileVersionInfoByHandle ENDP

Proxy_GetFileVersionInfoExA PROC
    jmp qword ptr [g_orig_GetFileVersionInfoExA]
Proxy_GetFileVersionInfoExA ENDP

Proxy_GetFileVersionInfoExW PROC
    jmp qword ptr [g_orig_GetFileVersionInfoExW]
Proxy_GetFileVersionInfoExW ENDP

Proxy_GetFileVersionInfoSizeA PROC
    jmp qword ptr [g_orig_GetFileVersionInfoSizeA]
Proxy_GetFileVersionInfoSizeA ENDP

Proxy_GetFileVersionInfoSizeExA PROC
    jmp qword ptr [g_orig_GetFileVersionInfoSizeExA]
Proxy_GetFileVersionInfoSizeExA ENDP

Proxy_GetFileVersionInfoSizeExW PROC
    jmp qword ptr [g_orig_GetFileVersionInfoSizeExW]
Proxy_GetFileVersionInfoSizeExW ENDP

Proxy_GetFileVersionInfoSizeW PROC
    jmp qword ptr [g_orig_GetFileVersionInfoSizeW]
Proxy_GetFileVersionInfoSizeW ENDP

Proxy_GetFileVersionInfoW PROC
    jmp qword ptr [g_orig_GetFileVersionInfoW]
Proxy_GetFileVersionInfoW ENDP

Proxy_VerFindFileA PROC
    jmp qword ptr [g_orig_VerFindFileA]
Proxy_VerFindFileA ENDP

Proxy_VerFindFileW PROC
    jmp qword ptr [g_orig_VerFindFileW]
Proxy_VerFindFileW ENDP

Proxy_VerInstallFileA PROC
    jmp qword ptr [g_orig_VerInstallFileA]
Proxy_VerInstallFileA ENDP

Proxy_VerInstallFileW PROC
    jmp qword ptr [g_orig_VerInstallFileW]
Proxy_VerInstallFileW ENDP

Proxy_VerLanguageNameA PROC
    jmp qword ptr [g_orig_VerLanguageNameA]
Proxy_VerLanguageNameA ENDP

Proxy_VerLanguageNameW PROC
    jmp qword ptr [g_orig_VerLanguageNameW]
Proxy_VerLanguageNameW ENDP

Proxy_VerQueryValueA PROC
    jmp qword ptr [g_orig_VerQueryValueA]
Proxy_VerQueryValueA ENDP

Proxy_VerQueryValueW PROC
    jmp qword ptr [g_orig_VerQueryValueW]
Proxy_VerQueryValueW ENDP

END
