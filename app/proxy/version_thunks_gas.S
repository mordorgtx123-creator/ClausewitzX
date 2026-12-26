.text

.macro DEFINE_PROXY_THUNK name
    .globl Proxy_\name
    .def Proxy_\name; .scl 2; .type 32; .endef
Proxy_\name:
    jmp *g_orig_\name(%rip)
.endm

DEFINE_PROXY_THUNK GetFileVersionInfoA
DEFINE_PROXY_THUNK GetFileVersionInfoByHandle
DEFINE_PROXY_THUNK GetFileVersionInfoExA
DEFINE_PROXY_THUNK GetFileVersionInfoExW
DEFINE_PROXY_THUNK GetFileVersionInfoSizeA
DEFINE_PROXY_THUNK GetFileVersionInfoSizeExA
DEFINE_PROXY_THUNK GetFileVersionInfoSizeExW
DEFINE_PROXY_THUNK GetFileVersionInfoSizeW
DEFINE_PROXY_THUNK GetFileVersionInfoW
DEFINE_PROXY_THUNK VerFindFileA
DEFINE_PROXY_THUNK VerFindFileW
DEFINE_PROXY_THUNK VerInstallFileA
DEFINE_PROXY_THUNK VerInstallFileW
DEFINE_PROXY_THUNK VerLanguageNameA
DEFINE_PROXY_THUNK VerLanguageNameW
DEFINE_PROXY_THUNK VerQueryValueA
DEFINE_PROXY_THUNK VerQueryValueW
