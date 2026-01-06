/*
 * CPL Test DLL - For testing CPL DCOM Trigger technique
 * 
 * IMPORTANT: This DLL includes the CPLApplet export which is
 * required for Control Panel to recognize and load the DLL.
 * 
 * Since dllhost.exe runs in Session 0 (no desktop), MessageBox won't show.
 * Instead, this DLL writes to a file to prove execution.
 * 
 * Compile (64-bit):
 *   x86_64-w64-mingw32-gcc -shared -o cpl_test_x64.dll cpl_test.c -luser32
 * 
 * Compile (32-bit):
 *   i686-w64-mingw32-gcc -shared -o cpl_test_x86.dll cpl_test.c -luser32
 */

#include <windows.h>
#include <stdio.h>
#include <cpl.h>  // For CPL_* constants

// Proof of execution - write to file
void WriteProof(const char* reason) {
    HANDLE hFile;
    char buffer[512];
    DWORD written;
    SYSTEMTIME st;
    char path[MAX_PATH];
    
    // Write to C:\Windows\Temp\cpl_triggered.txt
    GetSystemTime(&st);
    
    snprintf(buffer, sizeof(buffer), 
        "[%04d-%02d-%02d %02d:%02d:%02d] CPL DLL Loaded!\r\n"
        "  Reason: %s\r\n"
        "  Process: %lu\r\n"
        "  Thread: %lu\r\n"
        "---\r\n",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond,
        reason,
        GetCurrentProcessId(),
        GetCurrentThreadId()
    );
    
    hFile = CreateFileA(
        "C:\\Windows\\Temp\\cpl_triggered.txt",
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    
    if (hFile != INVALID_HANDLE_VALUE) {
        WriteFile(hFile, buffer, strlen(buffer), &written, NULL);
        CloseHandle(hFile);
    }
}

// CPLApplet - REQUIRED export for Control Panel items
// This is called when Control Panel enumerates/loads the CPL
__declspec(dllexport) LONG CALLBACK CPLApplet(
    HWND hwndCPL,      // Parent window handle
    UINT msg,          // Message
    LPARAM lParam1,    // First parameter
    LPARAM lParam2     // Second parameter
) {
    switch (msg) {
        case CPL_INIT:
            // First message - initialization
            WriteProof("CPL_INIT");
            return TRUE;  // Success
            
        case CPL_GETCOUNT:
            // How many applets in this CPL?
            WriteProof("CPL_GETCOUNT");
            return 1;
            
        case CPL_INQUIRE:
            // Get info about applet
            WriteProof("CPL_INQUIRE");
            return 0;
            
        case CPL_NEWINQUIRE:
            // Extended info request
            WriteProof("CPL_NEWINQUIRE");
            return 0;
            
        case CPL_DBLCLK:
            // User double-clicked the applet
            WriteProof("CPL_DBLCLK");
            return 0;
            
        case CPL_STOP:
            // Applet is being stopped
            WriteProof("CPL_STOP");
            return 0;
            
        case CPL_EXIT:
            // CPL is being unloaded
            WriteProof("CPL_EXIT");
            return 0;
            
        default:
            WriteProof("CPL_UNKNOWN");
            return 0;
    }
}

// DllMain - Called when DLL is loaded/unloaded
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    switch (fdwReason) {
        case DLL_PROCESS_ATTACH:
            WriteProof("DLL_PROCESS_ATTACH");
            // Optionally disable thread notifications for performance
            DisableThreadLibraryCalls(hinstDLL);
            break;
            
        case DLL_PROCESS_DETACH:
            WriteProof("DLL_PROCESS_DETACH");
            break;
    }
    return TRUE;
}