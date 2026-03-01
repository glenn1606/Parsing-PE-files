#include <stdio.h>
#include <windows.h>
#include <stdint.h>

void parsePeFile(const char* filename) {
    printf("%s\n", filename);
    printf("%p\n", filename);

    // Create handle to file
    HANDLE hFile = CreateFileA(filename, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, NULL, NULL);
    // Error Checking
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("ERROR: Could create handle to file!");
        return;
    }

    HANDLE hMapping = CreateFileMapping(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (hMapping == INVALID_HANDLE_VALUE) {
        printf("ERROR: Could not create file mappping object!");
        CloseHandle(hFile);
        return;
    }

    LPVOID lpBase = MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0);
    if (!lpBase) {
        printf("ERROR: Could not map view of file!");
        CloseHandle(hMapping);
        CloseHandle(hFile);
        return;
    }

    printf("%s is mapped at address %p\n", filename, lpBase);

    PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)lpBase;
    if(pDosHeader -> e_magic != IMAGE_DOS_SIGNATURE) {
        printf("ERROR: Invalid DOS Siganture!");
        // cleanup
        UnmapViewOfFile(lpBase);
        CloseHandle(hMapping);
        CloseHandle(hFile);
        return;
    }

    // 0x5a4d  =  01011010 01001101
    // 0x00FF  =  00000000 11111111
    // & --------------------------
    //            00000000 01001101

    uint16_t lower = pDosHeader->e_magic & 0xff;

    // 0x5a4d >> 8 = 00000000 01011010
    // 0x00FF      = 00000000 11111111
    // & -----------------------------
    //               00000000 01011010
    uint16_t upper = (pDosHeader->e_magic >> 8) & 0xff;

    printf("Magic Bytes: 0x%x%x\n", lower, upper);
    printf("Magic Bytes: %c%c\n", lower, upper);
    printf("Offset to NT Headers: 0x%x\n", pDosHeader->e_lfanew);
    PIMAGE_NT_HEADERS pNtHeaders = (PIMAGE_NT_HEADERS)((BYTE*)lpBase + pDosHeader->e_lfanew);
    if (pNtHeaders->Signature != IMAGE_NT_SIGNATURE) {
        printf("ERROR: Not a valid NT PE Signature!");
        // cleanup
        UnmapViewOfFile(lpBase);
        CloseHandle(hMapping);
        CloseHandle(hFile);
        return;
    }
    printf("Address to beginning of NT Headers: 0x%p\n", pNtHeaders);
    printf("Number of Sections: %d\n", pNtHeaders->FileHeader.NumberOfSections);
    printf("Entry Point: 0x%x\n", pNtHeaders->OptionalHeader.AddressOfEntryPoint);

    getchar();

    // cleanup
    UnmapViewOfFile(lpBase);
    CloseHandle(hMapping);
    CloseHandle(hFile);
    
}

int main()
{
    parsePeFile("C:\\Windows\\System32\\notepad.exe");
    

    return 0;
}