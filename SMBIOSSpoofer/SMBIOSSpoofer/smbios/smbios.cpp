#include "smbios.h"
#include "../kernel_utils/kernel_utils.h"
#include "../pattern_scan/pattern_scan.h"
#include "../definitions.h"

namespace smbios
{
    void randomizeString(char* string)
    {
        const int length = static_cast<int>(strlen(string));

        auto* buffer = static_cast<char*>(ExAllocatePoolWithTag(NonPagedPool, length, 1234));
        kernel_utils::randomText(buffer, length);
        buffer[length] = '\0';

        memcpy(string, buffer, length);

        ExFreePool(buffer);
    }

    char* getString(SMBIOS_HEADER* smbiosHeader, SMBIOS_STRING string)
    {
        const auto* start = reinterpret_cast<const char*>(smbiosHeader) + smbiosHeader->Length;

        if (!string || *start == 0)
            return nullptr;

        while (--string)
        {
            start += strlen(start) + 1;
        }

        return const_cast<char*>(start);
    }

    void processTable(SMBIOS_HEADER* smbiosHeader)
    {
        if (!smbiosHeader->Length)
            return;

        switch (smbiosHeader->Type)
        {

        case 0:
        {
            SMBIOS_TYPE0* type0Header = reinterpret_cast<SMBIOS_TYPE0*>(smbiosHeader);

            char* vendorStr = getString(smbiosHeader, type0Header->Vendor);
            if (vendorStr)
                randomizeString(vendorStr);

            char* versionStr = getString(smbiosHeader, type0Header->BiosVersion);
            if (versionStr)
                randomizeString(versionStr);

            char* releaseDateStr = getString(smbiosHeader, type0Header->BiosReleaseDate);
            if (releaseDateStr)
                randomizeString(releaseDateStr);

            DbgPrint("[+] Modified BIOS header: %u\n", smbiosHeader->Type);

            break;
        }

        case 1:
        {
            SMBIOS_TYPE1* type1Header = reinterpret_cast<SMBIOS_TYPE1*>(smbiosHeader);

            if (char* manufacturerStr = getString(smbiosHeader, type1Header->Manufacturer))
                randomizeString(manufacturerStr);

            if (char* productNameStr = getString(smbiosHeader, type1Header->ProductName))
                randomizeString(productNameStr);

            if (char* versionStr = getString(smbiosHeader, type1Header->Version))
                randomizeString(versionStr);

            if (char* serialNumberStr = getString(smbiosHeader, type1Header->SerialNumber))
                randomizeString(serialNumberStr);

            DbgPrint("[+] Modified System header\n");
            break;
        }

        case 2:
        {
            SMBIOS_TYPE2* type2Header = reinterpret_cast<SMBIOS_TYPE2*>(smbiosHeader);

            if (char* manufacturerStr = getString(smbiosHeader, type2Header->Manufacturer))
                randomizeString(manufacturerStr);

            if (char* productStr = getString(smbiosHeader, type2Header->ProductName))
                randomizeString(productStr);

            if (char* versionStr = getString(smbiosHeader, type2Header->Version))
                randomizeString(versionStr);

            if (char* serialNumberStr = getString(smbiosHeader, type2Header->SerialNumber))
                randomizeString(serialNumberStr);

            DbgPrint("[+] Modified Baseboard header\n");
            break;
        }

        case 3:
        {
            SMBIOS_TYPE3* type3Header = reinterpret_cast<SMBIOS_TYPE3*>(smbiosHeader);

            if (char* manufacturerStr = getString(smbiosHeader, type3Header->Manufacturer))
                randomizeString(manufacturerStr);

            if (char* versionStr = getString(smbiosHeader, type3Header->Version))
                randomizeString(versionStr);

            if (char* serialNumberStr = getString(smbiosHeader, type3Header->SerialNumber))
                randomizeString(serialNumberStr);

            if (char* assetTagStr = getString(smbiosHeader, type3Header->AssetTag))
                randomizeString(assetTagStr);

            DbgPrint("[+] Modified Chassis header\n");
            break;
        }

        }

        DbgPrint("[-] Header type: %u\n", smbiosHeader->Type);
    }

    void loopTables(PVOID mappedMemory, ULONG size)
    {
        char* current = static_cast<char*>(mappedMemory);
        char* end = current + size;

        while (current + sizeof(SMBIOS_HEADER) <= end)
        {
            auto* header = reinterpret_cast<SMBIOS_HEADER*>(current);

            if (header->Type == 127 && header->Length == 4)
                break;

            processTable(header);

            char* next = current + header->Length;

            while (next + 1 < end && !(next[0] == 0 && next[1] == 0))
                ++next;
            next += 2;

            if (next >= end)
                break;

            current = next;
        }
    }

    NTSTATUS changeSmbiosInformation()
    {
        uintptr_t ntoskrnlBase = kernel_utils::getKernelModuleBase("ntoskrnl.exe");
        if (!ntoskrnlBase)
        {
            DbgPrint("[!] Error: Failed to find ntoskrnl.exe\n");
            return STATUS_NOT_FOUND;
        }

        PUCHAR wmipSmbiosTablePhysicalAddressPattern = pattern_scan::findPattern(
            reinterpret_cast<PUCHAR>(ntoskrnlBase),
            "\x48\x8B\x0D\x00\x00\x00\x00\x48\x85\xC9\x74\x00\x8B\x15",
            "xxx????xxxx?xx"
        );

        if (!wmipSmbiosTablePhysicalAddressPattern)
        {
            DbgPrint("[!] Error: Failed to find WmipSMBiosTablePhysicalAddress\n");
            return STATUS_NOT_FOUND;
        }

        char* physicalAddressPattern = reinterpret_cast<char*>(wmipSmbiosTablePhysicalAddressPattern);
        int physicalAddressOffset = *reinterpret_cast<int*>(physicalAddressPattern + 3);
        char* smbiosPhysicalAddressRaw = physicalAddressPattern + 7 + physicalAddressOffset;
        PPHYSICAL_ADDRESS smbiosPhysicalAddress = reinterpret_cast<PPHYSICAL_ADDRESS>(smbiosPhysicalAddressRaw);

        if (!smbiosPhysicalAddress)
        {
            DbgPrint("[!] Error: SMBIOS physical address is NULL\n");
            return STATUS_NOT_FOUND;
        }

        PUCHAR wmipSmbiosTableLengthPattern = pattern_scan::findPattern(
            reinterpret_cast<PUCHAR>(ntoskrnlBase),
            "\x8B\x15\x00\x00\x00\x00\x44\x8D\x43",
            "xx????xxx"
        );

        if (!wmipSmbiosTableLengthPattern)
        {
            DbgPrint("[!] Error: Failed to find WmipSMBiosTableLengthPattern\n");
            return STATUS_NOT_FOUND;
        }

        char* sizePatternAddress = reinterpret_cast<char*>(wmipSmbiosTableLengthPattern);
        int sizeRelativeOffset = *reinterpret_cast<int*>(sizePatternAddress + 2);
        char* sizeAddressRaw = sizePatternAddress + 6 + sizeRelativeOffset;
        ULONG smbiosTableSize = *reinterpret_cast<ULONG*>(sizeAddressRaw);

        if (!smbiosTableSize)
        {
            DbgPrint("[!] Error: SMBIOS table size NULL\n");
            return STATUS_NOT_FOUND;
        }

        DbgPrint("[+] Found SMBIOS physical address: %p\n", smbiosPhysicalAddress);
        DbgPrint("[+] Found SMBIOS table size: %lu bytes\n", smbiosTableSize);

        PVOID mappedMemory = MmMapIoSpace(*smbiosPhysicalAddress, smbiosTableSize, MmNonCached);
        if (!mappedMemory)
        {
            DbgPrint("[!] Error: Failed to map SMBIOS memory\n");
            return STATUS_UNSUCCESSFUL;
        }

        DbgPrint("[+] Mapped SMBIOS memory\n");

        loopTables(mappedMemory, smbiosTableSize);

        MmUnmapIoSpace(mappedMemory, smbiosTableSize);

        DbgPrint("[+] Unmapped SMBIOS memory\n");

        return STATUS_SUCCESS;
    }
}
