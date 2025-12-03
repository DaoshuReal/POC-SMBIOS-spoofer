#pragma once
#include <ntifs.h>

#include "../definitions.h"

namespace smbios
{
	void randomizeString(char* string);
	char* getString(SMBIOS_HEADER* smbiosHeader, SMBIOS_STRING string);
	void processTable(SMBIOS_HEADER* smbiosHeader);
	void loopTables(PVOID mappedMemory, ULONG size);
	NTSTATUS changeSmbiosInformation();
}
