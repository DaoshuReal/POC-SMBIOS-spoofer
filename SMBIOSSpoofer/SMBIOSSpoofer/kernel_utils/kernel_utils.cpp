#include "kernel_utils.h"

#include <ntimage.h>

typedef struct _LDR_DATA_TABLE_ENTRY
{
	LIST_ENTRY InLoadOrderLinks;
	LIST_ENTRY InMemoryOrderLinks;
	LIST_ENTRY InInitializationOrderLinks;
	PVOID DllBase;
	PVOID EntryPoint;
	ULONG SizeOfImage;
	UNICODE_STRING FullDllName;
	UNICODE_STRING BaseDllName;
	ULONG Flags;
	SHORT LoadCount;
	SHORT TlsIndex;
	LIST_ENTRY HashLinks;
	PVOID SectionPointer;
	ULONG CheckSum;
	ULONG TimeDateStamp;
} LDR_DATA_TABLE_ENTRY, * PLDR_DATA_TABLE_ENTRY;

extern "C" PVOID PsLoadedModuleList;
extern "C" PIMAGE_NT_HEADERS NTAPI RtlImageNtHeader(PVOID Base);

namespace kernel_utils
{
	bool getPageSection(PUCHAR base, PUCHAR& pageBase, SIZE_T& pageSize)
	{
		PIMAGE_NT_HEADERS ntHeaders = RtlImageNtHeader(base);
		if (!ntHeaders)
			return false;

		PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(ntHeaders);

		for (ULONG i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++)
		{
			if (memcmp(section[i].Name, "PAGE", 5) == 0)
			{
				pageBase = base + section[i].VirtualAddress;
				pageSize = section[i].Misc.VirtualSize;
				return true;
			}
		}
		return false;
	}

	uintptr_t getKernelModuleBase(const char* name)
	{
		PLIST_ENTRY list = (PLIST_ENTRY)PsLoadedModuleList;
		if (!list) return 0;

		for (PLIST_ENTRY entry = list->Flink; entry != list; entry = entry->Flink)
		{
			PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

			CHAR modName[128] = { 0 };

			size_t i;
			for (i = 0; i < mod->BaseDllName.Length / sizeof(WCHAR) && i < sizeof(modName) - 1; i++)
				modName[i] = (CHAR)mod->BaseDllName.Buffer[i];
			modName[i] = '\0';

			if (_stricmp(modName, name) == 0)
				return (uintptr_t)mod->DllBase;
		}

		return 0;
	}

	ULONG getKernelModuleSize(const char* name)
	{
		PLIST_ENTRY list = (PLIST_ENTRY)PsLoadedModuleList;
		if (!list) return 0;

		for (PLIST_ENTRY entry = list->Flink; entry != list; entry = entry->Flink)
		{
			PLDR_DATA_TABLE_ENTRY mod = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

			CHAR modName[128] = { 0 };

			size_t i;
			for (i = 0; i < mod->BaseDllName.Length / sizeof(WCHAR) && i < sizeof(modName) - 1; i++)
				modName[i] = (CHAR)mod->BaseDllName.Buffer[i];
			modName[i] = '\0';

			if (_stricmp(modName, name) == 0)
				return mod->SizeOfImage;
		}

		return 0;
	}

	void safeStringCopyA(char* dest, const char* src, SIZE_T maxLength)
	{
		if (!dest || !src || maxLength == 0)
			return;

		SIZE_T i = 0;
		for (; i < maxLength - 1 && src[i] != '\0'; i++)
			dest[i] = src[i];

		dest[i] = '\0';
	}

	void randomText(char* text, const int length)
	{
		if (!text)
			return;

		static const char alphanum[] =
			"0123456789"
			"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
			"abcdefghijklmnopqrstuvwxyz";

		auto seed = KeQueryTimeIncrement();

		for (auto n = 0; n <= length; n++)
		{
			auto key = RtlRandomEx(&seed) % static_cast<int>(sizeof(alphanum) - 1);
			text[n] = alphanum[key];
		}
	}
}
