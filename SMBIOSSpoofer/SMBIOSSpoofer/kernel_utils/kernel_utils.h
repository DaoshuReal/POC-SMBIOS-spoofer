#pragma once
#include <ntifs.h>

namespace kernel_utils
{
	bool getPageSection(PUCHAR base, PUCHAR& textBase, SIZE_T& textSize);
	uintptr_t getKernelModuleBase(const char* name);
	ULONG getKernelModuleSize(const char* name);
	void safeStringCopyA(char* dest, const char* src, SIZE_T maxLength);
	void randomText(char* text, const int length);
}
