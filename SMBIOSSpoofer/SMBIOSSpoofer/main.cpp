#include <ntifs.h>

#include "smbios/smbios.h"

VOID DriverUnload(_In_ PDRIVER_OBJECT driverObject)
{
	UNREFERENCED_PARAMETER(driverObject);
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT driverObject, _In_ PUNICODE_STRING registryPath)
{
	UNREFERENCED_PARAMETER(registryPath);

	driverObject->DriverUnload = DriverUnload;

	smbios::changeSmbiosInformation();

	return STATUS_SUCCESS;
}
