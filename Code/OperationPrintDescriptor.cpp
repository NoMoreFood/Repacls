#include "OperationPrintDescriptor.h"
#include "DriverKitPartial.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationPrintDescriptor::OperationPrintDescriptor(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// process the complete descriptor
	AppliesToSd = true;
}

PSECURITY_DESCRIPTOR OperationPrintDescriptor::ProcessSdAction(const std::wstring& sFileName,
	PSECURITY_DESCRIPTOR tDescriptor)
{
	// serialize the current state, including pending component edits
	SmartPointer<WCHAR*, LocalFree> sInfo;
	if (!ConvertSecurityDescriptorToStringSecurityDescriptor(tDescriptor, SDDL_REVISION_1,
		DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
		&sInfo, nullptr))
	{
		InputOutput::AddError(L"Unable to generate string security descriptor.");
	}
	else InputOutput::AddInfo(L"SD: " + std::wstring(*sInfo), L"", true);
	return nullptr;
}
