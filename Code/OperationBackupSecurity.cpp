#include "OperationBackupSecurity.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationBackupSecurity::OperationBackupSecurity(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	const auto sPath = NextArgument(oArgList);

	// fetch params
	hFile = CreateFile(sPath.c_str(), GENERIC_WRITE,
		FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

	// see if names could be resolved
	if (hFile == INVALID_HANDLE_VALUE)
	{
		// complain
		Print(L"ERROR: Could not create file '{}' specified for parameter '{}'.", sPath, sCommand);
		std::exit(-1);
	}

	// write the UTF-8 marker
	if (!WriteToFile(L"\uFEFF", hFile))
	{
		Print(L"ERROR: Could not write out file type marker '{}'.", sCommand);
		std::exit(-1);
	}

	// process the complete descriptor
	AppliesToSd = true;
}

PSECURITY_DESCRIPTOR OperationBackupSecurity::ProcessSdAction(const std::wstring& sFileName,
	PSECURITY_DESCRIPTOR tDescriptor)
{
	// serialize the current state, including pending component edits
	SmartPointer<WCHAR*> sInfo(LocalFree);
	if (!ConvertSecurityDescriptorToStringSecurityDescriptor(tDescriptor, SDDL_REVISION_1,
		DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
		&sInfo, nullptr))
	{
		InputOutput::AddError(L"Unable to generate string security descriptor.");
	}
	else if (!WriteToFile(sFileName + L"|" + *sInfo + L"\r\n", hFile))
	{
		InputOutput::AddError(L"Unable to write security descriptor.");
	}
	return nullptr;
}
