#include "OperationRestoreSecurity.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationRestoreSecurity::OperationRestoreSecurity(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// split only at the path separator so conditional expressions can contain pipes
	ReadInputFile(NextArgument(oArgList), [&](const std::wstring& sLine)
	{
		const auto iSeparator = sLine.find(L'|');
		SmartPointer<PSECURITY_DESCRIPTOR, LocalFree> tDesc;
		ULONG iDescSize = 0;
		if (iSeparator == std::wstring::npos || iSeparator == 0 || iSeparator + 1 == sLine.size() ||
			!ConvertStringSecurityDescriptorToSecurityDescriptor(std::addressof(sLine.at(iSeparator + 1)),
				SDDL_REVISION_1, &tDesc, &iDescSize))
		{
			Print(L"ERROR: Unable to parse string security descriptor file for restoration.");
			std::exit(-1);
		}

		// retain an owned snapshot for repeated and concurrent restores
		auto& oData = oImportMap[sLine.substr(0, iSeparator)];
		oData.resize(iDescSize);
		memcpy(oData.data(), *tDesc, iDescSize);
	});

	// process the complete descriptor
	AppliesToSd = true;
}

PSECURITY_DESCRIPTOR OperationRestoreSecurity::ProcessSdAction(const std::wstring& sFileName,
	PSECURITY_DESCRIPTOR tDescriptor)
{
	const auto oSecInfo = oImportMap.find(sFileName);
	if (oSecInfo == oImportMap.end())
	{
		InputOutput::AddError(L"Import file did not contain a descriptor for this path");
		return nullptr;
	}

	// each scan entry owns its copy, including concurrent restores of the same path
	const auto& oData = oSecInfo->second;
	auto tReplacement = LocalAlloc(LMEM_FIXED, oData.size());
	if (!tReplacement)
	{
		InputOutput::AddError(L"Could not allocate security descriptor for restoration.");
		return nullptr;
	}
	return memcpy(tReplacement, oData.data(), oData.size());
}
