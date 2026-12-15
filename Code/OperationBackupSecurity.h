#pragma once

#include "Operation.h"
#include "Helpers.h"

class OperationBackupSecurity final : public Operation
{

	SmartPointer<HANDLE, CloseHandle> hFile;

public:

	// overrides
	PSECURITY_DESCRIPTOR ProcessSdAction(const std::wstring& sFileName, PSECURITY_DESCRIPTOR tDescriptor) override;

	// constructors
	OperationBackupSecurity(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};

