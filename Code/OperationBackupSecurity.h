#pragma once

#include "Operation.h"
#include "Helpers.h"

class OperationBackupSecurity final : public Operation
{

	static std::wstring GetCommand() { return L"BackupSecurity"; }

	SmartPointer<HANDLE> hFile{ CloseHandle };
	std::wstring sFile;

public:

	// overrides
	bool ProcessSdAction(std::wstring & sFileName, ObjectEntry & tObjectEntry, PSECURITY_DESCRIPTOR & tDescriptor, bool & bDescReplacement) override;

	// constructors
	OperationBackupSecurity(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};

