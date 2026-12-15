#pragma once

#include "Operation.h"
#include "Helpers.h"

class OperationLog final : public Operation
{

	static SmartPointer<HANDLE, CloseHandle> hLogHandle;

public:

	// constructors
	OperationLog(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);

	// The active log has a single owner for the duration of the scan.
	OperationLog(const OperationLog&) = delete;
	OperationLog& operator=(const OperationLog&) = delete;
	OperationLog(OperationLog&&) = delete;
	OperationLog& operator=(OperationLog&&) = delete;
	~OperationLog() override;

	// functions
	static void LogFileItem(const std::wstring & sInfoLevel, const std::wstring & sPath, const std::wstring & sMessage);
};
