#pragma once

#include "Operation.h"

class OperationRestoreSecurity final : public Operation
{

	std::map<std::wstring, std::vector<BYTE>> oImportMap;

public:

	// overrides
	PSECURITY_DESCRIPTOR ProcessSdAction(const std::wstring& sFileName, PSECURITY_DESCRIPTOR tDescriptor) override;

	// constructors
	OperationRestoreSecurity(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};

