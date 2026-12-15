#pragma once

#include "Operation.h"

class OperationPrintDescriptor final : public Operation
{
public:

	// overrides
	PSECURITY_DESCRIPTOR ProcessSdAction(const std::wstring& sFileName, PSECURITY_DESCRIPTOR tDescriptor) override;

	// constructors
	OperationPrintDescriptor(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};

