#pragma once

#include "Operation.h"

class OperationPrintDescriptor final : public Operation
{
public:

	// overrides
	bool ProcessSdAction(std::wstring & sFileName, ObjectEntry & tObjectEntry, PSECURITY_DESCRIPTOR & tDescriptor, bool & bDescReplacement) override;

	// constructors
	OperationPrintDescriptor(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};

