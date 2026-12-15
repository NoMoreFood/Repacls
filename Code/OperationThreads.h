#pragma once

#include "Operation.h"

class OperationThreads final : public Operation
{

	static std::wstring GetCommand() { return L"Threads"; }

public:

	// constructors
	OperationThreads(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};