#pragma once

#include "Operation.h"

class OperationThreads final : public Operation
{
public:

	// constructors
	OperationThreads(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};