#pragma once

#include "Operation.h"

class OperationHelp final : public Operation
{
public:

	// constructors
	OperationHelp(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};