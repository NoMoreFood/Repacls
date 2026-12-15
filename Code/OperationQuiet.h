#pragma once

#include "Operation.h"

class OperationQuiet final : public Operation
{
public:

	// constructors
	OperationQuiet(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};