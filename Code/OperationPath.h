#pragma once

#include "Operation.h"

class OperationPath final : public Operation
{
public:

	// constructors
	OperationPath(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};