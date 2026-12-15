#pragma once

#include "Operation.h"

class OperationSharePaths final : public Operation
{
public:

	// constructors
	OperationSharePaths(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};