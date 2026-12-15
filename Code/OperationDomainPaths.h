#pragma once

#include "Operation.h"

class OperationDomainPaths final : public Operation
{
public:

	// constructors
	OperationDomainPaths(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};