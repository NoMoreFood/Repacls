#pragma once

#include "Operation.h"

class OperationPathList final : public Operation
{
public:

	// constructors
	OperationPathList(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};