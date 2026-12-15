#pragma once

#include "Operation.h"

class OperationNoHiddenSystem final : public Operation
{
public:

	// constructors
	OperationNoHiddenSystem(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};