#pragma once

#include "Operation.h"

class OperationDepth final : public Operation
{

	static std::wstring GetCommand() { return L"MaxDepth"; }

public:

	// constructors
	OperationDepth(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);

	// public functions
	static unsigned int& MaxDepth() noexcept { static unsigned int iMaxDepth = UINT_MAX; return iMaxDepth; }
};