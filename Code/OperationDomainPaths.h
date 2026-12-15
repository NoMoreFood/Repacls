#pragma once

#include "Operation.h"

class OperationDomainPaths final : public Operation
{

	static std::wstring GetCommandSite() { return L"DomainPathsWithSite"; }

public:

	// constructors
	OperationDomainPaths(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};