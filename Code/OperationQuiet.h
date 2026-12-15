#pragma once

#include "Operation.h"

class OperationQuiet final : public Operation
{
public:

	// constructors
	OperationQuiet(std::queue<std::wstring>&, const std::wstring&) noexcept;
};