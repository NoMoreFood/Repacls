#pragma once

#include "Operation.h"

class OperationWhatIf final : public Operation
{
public:

	// constructors
	OperationWhatIf(std::queue<std::wstring>&, const std::wstring&) noexcept;
};