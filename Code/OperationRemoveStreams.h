#pragma once

#include <regex>

#include "Operation.h"

class OperationRemoveStreams final : public Operation
{

	// operation specific
	std::wregex tRegex;

public:

	// overrides
	void ProcessObjectAction(ObjectEntry & tObjectEntry) override;

	// constructors
	OperationRemoveStreams(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};