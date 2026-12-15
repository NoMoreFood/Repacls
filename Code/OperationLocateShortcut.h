#pragma once

#include <regex>

#include "Operation.h"

class OperationLocateShortcut final : public Operation
{

	static std::wstring GetCommand() { return L"LocateShortcut"; }

	// operation specific
	HANDLE hReportFile = INVALID_HANDLE_VALUE;
	std::wregex tRegexTarget;
	std::wregex tRegexLink;

public:

	// overrides
	void ProcessObjectAction(ObjectEntry & tObjectEntry) override;

	// constructors
	OperationLocateShortcut(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};