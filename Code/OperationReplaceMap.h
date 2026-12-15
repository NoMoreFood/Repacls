#pragma once

#include "Operation.h"
#include "Helpers.h"

class OperationReplaceMap final : public Operation
{

	// operation specific
	std::map<PSID, PSID, SidCompare> oReplaceMap;

public:

	// overrides
	SidActionResult DetermineSid(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PSID tCurrentSid, PSID & tResultantSid) override;

	// constructors
	OperationReplaceMap(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};