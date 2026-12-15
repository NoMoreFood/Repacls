#pragma once

#include "Operation.h"

class OperationRemoveDomain final : public Operation
{

	// operation specific
	bool bOrphansOnly = false;
	PSID tDomainSid = nullptr;
	std::wstring sDomainName;

public:

	// overrides
	SidActionResult DetermineSid(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PSID tCurrentSid, PSID & tResultantSid) override;

	// constructors
	OperationRemoveDomain(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};