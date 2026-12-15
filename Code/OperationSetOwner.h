#pragma once

#include "Operation.h"

class OperationSetOwner final : public Operation
{

	static std::wstring GetCommand() { return L"SetOwner"; }

	// operation specific
	PSID tOwnerSid = nullptr;
	std::wstring sOwnerSid;

public:

	// overrides
	SidActionResult DetermineSid(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PSID tCurrentSid, PSID & tResultantSid) override;

	// constructors
	OperationSetOwner(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};
