#pragma once

#include "Operation.h"

class OperationReplaceAccount final : public Operation
{

	// operation specific
	PSID tSearchAccount = nullptr;
	std::wstring sSearchAccount;
	PSID tReplaceAccount = nullptr;
	std::wstring sReplaceAccount;

public:

	// overrides
	SidActionResult DetermineSid(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PSID tCurrentSid, PSID & tResultantSid) override;

	// constructors
	OperationReplaceAccount(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};