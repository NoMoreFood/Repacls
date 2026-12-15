#pragma once

#include <regex>

#include "Operation.h"

class OperationReport final : public Operation
{

	static std::wstring GetCommand() { return L"Report"; }

	// operation specific
	HANDLE hReportFile = INVALID_HANDLE_VALUE;
	std::wregex tRegex;

public:

	// overrides
	SidActionResult DetermineSid(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PSID tCurrentSid, PSID & tResultantSid) override;
	bool ProcessAclAction(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement) override;

	// constructors
	OperationReport(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};