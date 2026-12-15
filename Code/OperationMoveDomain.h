#pragma once

#include "Operation.h"

class OperationMoveDomain final : public Operation
{

	// operation specific
	PSID tSourceDomain = nullptr;
	bool bCopy = false;
	PSID tTargetDomain = nullptr;
	std::wstring sTargetDomain;

	PSID ResolveTarget(const WCHAR* sSdPart, PSID tCurrentSid);

public:

	// overrides
	bool ProcessAclAction(const WCHAR* sSdPart, ObjectEntry& tObjectEntry, PACL& tCurrentAcl,
		bool& bAclReplacement) override;
	SidActionResult DetermineSid(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PSID tCurrentSid, PSID & tResultantSid) override;

	// constructors
	OperationMoveDomain(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};