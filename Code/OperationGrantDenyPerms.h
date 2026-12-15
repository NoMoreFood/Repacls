#pragma once

#include "Operation.h"

class OperationGrantDenyPerms final : public Operation
{

	// operation specific
	EXPLICIT_ACCESS tEa{};
	std::wstring sIdentity;
	std::wstring sPerms;

public:

	// overrides
	bool ProcessAclAction(const WCHAR* sSdPart, ObjectEntry& tObjectEntry, PACL& tCurrentAcl, bool& bAclReplacement) override;

	// constructors
	OperationGrantDenyPerms(std::queue<std::wstring>& oArgList, const std::wstring & sCommand);
};