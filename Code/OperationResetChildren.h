#pragma once

#include "Operation.h"

class OperationResetChildren final : public Operation
{

	// used for clearing out explicit aces
	ACL tAclNull = { 0, 0, 0, 0, 0 };

public:

	// overrides
	bool ProcessAclAction(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement) noexcept override;

	// constructors
	OperationResetChildren(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};

