#pragma once

#include "Operation.h"

class OperationCheckCanonical final : public Operation
{
public:

	// public enums
	enum AceOrder : unsigned char
	{
		Unspecified = 0,
		ExplicitDeny = 1,
		ExplicitAllow = 2,
		Inherited = 3,
		MaxAceOrder
	};

	// public functions
	static AceOrder DetermineAceOrder(PACE_ACCESS_HEADER tAce);
	static bool IsAclCanonical(const PACL & tCurrentAcl);

	// overrides
	bool ProcessAclAction(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement) override;

	// constructors
	OperationCheckCanonical(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};

