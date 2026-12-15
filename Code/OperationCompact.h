#pragma once

#include "Operation.h"

class OperationCompact final : public Operation
{
public:

	// overrides
	bool ProcessAclAction(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement) override;

	// constructors
	OperationCompact(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};

