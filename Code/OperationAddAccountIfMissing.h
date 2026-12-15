#pragma once

#include "Operation.h"
#include "OperationGrantDenyPerms.h"

class OperationAddAccountIfMissing final : public Operation
{

	// operation specific
	OperationGrantDenyPerms * oDelegate;

public:

	// overrides
	bool ProcessAclAction(const WCHAR * sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement) override;

	// constructors
	OperationAddAccountIfMissing(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);

	// destructor
	~OperationAddAccountIfMissing() override;
};