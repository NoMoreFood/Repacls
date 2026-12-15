#include "OperationResetChildren.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationResetChildren::OperationResetChildren(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// setup null ace for allowing inheritance
	InitializeAcl(&tAclNull, sizeof(tAclNull), ACL_REVISION);

	// flag this as being an ace-level action
	AppliesToDacl = true;
	AppliesToSacl = true;
	AppliesToChildrenOnly = true;
	ExclusiveOperation = true;
	EnableInheritance = true;
}

bool OperationResetChildren::ProcessAclAction(const WCHAR * const sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement) noexcept
{
	// cleanup existing if it had been reallocated
	if (bAclReplacement) LocalFree(tCurrentAcl);
	bAclReplacement = false;

	// setting the null acl will overwrite all explicit entries
	tCurrentAcl = &tAclNull;

	// commit the ACL with inheritance enabled
	return true;
}
