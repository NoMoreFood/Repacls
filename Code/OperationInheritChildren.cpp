#include "OperationInheritChildren.h"
#include "DriverKitPartial.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationInheritChildren::OperationInheritChildren(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// flag this as being an ace-level action
	AppliesToDacl = true;
	AppliesToSacl = true;
	AppliesToChildrenOnly = true;
	ExclusiveOperation = true;
	EnableInheritance = true;
}

bool OperationInheritChildren::ProcessAclAction(const WCHAR * const sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement) noexcept
{
	// commit the ACL with inheritance enabled
	return true;
}
