#include "OperationFindNullAcl.h"
#include "DriverKitPartial.h"
#include "InputOutput.h"

OperationFindNullAcl::OperationFindNullAcl(std::queue<std::wstring>&, const std::wstring&) noexcept
{
	// flag this as being an ace-level action
	AppliesToDacl = true;
}

bool OperationFindNullAcl::ProcessAclAction(const WCHAR* sSdPart, ObjectEntry&, PACL& tCurrentAcl, bool&)
{
	if (tCurrentAcl == nullptr)
	{
		InputOutput::AddInfo(L"Access control list is null", sSdPart);
	}

	return false;
}
