#include "OperationCanonicalizeAcls.h"
#include "OperationCheckCanonical.h"
#include "DriverKitPartial.h"
#include "InputOutput.h"

OperationCanonicalizeAcls::OperationCanonicalizeAcls(std::queue<std::wstring>&, const std::wstring&) noexcept
{
	// flag this as being an ace-level action
	AppliesToDacl = true;
}

bool OperationCanonicalizeAcls::ProcessAclAction(const WCHAR* sSdPart, ObjectEntry&, PACL& tCurrentAcl, bool&)
{
	// sanity check (null acl is considered valid)
	if (tCurrentAcl == nullptr) return false;

	// if no problem, then no need to perform a reorder
	if (OperationCheckCanonical::IsAclCanonical(tCurrentAcl))
	{
		return false;
	}	

	// Reorder complete entries without disturbing the source ACL until the copy is ready.
	thread_local std::array<BYTE, MAXWORD> tNewAclBuffer;
	size_t iUsed = 0;
	DWORD iCopied = 0;
	for (int iAceOrder = 0; iAceOrder < OperationCheckCanonical::MaxAceOrder; ++iAceOrder)
	{
		for (AcePosition oPos; const auto* tAce = oPos.Get(tCurrentAcl); oPos = oPos.After(*tAce))
		{
			if (iAceOrder != OperationCheckCanonical::DetermineAceOrder(tAce)) continue;
			memcpy(&tNewAclBuffer.at(iUsed), tAce, tAce->AceSize);
			iUsed += tAce->AceSize;
			++iCopied;
		}
	}
	if (iCopied != tCurrentAcl->AceCount)
	{
		InputOutput::AddError(L"Invalid access control entry.", sSdPart);
		return false;
	}

	// Only replace the entries, preserving the ACL header and unused space.
	memcpy(AcePosition{}.Get(tCurrentAcl), tNewAclBuffer.data(), iUsed);
	InputOutput::AddInfo(L"Access control list was canonicalized", sSdPart);
	return true;
}
