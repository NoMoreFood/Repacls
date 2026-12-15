#include "OperationCompact.h"
#include "DriverKitPartial.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationCompact::OperationCompact(std::queue<std::wstring>&, const std::wstring&) noexcept
{
	// flag this as being an ace-level action
	AppliesToDacl = true;
	AppliesToSacl = true;
}

bool OperationCompact::ProcessAclAction(const WCHAR* sSdPart, ObjectEntry&, PACL& tCurrentAcl, bool&)
{
	// sanity check
	if (tCurrentAcl == nullptr) return false;

	// track whether the acl was actually change so the caller may decide
	// that the change needs to be persisted
	bool bMadeChange = false;

	for (AcePosition oOuter; auto* tAceOuter = oOuter.Get(tCurrentAcl); oOuter = oOuter.After(*tAceOuter))
	{
		// only process standard ace types
		if (tAceOuter->AceType != ACCESS_ALLOWED_ACE_TYPE &&
			tAceOuter->AceType != ACCESS_DENIED_ACE_TYPE &&
			tAceOuter->AceType != SYSTEM_AUDIT_ACE_TYPE) continue;

		// only process explicit entries
		if (IsInherited(tAceOuter)) continue;

		auto oInner = oOuter.After(*tAceOuter);
		while (auto* tAceInner = oInner.Get(tCurrentAcl))
		{
			const auto iEntryInner = oInner.Index;
			oInner = oInner.After(*tAceInner);

			// do not move access rights ahead of an intervening access-control type
			if (tAceOuter->AceType != SYSTEM_AUDIT_ACE_TYPE &&
				tAceInner->AceType != tAceOuter->AceType) break;

			// stop processing completely if the flags are not identical or
			// the flags aren't mergeable with identical masks
			if (tAceInner->AceFlags != tAceOuter->AceFlags &&
				!((tAceInner->Mask == tAceOuter->Mask) &&
				(GetNonOiCiIoBits(tAceInner) == GetNonOiCiIoBits(tAceOuter)))) continue;

			// stop processing completely if we have a mismatching type
			if (tAceInner->AceType != tAceOuter->AceType) continue;

			// if sids are equal then delete this ace
			if (SidMatch(GetSidFromAce(tAceInner), GetSidFromAce(tAceOuter)))
			{
				// the CI and OI flags of entries are mergable since they both add additional
				// permissions.  however, the IO flags effectively blocks access to the parent
				// container so this is merged by setting the bit to zero if either one of the two
				// entries has it unset.
				tAceOuter->AceFlags |= (tAceInner->AceFlags & CONTAINER_INHERIT_ACE);
				tAceOuter->AceFlags |= (tAceInner->AceFlags & OBJECT_INHERIT_ACE);
				tAceOuter->AceFlags &= (!HasInheritOnly(tAceInner) || !HasInheritOnly(tAceOuter)) ? ~INHERIT_ONLY_ACE : ~0;

				// per previous checks, the masks are either identical or mergable so we can
				// unconditionally or them together
				tAceOuter->Mask |= tAceInner->Mask;

				// cleanup the old entry and setup the next interaction to reach the
				// check on the current index
				InputOutput::AddInfo(L"Compacted entries for '" +
					GetNameFromSidEx(GetSidFromAce(tAceInner)) + L"'", sSdPart);
				DeleteAce(tCurrentAcl, iEntryInner);
				oInner = oOuter.After(*tAceOuter);
				bMadeChange = true;
			}
		}
	}

	return bMadeChange;
}
