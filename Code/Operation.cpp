#include "Operation.h"
#include "OperationBackupSecurity.h"
#include "OperationCanonicalizeAcls.h"
#include "OperationCheckCanonical.h"
#include "OperationCompact.h"
#include "OperationCopyMap.h"
#include "OperationDepth.h"
#include "OperationDomainPaths.h"
#include "OperationFindAccount.h"
#include "OperationFindDomain.h"
#include "OperationFindNullAcl.h"
#include "OperationGrantDenyPerms.h"
#include "OperationHelp.h"
#include "OperationInheritChildren.h"
#include "OperationLocate.h"
#include "OperationLocateHash.h"
#include "OperationLocateShortcut.h"
#include "OperationLocateText.h"
#include "OperationLog.h"
#include "OperationMoveDomain.h"
#include "OperationNoHiddenSystem.h"
#include "OperationPath.h"
#include "OperationPathList.h"
#include "OperationPathMode.h"
#include "OperationPrintDescriptor.h"
#include "OperationQuiet.h"
#include "OperationRemoveAccount.h"
#include "OperationRemoveDomain.h"
#include "OperationRemoveRedundant.h"
#include "OperationRemoveStreams.h"
#include "OperationReplaceAccount.h"
#include "OperationReplaceMap.h"
#include "OperationReport.h"
#include "OperationResetChildren.h"
#include "OperationRestoreSecurity.h"
#include "OperationSetOwner.h"
#include "OperationSharePaths.h"
#include "OperationSidHistory.h"
#include "OperationThreads.h"
#include "OperationWhatIf.h"
#include "InputOutput.h"
#include "Helpers.h"

#include <cerrno>

template<typename T>
static std::unique_ptr<Operation> CreateOperation(std::queue<std::wstring>& oArgList, const std::wstring& sCommand)
{
	return std::make_unique<T>(oArgList, sCommand);
}

std::unique_ptr<Operation> Operation::CreateInstance(std::queue<std::wstring>& oArgList)
{
	// Map each supported command and alias to its operation.
	struct Command
	{
		const WCHAR* Name;
		std::unique_ptr<Operation> (*Create)(std::queue<std::wstring>&, const std::wstring&);
	};
	static constexpr Command aCommands[] =
	{
		{ L"?", CreateOperation<OperationHelp> },
		{ L"AddAccountIfMissing", CreateOperation<OperationGrantDenyPerms> },
		{ L"BackupSecurity", CreateOperation<OperationBackupSecurity> },
		{ L"CanonicalizeAcls", CreateOperation<OperationCanonicalizeAcls> },
		{ L"CheckCanonical", CreateOperation<OperationCheckCanonical> },
		{ L"Compact", CreateOperation<OperationCompact> },
		{ L"CopyDomain", CreateOperation<OperationMoveDomain> },
		{ L"CopyMap", CreateOperation<OperationCopyMap> },
		{ L"DenyPerms", CreateOperation<OperationGrantDenyPerms> },
		{ L"DomainPaths", CreateOperation<OperationDomainPaths> },
		{ L"DomainPathsWithSite", CreateOperation<OperationDomainPaths> },
		{ L"FindAccount", CreateOperation<OperationFindAccount> },
		{ L"FindDomain", CreateOperation<OperationFindDomain> },
		{ L"FindNullAcl", CreateOperation<OperationFindNullAcl> },
		{ L"GrantPerms", CreateOperation<OperationGrantDenyPerms> },
		{ L"H", CreateOperation<OperationHelp> },
		{ L"Help", CreateOperation<OperationHelp> },
		{ L"InheritChildren", CreateOperation<OperationInheritChildren> },
		{ L"Locate", CreateOperation<OperationLocate> },
		{ L"LocateHash", CreateOperation<OperationLocateHash> },
		{ L"LocateShortcut", CreateOperation<OperationLocateShortcut> },
		{ L"LocateText", CreateOperation<OperationLocateText> },
		{ L"Log", CreateOperation<OperationLog> },
		{ L"MaxDepth", CreateOperation<OperationDepth> },
		{ L"MoveDomain", CreateOperation<OperationMoveDomain> },
		{ L"NoHiddenSystem", CreateOperation<OperationNoHiddenSystem> },
		{ L"Path", CreateOperation<OperationPath> },
		{ L"PathList", CreateOperation<OperationPathList> },
		{ L"PathMode", CreateOperation<OperationPathMode> },
		{ L"PrintDescriptor", CreateOperation<OperationPrintDescriptor> },
		{ L"Quiet", CreateOperation<OperationQuiet> },
		{ L"RemoveAccount", CreateOperation<OperationRemoveAccount> },
		{ L"RemoveDomain", CreateOperation<OperationRemoveDomain> },
		{ L"RemoveOrphans", CreateOperation<OperationRemoveDomain> },
		{ L"RemoveRedundant", CreateOperation<OperationRemoveRedundant> },
		{ L"RemoveStreams", CreateOperation<OperationRemoveStreams> },
		{ L"RemoveStreamsByName", CreateOperation<OperationRemoveStreams> },
		{ L"ReplaceAccount", CreateOperation<OperationReplaceAccount> },
		{ L"ReplaceMap", CreateOperation<OperationReplaceMap> },
		{ L"Report", CreateOperation<OperationReport> },
		{ L"ResetChildren", CreateOperation<OperationResetChildren> },
		{ L"RestoreSecurity", CreateOperation<OperationRestoreSecurity> },
		{ L"SetOwner", CreateOperation<OperationSetOwner> },
		{ L"SharePaths", CreateOperation<OperationSharePaths> },
		{ L"Threads", CreateOperation<OperationThreads> },
		{ L"UpdateHistoricalSids", CreateOperation<OperationSidHistory> },
		{ L"WhatIf", CreateOperation<OperationWhatIf> },
	};

	// Accept slash or dash prefixes and pass the canonical spelling to each operation.
	auto sCommand = NextArgument(oArgList);
	if (sCommand.front() == L'/' || sCommand.front() == L'-')
	{
		sCommand.erase(0, 1);
		for (const auto& tCommand : aCommands)
		{
			if (_wcsicmp(sCommand.c_str(), tCommand.Name) == 0)
				return tCommand.Create(oArgList, tCommand.Name);
		}
		ConvertToUpper(sCommand);
	}

	Print(L"ERROR: Unrecognized parameter '{}'", sCommand);
	std::exit(-1);
}

PSID Operation::GetSidFromAce(PACE_ACCESS_HEADER tAce) noexcept
{
	PSID pSid = &reinterpret_cast<ACCESS_ALLOWED_ACE*>(tAce)->SidStart;
	if (tAce->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
		tAce->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE ||
		tAce->AceType == SYSTEM_AUDIT_OBJECT_ACE_TYPE ||
		tAce->AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE ||
		tAce->AceType == ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE ||
		tAce->AceType == SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE)
	{
		ACCESS_ALLOWED_OBJECT_ACE* oObjectAce = reinterpret_cast<ACCESS_ALLOWED_OBJECT_ACE*>(tAce);
		LPBYTE pSidStart = reinterpret_cast<LPBYTE>(&oObjectAce->ObjectType);
		if (oObjectAce->Flags & ACE_OBJECT_TYPE_PRESENT) pSidStart += sizeof(GUID);
		if (oObjectAce->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT) pSidStart += sizeof(GUID);
		pSid = (SID*)pSidStart;
	}
	return pSid;
}

bool Operation::ProcessAclAction(const WCHAR * const sSdPart, ObjectEntry & tObjectEntry, PACL & tCurrentAcl, bool & bAclReplacement)
{
	// return immediately if acl is null
	if (tCurrentAcl == nullptr) return false;

	// flag to note whether a change was actually made
	bool bMadeChange = false;
	bool bSkipIncrement = false;

	PACE_ACCESS_HEADER tAce = FirstAce(tCurrentAcl);
	for (ULONG iEntry = 0; iEntry < tCurrentAcl->AceCount;
		tAce = (bSkipIncrement) ? tAce : NextAce(tAce), iEntry += (bSkipIncrement) ? 0 : 1)
	{
		// reset skip increment variable
		bSkipIncrement = false;

		// do not bother with inherited aces
		if (IsInherited(tAce)) continue;

		// convenience variable for sid associated with ace
		PSID const tCurrentSid = GetSidFromAce(tAce);

		PSID tResultantSid = nullptr;
		const SidActionResult tResult = DetermineSid(sSdPart, tObjectEntry, tCurrentSid, tResultantSid);

		if (tResult == Remove)
		{
			DeleteAce(tCurrentAcl, iEntry);
			bMadeChange = true;
			bSkipIncrement = true;
			continue;
		}
		else if (tResult == Replace)
		{
			PSID const tOldSid = tCurrentSid;
			PSID const tNewSid = tResultantSid;
			if (tNewSid == nullptr)
			{
				InputOutput::AddError(L"Unable to resolve replacement SID.", sSdPart);
				continue;
			}
			const DWORD iOldLen = SidLength(tOldSid);
			const DWORD iNewLen = SidLength(tNewSid);

			// skip unchanged sids while continuing the remaining mappings
			if (SidMatch(tOldSid, tNewSid)) continue;

			// if lengths are equals just overwrite the old sid with the new sid
			if (iOldLen == iNewLen)
			{
				memcpy(tOldSid, tNewSid, iNewLen);
				bMadeChange = true;
				continue;
			}

			// retain a valid ACL when a longer SID would exceed its size field
			ACL_SIZE_INFORMATION tAclInfo{};
			if (!GetAclInformation(tCurrentAcl, &tAclInfo, sizeof(tAclInfo), AclSizeInformation) ||
				tAclInfo.AclBytesInUse + iNewLen - iOldLen > MAXWORD)
			{
				InputOutput::AddError(L"Unable to replace SID within the ACL size limit.", sSdPart);
				continue;
			}
			const DWORD iAclSize = tAclInfo.AclBytesInUse + iNewLen - iOldLen;

			// casted convenience variables
			PACL const tAcl = tCurrentAcl;
			PBYTE const tAclLoc = (PBYTE)tAcl;
			PBYTE const tAceLoc = (PBYTE)tAce;
			PBYTE const tOldSidLoc = static_cast<PBYTE>(tOldSid);
			const auto iAceOffset = tAceLoc - tAclLoc;
			const auto iSidOffset = tOldSidLoc - tAclLoc;
			const auto iTailSize = tAclInfo.AclBytesInUse - iSidOffset - iOldLen;

			// reuse available capacity while retaining callback data and following entries
			if (iAclSize <= tAcl->AclSize)
			{
				memmove(tOldSidLoc + iNewLen, tOldSidLoc + iOldLen, iTailSize);
				memcpy(tOldSid, tNewSid, iNewLen);
			}

			// if the size is bigger than we should expand the acl to accommodate the
			// new size and then copy the various parts into the new memory
			else
			{
				PBYTE const tNewAcl = static_cast<PBYTE>(LocalAlloc(LMEM_FIXED, iAclSize));
				if (tNewAcl == nullptr)
				{
					Print(L"ERROR: Unable to allocate memory for new SID.");
					std::exit(-1);
				}

				memcpy(tNewAcl, tAclLoc, iSidOffset);
				memcpy(tNewAcl + iSidOffset, tNewSid, iNewLen);
				memcpy(tNewAcl + iSidOffset + iNewLen, tOldSidLoc + iOldLen, iTailSize);

				// free the existing pointer and update the value that was passed
				if (bAclReplacement) LocalFree(tAcl);
				tAce = (PACE_ACCESS_HEADER)(tNewAcl + iAceOffset);
				tCurrentAcl = (PACL)tNewAcl;
				bAclReplacement = true;
			}

			// update size in ace header
			tAce->AceSize += static_cast<WORD>(iNewLen - iOldLen);

			// update the ACL size after its storage and ACE header are ready
			tCurrentAcl->AclSize = static_cast<WORD>(iAclSize);
			bMadeChange = true;
		}
	}

	// return flag to indicate something has actually changed
	return bMadeChange;
}

bool Operation::CopyAcl(const WCHAR* sSdPart, PACL& tCurrentAcl, bool& bAclReplacement,
	const std::function<PSID(PSID)>& ResolveTarget)
{
	if (!tCurrentAcl) return false;

	// resolve only the original explicit entries, never a copy added by this operation
	struct Copy
	{
		PACE_ACCESS_HEADER Source;
		PSID Target;
		DWORD Index;
	};
	std::vector<Copy> oCopies;
	DWORD iExtraSize = 0;
	auto tAce = FirstAce(tCurrentAcl);
	for (DWORD i = 0; i < tCurrentAcl->AceCount; ++i, tAce = NextAce(tAce))
	{
		if (IsInherited(tAce) || (tAce->AceType != ACCESS_ALLOWED_ACE_TYPE &&
			tAce->AceType != ACCESS_DENIED_ACE_TYPE && tAce->AceType != SYSTEM_AUDIT_ACE_TYPE)) continue;
		const auto tSource = GetSidFromAce(tAce);
		const auto tTarget = ResolveTarget(tSource);
		if (!tTarget || SidMatch(tSource, tTarget)) continue;

		// avoid duplicate grants, denies and audits without combining different inheritance or audit flags
		auto Covers = [&](PACE_ACCESS_HEADER tOther, PSID tSid)
		{
			return tOther->AceType == tAce->AceType && tOther->AceFlags == tAce->AceFlags &&
				(tOther->Mask & tAce->Mask) == tAce->Mask && SidMatch(tSid, tTarget);
		};
		auto tOther = FirstAce(tCurrentAcl);
		DWORD j = 0;
		for (; j < tCurrentAcl->AceCount; ++j, tOther = NextAce(tOther))
		{
			if (tOther->AceType == tAce->AceType && Covers(tOther, GetSidFromAce(tOther))) break;
		}
		if (j < tCurrentAcl->AceCount || std::ranges::any_of(oCopies, [&](const Copy& oCopy)
		{
			return Covers(oCopy.Source, oCopy.Target);
		})) continue;

		oCopies.push_back({ tAce, tTarget, i + 1 + static_cast<DWORD>(oCopies.size()) });
		iExtraSize += sizeof(ACE_ACCESS_HEADER) + SidLength(tTarget);
	}
	if (oCopies.empty()) return false;

	// keep the original ACL intact if any copy cannot be inserted
	ACL_SIZE_INFORMATION tInfo{};
	if (!OperationCheckCanonical::IsAclCanonical(tCurrentAcl) ||
		!GetAclInformation(tCurrentAcl, &tInfo, sizeof(tInfo), AclSizeInformation) ||
		tInfo.AclBytesInUse + iExtraSize > MAXWORD)
	{
		InputOutput::AddError(L"Cannot copy entries into a noncanonical or oversized ACL.", sSdPart);
		return false;
	}

	const DWORD iSize = tInfo.AclBytesInUse + iExtraSize;
	SmartPointer<PACL, LocalFree> tNewAcl(static_cast<PACL>(LocalAlloc(LMEM_FIXED, iSize)));
	if (!tNewAcl)
	{
		InputOutput::AddError(L"Could not allocate the updated ACL.", sSdPart);
		return false;
	}
	memcpy(tNewAcl, tCurrentAcl, tInfo.AclBytesInUse);
	tNewAcl->AclSize = static_cast<WORD>(iSize);

	// place each copy beside its source to preserve access order and both audit outcomes
	for (const auto& [tOriginal, tTarget, iIndex] : oCopies)
	{
		struct { ACE_ACCESS_HEADER Header; BYTE Sid[SECURITY_MAX_SID_SIZE]; } tCopy;
		tCopy.Header = *tOriginal;
		tCopy.Header.AceSize = static_cast<WORD>(sizeof(tCopy.Header) + SidLength(tTarget));
		memcpy(tCopy.Sid, tTarget, SidLength(tTarget));
		if (!AddAce(tNewAcl, tNewAcl->AclRevision, iIndex, &tCopy, tCopy.Header.AceSize))
		{
			InputOutput::AddError(L"Could not copy the access control entry.", sSdPart);
			return false;
		}
	}

	for (const auto& oCopy : oCopies)
	{
		InputOutput::AddInfo(L"Copying '" + GetNameFromSidEx(GetSidFromAce(oCopy.Source)) + L"' to '" +
			GetNameFromSidEx(oCopy.Target) + L"'", sSdPart);
	}
	if (bAclReplacement) LocalFree(tCurrentAcl);
	tCurrentAcl = std::exchange(*tNewAcl, nullptr);
	bAclReplacement = true;
	return true;
}

bool Operation::ProcessSidAction(const WCHAR* sSdPart, ObjectEntry& tObjectEntry, PSID& tCurrentSid)
{
	PSID tResultantSid = nullptr;
	const auto tResult = DetermineSid(sSdPart, tObjectEntry, tCurrentSid, tResultantSid);
	if (tResult == Nothing) return false;

	// use the built-in Administrators group when removing an owner or group
	if (tResult == Remove) tResultantSid = GetSidFromName(L"S-1-5-32-544");
	if (!tResultantSid)
	{
		InputOutput::AddError(L"Unable to resolve replacement SID.", sSdPart);
		return false;
	}
	if (SidMatch(tCurrentSid, tResultantSid)) return false;
	tCurrentSid = tResultantSid;
	return true;
}

std::wstring Operation::NextArgument(std::queue<std::wstring>& oArgList)
{
	// keep paths and regular expressions intact
	if (oArgList.empty() || oArgList.front().empty())
	{
		Print(L"ERROR: An option that was specified is missing a required parameter.");
		std::exit(-1);
	}

	auto sValue = std::move(oArgList.front());
	oArgList.pop();
	return sValue;
}

std::vector<std::wstring> Operation::SplitArgs(const std::wstring& sInput, WCHAR cDelimiter)
{
	// preserve empty fields so a missing scope cannot broaden an operation
	std::vector<std::wstring> oItems;
	size_t iStart = 0;
	for (;;)
	{
		const size_t iEnd = sInput.find(cDelimiter, iStart);
		oItems.emplace_back(sInput, iStart, iEnd - iStart);
		if (iEnd == std::wstring::npos) return oItems;
		iStart = iEnd + 1;
	}
}

std::vector<std::wstring> Operation::ProcessAndCheckArgs(size_t iArgsRequired,
	std::queue<std::wstring>& oArgList, WCHAR cDelimiter)
{
	// allow one optional qualifier after the required arguments
	auto oItems = SplitArgs(NextArgument(oArgList), cDelimiter);
	if (oItems.size() < iArgsRequired || oItems.size() > iArgsRequired + 1 ||
		std::ranges::any_of(oItems, [](const auto& sItem) { return sItem.empty(); }))
	{
		Print(L"ERROR: Missing or invalid parameter.");
		std::exit(-1);
	}
	return oItems;
}

std::pair<std::wstring, std::wstring> Operation::PatternArgument(std::queue<std::wstring>& oArgList,
	bool bRequireSuffix)
{
	// a colon in a character class, escape or noncapturing group belongs to the pattern
	auto sValue = NextArgument(oArgList);
	bool bInClass = false;
	for (size_t i = 0; i < sValue.size(); ++i)
	{
		if (sValue.at(i) == L'\\') ++i;
		else if (sValue.at(i) == L'[') bInClass = true;
		else if (sValue.at(i) == L']') bInClass = false;
		else if (sValue.at(i) == L':' && !bInClass &&
			!(i >= 2 && sValue.at(i - 2) == L'(' && sValue.at(i - 1) == L'?'))
		{
			if (i && i + 1 < sValue.size()) return { sValue.substr(0, i), sValue.substr(i + 1) };
			bRequireSuffix = true;
			break;
		}
	}
	if (!bRequireSuffix) return { std::move(sValue), {} };
	Print(L"ERROR: Missing or invalid pattern parameter.");
	std::exit(-1);
}

LONGLONG Operation::ParseNumber(const std::wstring& sValue, const std::wstring& sCommand, LONGLONG iMax)
{
	// require a complete decimal number within the supported range
	errno = 0;
	const auto iValue = std::wcstoll(sValue.c_str(), nullptr, 10);
	if (sValue.empty() || sValue.find_first_not_of(L"0123456789") != std::wstring::npos ||
		errno == ERANGE || iValue > iMax)
	{
		Print(L"ERROR: Invalid number '{}' specified for parameter '{}'.", sValue, sCommand);
		std::exit(-1);
	}
	return iValue;
}

void Operation::ProcessGranularTargetting(std::wstring sScope)
{
	// restrict the requested scope to the parts supported by this operation
	ConvertToUpper(sScope);
	const bool bAllowDacl = AppliesToDacl;
	const bool bAllowSacl = AppliesToSacl;
	const bool bAllowOwner = AppliesToOwner;
	const bool bAllowGroup = AppliesToGroup;
	AppliesToDacl = AppliesToSacl = AppliesToOwner = AppliesToGroup = false;
	for (const auto& sPart : SplitArgs(sScope, L','))
	{
		if (sPart == L"DACL" && bAllowDacl) AppliesToDacl = true;
		else if (sPart == L"SACL" && bAllowSacl) AppliesToSacl = true;
		else if (sPart == L"OWNER" && bAllowOwner) AppliesToOwner = true;
		else if (sPart == L"GROUP" && bAllowGroup) AppliesToGroup = true;
		else
		{
			Print(L"ERROR: Unrecognized scope qualifier '{}'", sPart);
			std::exit(-1);
		}
	}
}
