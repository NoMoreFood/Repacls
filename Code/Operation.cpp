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
	if (!tAce) return nullptr;

	// Object entries have a flags field followed by zero, one or two GUIDs.
	size_t iOffset = sizeof(ACE_ACCESS_HEADER);
	if (tAce->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
		tAce->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE ||
		tAce->AceType == SYSTEM_AUDIT_OBJECT_ACE_TYPE ||
		tAce->AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE ||
		tAce->AceType == ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE ||
		tAce->AceType == SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE)
	{
		const auto* pFlags = NativeRecord<DWORD>(tAce, tAce->AceSize, iOffset);
		if (!pFlags) return nullptr;
		iOffset += sizeof(DWORD);
		if (*pFlags & ACE_OBJECT_TYPE_PRESENT) iOffset += sizeof(GUID);
		if (*pFlags & ACE_INHERITED_OBJECT_TYPE_PRESENT) iOffset += sizeof(GUID);
	}

	// Never read a variable-length SID beyond the end of this entry.
	auto* tSid = NativeRecord<SID>(tAce, tAce->AceSize, iOffset, offsetof(SID, SubAuthority));
	return tSid && SidLength(tSid) <= tAce->AceSize - iOffset ? tSid : nullptr;
}

bool Operation::ProcessAclAction(const WCHAR* sSdPart, ObjectEntry& tObjectEntry, PACL& tCurrentAcl,
	bool& bAclReplacement)
{
	bool bMadeChange = false;
	AcePosition oNext;
	for (AcePosition oPos; auto* tAce = oPos.Get(tCurrentAcl); oPos = oNext)
	{
		oNext = oPos.After(*tAce);
		if (IsInherited(tAce)) continue;
		const auto tOldSid = GetSidFromAce(tAce);
		if (!tOldSid) continue;

		// A deletion shifts the following entry into the current position.
		PSID tNewSid = nullptr;
		const auto tResult = DetermineSid(sSdPart, tObjectEntry, tOldSid, tNewSid);
		if (tResult == Remove)
		{
			if (!DeleteAce(tCurrentAcl, oPos.Index))
			{
				InputOutput::AddError(L"Unable to remove the access control entry.", sSdPart);
				continue;
			}
			bMadeChange = true;
			oNext = oPos;
			continue;
		}
		if (tResult != Replace || SidMatch(tOldSid, tNewSid)) continue;
		if (!tNewSid)
		{
			InputOutput::AddError(L"Unable to resolve replacement SID.", sSdPart);
			continue;
		}

		// Most account replacements leave the entry size unchanged.
		const DWORD iOldLen = SidLength(tOldSid);
		const DWORD iNewLen = SidLength(tNewSid);
		if (iOldLen == iNewLen)
		{
			memcpy(tOldSid, tNewSid, iNewLen);
			bMadeChange = true;
			continue;
		}

		// Validate both length fields before moving any data.
		ACL_SIZE_INFORMATION tInfo{};
		WORD iAclSize = 0, iAceSize = 0;
		if (!GetAclInformation(tCurrentAcl, &tInfo, sizeof(tInfo), AclSizeInformation) ||
			FAILED(DWordToWord(tInfo.AclBytesInUse - iOldLen + iNewLen, &iAclSize)) ||
			FAILED(DWordToWord(tAce->AceSize - iOldLen + iNewLen, &iAceSize)))
		{
			InputOutput::AddError(L"Unable to replace SID within the ACL size limit.", sSdPart);
			continue;
		}

		// Reuse available capacity and preserve callback data and subsequent entries.
		const void* pAcl = tCurrentAcl;
		const size_t iSidOffset = static_cast<const BYTE*>(tOldSid) - static_cast<const BYTE*>(pAcl);
		const auto iTailSize = tInfo.AclBytesInUse - iSidOffset - iOldLen;
		SmartPointer<PACL, LocalFree> tGrowth;
		if (iAclSize > tCurrentAcl->AclSize)
		{
			tGrowth = static_cast<PACL>(LocalAlloc(LMEM_FIXED, iAclSize));
			if (!tGrowth)
			{
				InputOutput::AddError(L"Unable to allocate memory for new SID.", sSdPart);
				continue;
			}
		}

		// Check the complete source and destination before modifying an existing ACL.
		auto* tUpdated = tGrowth.IsValid() ? *tGrowth : tCurrentAcl;
		auto* tUpdatedAce = NativeRecord<ACE_ACCESS_HEADER>(tUpdated, iAclSize, oPos.Offset);
		auto* pTarget = NativeRecord<BYTE>(tUpdated, iAclSize, iSidOffset, iNewLen);
		const auto* pTail = NativeRecord<BYTE>(tCurrentAcl, tInfo.AclBytesInUse, iSidOffset + iOldLen, iTailSize);
		auto* pMoved = NativeRecord<BYTE>(tUpdated, iAclSize, iSidOffset + iNewLen, iTailSize);
		if (!tUpdatedAce || !pTarget || !pTail || !pMoved)
		{
			InputOutput::AddError(L"Invalid access control entry.", sSdPart);
			continue;
		}
		if (tGrowth.IsValid()) memcpy(tUpdated, tCurrentAcl, iSidOffset);
		if (iTailSize) memmove(pMoved, pTail, iTailSize);
		memcpy(pTarget, tNewSid, iNewLen);

		// Publish the new lengths and resume after the resized entry.
		tUpdated->AclSize = iAclSize;
		tUpdatedAce->AceSize = iAceSize;
		oNext = oPos.After(*tUpdatedAce);
		if (tGrowth.IsValid())
		{
			if (bAclReplacement) LocalFree(tCurrentAcl);
			tCurrentAcl = std::exchange(*tGrowth, nullptr);
			bAclReplacement = true;
		}
		bMadeChange = true;
	}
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
	for (AcePosition oPos; auto* tAce = oPos.Get(tCurrentAcl); oPos = oPos.After(*tAce))
	{
		if (IsInherited(tAce) || (tAce->AceType != ACCESS_ALLOWED_ACE_TYPE &&
			tAce->AceType != ACCESS_DENIED_ACE_TYPE && tAce->AceType != SYSTEM_AUDIT_ACE_TYPE)) continue;
		const auto tSource = GetSidFromAce(tAce);
		if (!tSource) continue;
		const auto tTarget = ResolveTarget(tSource);
		if (!tTarget || SidMatch(tSource, tTarget)) continue;

		// avoid duplicate grants, denies and audits without combining different inheritance or audit flags
		auto Covers = [&](PACE_ACCESS_HEADER tOther, PSID tSid)
		{
			return tOther->AceType == tAce->AceType && tOther->AceFlags == tAce->AceFlags &&
				(tOther->Mask & tAce->Mask) == tAce->Mask && SidMatch(tSid, tTarget);
		};
		bool bCovered = false;
		for (AcePosition oOther; auto* tOther = oOther.Get(tCurrentAcl); oOther = oOther.After(*tOther))
		{
			if (tOther->AceType != tAce->AceType || !Covers(tOther, GetSidFromAce(tOther))) continue;
			bCovered = true;
			break;
		}
		if (bCovered || std::ranges::any_of(oCopies, [&](const Copy& oCopy)
		{
			return Covers(oCopy.Source, oCopy.Target);
		})) continue;

		oCopies.push_back({ tAce, tTarget, oPos.Index + 1 });
		iExtraSize += sizeof(ACE_ACCESS_HEADER) + SidLength(tTarget);
	}
	if (oCopies.empty()) return false;

	// keep the original ACL intact if any copy cannot be inserted
	ACL_SIZE_INFORMATION tInfo{};
	WORD iSize = 0;
	if (!OperationCheckCanonical::IsAclCanonical(tCurrentAcl) ||
		!GetAclInformation(tCurrentAcl, &tInfo, sizeof(tInfo), AclSizeInformation) ||
		FAILED(DWordToWord(tInfo.AclBytesInUse + iExtraSize, &iSize)))
	{
		InputOutput::AddError(L"Cannot copy entries into a noncanonical or oversized ACL.", sSdPart);
		return false;
	}

	SmartPointer<PACL, LocalFree> tNewAcl(static_cast<PACL>(LocalAlloc(LMEM_FIXED, iSize)));
	if (!tNewAcl)
	{
		InputOutput::AddError(L"Could not allocate the updated ACL.", sSdPart);
		return false;
	}
	memcpy(tNewAcl, tCurrentAcl, tInfo.AclBytesInUse);
	tNewAcl->AclSize = iSize;

	// place each copy beside its source to preserve access order and both audit outcomes
	DWORD iInserted = 0;
	for (const auto& [tOriginal, tTarget, iIndex] : oCopies)
	{
		struct { ACE_ACCESS_HEADER Header; std::array<BYTE, SECURITY_MAX_SID_SIZE> Sid; } tCopy;
		tCopy.Header = *tOriginal;
		const auto iLength = SidLength(tTarget);
		if (iLength > tCopy.Sid.size() || FAILED(SizeTToWord(sizeof(tCopy.Header) + iLength, &tCopy.Header.AceSize)))
		{
			InputOutput::AddError(L"Invalid target SID size.", sSdPart);
			return false;
		}
		memcpy(tCopy.Sid.data(), tTarget, iLength);
		if (!AddAce(tNewAcl, tNewAcl->AclRevision, iIndex + iInserted, &tCopy, tCopy.Header.AceSize))
		{
			InputOutput::AddError(L"Could not copy the access control entry.", sSdPart);
			return false;
		}
		++iInserted;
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
