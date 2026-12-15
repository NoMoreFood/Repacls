#include "Processor.h"
#include "InputOutput.h"
#include "Helpers.h"

Processor::Processor(std::vector<std::reference_wrapper<Operation>> oOperations) : oOperationList(std::move(oOperations))
{
	// request each part once, including every part needed by a descriptor reader
	for (const Operation& oOperation : oOperationList)
	{
		if (oOperation.AppliesToDacl || oOperation.AppliesToSd) iInformationToLookup |= DACL_SECURITY_INFORMATION;
		if (oOperation.AppliesToSacl || oOperation.AppliesToSd) iInformationToLookup |= SACL_SECURITY_INFORMATION;
		if (oOperation.AppliesToOwner || oOperation.AppliesToSd) iInformationToLookup |= OWNER_SECURITY_INFORMATION;
		if (oOperation.AppliesToGroup || oOperation.AppliesToSd) iInformationToLookup |= GROUP_SECURITY_INFORMATION;
	}
}

void Processor::AnalyzeSecurity(ObjectEntry& oEntry)
{
	++ItemsScanned;
	InputOutput::AddFile(oEntry.Name);

	// associate system errors with the current object before continuing the scan
	auto ReportError = [](const WCHAR* sMessage, DWORD iError)
	{
		// FormatMessage limits a system message to 64 KiB.
		constexpr DWORD iCapacity = 32768;
		std::wstring sError(iCapacity, L'\0');
		const auto iLength = FormatMessage(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS |
			FORMAT_MESSAGE_MAX_WIDTH_MASK, nullptr, iError, 0, sError.data(), iCapacity, nullptr);
		sError.resize(iLength);
		InputOutput::AddError(sMessage, sError);
		InputOutput::WriteToScreen();
	};

	// keep an absolute view so ordered readers always observe pending changes
	SmartPointer<PSECURITY_DESCRIPTOR, LocalFree> tStorage;
	SECURITY_DESCRIPTOR tCurrent{};
	auto ReadParts = [&]() noexcept
	{
		BOOL bPresent = FALSE, bDefaulted = FALSE;
		DWORD iRevision = 0;
		InitializeSecurityDescriptor(&tCurrent, SECURITY_DESCRIPTOR_REVISION);
		GetSecurityDescriptorControl(tStorage, &tCurrent.Control, &iRevision);
		tCurrent.Control &= ~SE_SELF_RELATIVE;
		GetSecurityDescriptorRMControl(tStorage, &tCurrent.Sbz1);
		GetSecurityDescriptorDacl(tStorage, &bPresent, &tCurrent.Dacl, &bDefaulted);
		GetSecurityDescriptorSacl(tStorage, &bPresent, &tCurrent.Sacl, &bDefaulted);
		GetSecurityDescriptorOwner(tStorage, &tCurrent.Owner, &bDefaulted);
		GetSecurityDescriptorGroup(tStorage, &tCurrent.Group, &bDefaulted);
	};

	if (iInformationToLookup)
	{
		const DWORD iError = GetNamedSecurityInfo(oEntry.Name.c_str(), oEntry.ObjectType, iInformationToLookup,
			nullptr, nullptr, nullptr, nullptr, &tStorage);
		if (iError != ERROR_SUCCESS)
		{
			++ItemsReadFailures;
			ReportError(L"Unable to read security information", iError);
			return;
		}
		ReadParts();
	}

	// replacement ACLs are owned separately from the backing descriptor and cached SIDs
	bool bOwnDacl = false, bOwnSacl = false;
	auto ReleaseAcls = [&]()
	{
		if (std::exchange(bOwnDacl, false)) LocalFree(tCurrent.Dacl);
		if (std::exchange(bOwnSacl, false)) LocalFree(tCurrent.Sacl);
	};

	SECURITY_INFORMATION iCommit = 0;
	bool bSetProtection = false;
	for (Operation& oOperation : oOperationList)
	{
		if (oOperation.AppliesToChildrenOnly && oEntry.Depth == 0) continue;
		if (oOperation.AppliesToObject) oOperation.ProcessObjectAction(oEntry);

		// make edited components explicit in the descriptor
		if (oOperation.AppliesToDacl && oOperation.ProcessAclAction(L"DACL", oEntry, tCurrent.Dacl, bOwnDacl))
		{
			iCommit |= DACL_SECURITY_INFORMATION;
			tCurrent.Control |= SE_DACL_PRESENT;
			tCurrent.Control &= ~SE_DACL_DEFAULTED;
		}
		if (oOperation.AppliesToSacl && oOperation.ProcessAclAction(L"SACL", oEntry, tCurrent.Sacl, bOwnSacl))
		{
			iCommit |= SACL_SECURITY_INFORMATION;
			tCurrent.Control |= SE_SACL_PRESENT;
			tCurrent.Control &= ~SE_SACL_DEFAULTED;
		}
		if (oOperation.AppliesToOwner && oOperation.ProcessSidAction(L"OWNER", oEntry, tCurrent.Owner))
		{
			iCommit |= OWNER_SECURITY_INFORMATION;
			tCurrent.Control &= ~SE_OWNER_DEFAULTED;
		}
		if (oOperation.AppliesToGroup && oOperation.ProcessSidAction(L"GROUP", oEntry, tCurrent.Group))
		{
			iCommit |= GROUP_SECURITY_INFORMATION;
			tCurrent.Control &= ~SE_GROUP_DEFAULTED;
		}
		if (oOperation.EnableInheritance)
		{
			tCurrent.Control &= ~(SE_DACL_PROTECTED | SE_SACL_PROTECTED);
			bSetProtection = true;
		}
		if (!oOperation.AppliesToSd) continue;

		// a restore supersedes earlier edits, absent identities leave the stored owner or group unchanged
		auto tReplacement = oOperation.ProcessSdAction(oEntry.Name, &tCurrent);
		if (!tReplacement) continue;
		ReleaseAcls();
		tStorage = tReplacement;
		ReadParts();
		bSetProtection = true;
		iCommit = DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION;
		if (tCurrent.Owner) iCommit |= OWNER_SECURITY_INFORMATION;
		if (tCurrent.Group) iCommit |= GROUP_SECURITY_INFORMATION;
	}

	// commit protection from the final descriptor so the last inheritance operation wins
	InputOutput::WriteToScreen();
	if (bSetProtection)
	{
		iCommit |= CheckBitSet(tCurrent.Control, SE_DACL_PROTECTED) ?
			PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION;
		iCommit |= CheckBitSet(tCurrent.Control, SE_SACL_PROTECTED) ?
			PROTECTED_SACL_SECURITY_INFORMATION : UNPROTECTED_SACL_SECURITY_INFORMATION;
	}
	if (iCommit && !InputOutput::InWhatIfMode())
	{
		const DWORD iError = SetNamedSecurityInfo(oEntry.Name.data(), oEntry.ObjectType, iCommit,
			(iCommit & OWNER_SECURITY_INFORMATION) ? tCurrent.Owner : nullptr,
			(iCommit & GROUP_SECURITY_INFORMATION) ? tCurrent.Group : nullptr,
			(iCommit & DACL_SECURITY_INFORMATION) ? tCurrent.Dacl : nullptr,
			(iCommit & SACL_SECURITY_INFORMATION) ? tCurrent.Sacl : nullptr);
		if (iError == ERROR_SUCCESS) ++ItemsUpdatedSuccess;
		else
		{
			++ItemsUpdatedFailure;
			ReportError(L"Unable to update security information", iError);
		}
	}

	ReleaseAcls();
}
