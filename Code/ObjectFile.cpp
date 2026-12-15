#define UMDF_USING_NTSTATUS
#include <ntstatus.h>

#include "InputOutput.h"
#include "ObjectFile.h"
#include "DriverKitPartial.h"
#include "Helpers.h"
#include "OperationDepth.h"

void ObjectFile::GetBaseObject(std::wstring sPath)
{
	// drive roots must take the form X:\. to resolve correctly
	if (sPath.ends_with(L':')) sPath += L"\\.";
	else if (sPath.ends_with(L":\\")) sPath += L'.';

	// convert the path to a long path that is compatible with the other call
	UNICODE_STRING tPathU{};
	if (!RtlDosPathNameToNtPathName_U(sPath.data(), &tPathU, nullptr, nullptr))
	{
		Print(L"ERROR: Could not resolve path '{}'.", sPath);
		std::exit(-1);
	}

	// to get the process started, we need to have one entry so
	// we will set that to the passed argument
	ObjectEntry oEntryFirst;

	// copy it to a null terminated string
	oEntryFirst.Name = std::wstring(tPathU.Buffer, tPathU.Length / sizeof(WCHAR));
	RtlFreeUnicodeString(&tPathU);

	// get common file attributes
	WIN32_FILE_ATTRIBUTE_DATA tData = {};
	if (GetFileAttributesExW(oEntryFirst.Name.c_str(), GetFileExInfoStandard, &tData) == 0)
	{
		Print(L"ERROR: Could not get file attributes for '{}'.", oEntryFirst.Name);
		std::exit(-1);
	}
	oEntryFirst.Depth = 0;
	oEntryFirst.ObjectType = SE_FILE_OBJECT;
	oEntryFirst.FileSize = { { tData.nFileSizeLow, std::bit_cast<LONG>(tData.nFileSizeHigh) } };
	oEntryFirst.Attributes = tData.dwFileAttributes;
	oEntryFirst.CreationTime = tData.ftCreationTime;
	oEntryFirst.ModifiedTime = tData.ftLastWriteTime;

	oProcessor.GetQueue().Push(std::move(oEntryFirst));
}

void ObjectFile::GetChildObjects(ObjectEntry& oEntry)
{
	// skip if hidden and system
	if (IsHiddenSystem(oEntry.Attributes) && InputOutput::ExcludeHiddenSystem()) return;

	// do security analysis
	oProcessor.AnalyzeSecurity(oEntry);

	// stop before enumerating children outside the requested scan depth
	if (!IsDirectory(oEntry.Attributes) || oEntry.Depth >= OperationDepth::MaxDepth()) return;

	// construct a string that can be used in the rtl apis
	UNICODE_STRING tPathU{};
	if (FAILED(SizeTToUShort(oEntry.Name.size() * sizeof(WCHAR), &tPathU.Length)))
	{
		InputOutput::AddError(L"Directory path is too long to enumerate.");
		InputOutput::WriteToScreen();
		++oProcessor.ItemsEnumerationFailures;
		return;
	}
	tPathU.MaximumLength = tPathU.Length;
	tPathU.Buffer = oEntry.Name.data();

	// update object attributes object
	OBJECT_ATTRIBUTES oAttributes;
	InitializeObjectAttributes(&oAttributes, nullptr, OBJ_CASE_INSENSITIVE, nullptr, nullptr)
	oAttributes.ObjectName = &tPathU;

	// get an open file handle
	SmartPointer<HANDLE, NtClose> hFindFile;
	IO_STATUS_BLOCK IoStatusBlock = {};
	NTSTATUS Status = NtOpenFile(&hFindFile, FILE_LIST_DIRECTORY | SYNCHRONIZE,
		&oAttributes, &IoStatusBlock, FILE_SHARE_READ | FILE_SHARE_WRITE,
		FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT |
		((oEntry.Depth == 0) ? 0 : FILE_OPEN_REPARSE_POINT));

	if (Status != STATUS_SUCCESS)
	{
		if (Status == STATUS_ACCESS_DENIED)
			InputOutput::AddError(L"Access denied error occurred while enumerating directory");
		else if (Status == STATUS_OBJECT_PATH_NOT_FOUND || Status == STATUS_OBJECT_NAME_NOT_FOUND)
			InputOutput::AddError(L"Path not found error occurred while enumerating directory");
		else
			InputOutput::AddError(L"Unknown error occurred while enumerating directory");
		InputOutput::WriteToScreen();
		++oProcessor.ItemsEnumerationFailures;
		return;
	}

	// enumerate files in the directory
	for (bool bFirstRun = true; true; bFirstRun = false)
	{
		// child processing changes the current diagnostic path
		InputOutput::AddFile(oEntry.Name);
		alignas(FILE_DIRECTORY_INFORMATION) thread_local std::array<BYTE, MAX_DIRECTORY_BUFFER> DirectoryInfo;
		Status = NtQueryDirectoryFile(hFindFile, nullptr, nullptr, nullptr, &IoStatusBlock,
		    DirectoryInfo.data(), MAX_DIRECTORY_BUFFER, static_cast<FILE_INFORMATION_CLASS>(FileDirectoryInformation),
		    FALSE, nullptr, (bFirstRun) ? TRUE : FALSE);

		// done processing
		if (Status == STATUS_NO_MORE_FILES) break;

		if (Status != 0 || IoStatusBlock.Information > DirectoryInfo.size())
		{
			InputOutput::AddError(L"An error occurred while enumerating items in the directory");
			++oProcessor.ItemsEnumerationFailures;
			break;
		}

		// Check record boundaries before using the variable-length file name.
		constexpr size_t iHeader = offsetof(FILE_DIRECTORY_INFORMATION, FileName);
		const size_t iLength = IoStatusBlock.Information;
		size_t iNext = 0;
		do
		{
			const size_t iOffset = iNext;
			const auto* oInfo = NativeRecord<FILE_DIRECTORY_INFORMATION>(
				DirectoryInfo.data(), iLength, iOffset, iHeader);
			if (!oInfo || oInfo->FileNameLength % sizeof(WCHAR) ||
				oInfo->FileNameLength > iLength - iOffset - iHeader ||
				(oInfo->NextEntryOffset && (oInfo->NextEntryOffset < iHeader + oInfo->FileNameLength ||
					oInfo->NextEntryOffset >= iLength - iOffset)))
			{
				InputOutput::AddError(L"Invalid directory entry.");
				++oProcessor.ItemsEnumerationFailures;
				break;
			}
			iNext = oInfo->NextEntryOffset ? iOffset + oInfo->NextEntryOffset : 0;
			const std::wstring_view sName(std::data(oInfo->FileName), oInfo->FileNameLength / sizeof(WCHAR));
			if (IsDirectory(oInfo->FileAttributes) && (sName == L"." || sName == L"..")) continue;

			// skip protected children before processing or descending into them
			if (IsHiddenSystem(oInfo->FileAttributes) && InputOutput::ExcludeHiddenSystem()) continue;

			// construct the entry
			ObjectEntry oSubEntry;
			oSubEntry.Depth = oEntry.Depth + 1;
			oSubEntry.ObjectType = SE_FILE_OBJECT;
			oSubEntry.FileSize = oInfo->EndOfFile;
			oSubEntry.Attributes = oInfo->FileAttributes;
			oSubEntry.CreationTime = std::bit_cast<FILETIME>(oInfo->CreationTime);
			oSubEntry.ModifiedTime = std::bit_cast<FILETIME>(oInfo->LastWriteTime);
			oSubEntry.Name = oEntry.Name;
			if (!oSubEntry.Name.ends_with(L'\\')) oSubEntry.Name += L'\\';
			oSubEntry.Name += sName;

			// process leaf objects immediately and queue only directories to enumerate
			if (IsDirectory(oSubEntry.Attributes) && !IsReparsePoint(oSubEntry.Attributes))
				oProcessor.GetQueue().Push(std::move(oSubEntry));
			else
				oProcessor.AnalyzeSecurity(oSubEntry);
		} while (iNext);
	}

	// cleanup
	InputOutput::WriteToScreen();
}
