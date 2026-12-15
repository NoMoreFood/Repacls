#include "OperationRemoveStreams.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationRemoveStreams::OperationRemoveStreams(std::queue<std::wstring>& oArgList, const std::wstring& sCommand)
{
	// match the full stream name, including the type suffix
	const bool bByName = sCommand == L"RemoveStreamsByName";
	tRegex = CompileRegex(bByName ? NextArgument(oArgList) : L".*", sCommand);

	// only flag this to apply to the core object with the file name
	AppliesToObject = true;
}

void OperationRemoveStreams::ProcessObjectAction(ObjectEntry& tObjectEntry)
{
	// skip directories
	if (IsDirectory(tObjectEntry.Attributes)) return;

	SmartPointer<HANDLE, CloseHandle> hFile(CreateFile(tObjectEntry.Name.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
		nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
	if (hFile == INVALID_HANDLE_VALUE)
	{
		InputOutput::AddError(L"Unable to open file for stream deletion.");
		return;
	}

	// grow the reusable buffer only when the stream list does not fit
	thread_local std::vector<BYTE> sInfoBuffer(16 * 1024);
	while (!GetFileInformationByHandleEx(hFile, FileStreamInfo, sInfoBuffer.data(),
		static_cast<DWORD>(sInfoBuffer.size())))
	{
		const DWORD iError = GetLastError();
		if (iError == ERROR_HANDLE_EOF) return;
		if ((iError != ERROR_MORE_DATA && iError != ERROR_INSUFFICIENT_BUFFER) || sInfoBuffer.size() > MAXDWORD / 2)
		{
			InputOutput::AddError(L"Unable to enumerate file streams.");
			return;
		}
		sInfoBuffer.resize(sInfoBuffer.size() * 2);
	}

	// iterate over the returned stream records
	for (auto pStreamInfo = reinterpret_cast<FILE_STREAM_INFO*>(sInfoBuffer.data()); pStreamInfo->StreamNameLength;
		pStreamInfo = reinterpret_cast<FILE_STREAM_INFO*>(reinterpret_cast<BYTE*>(pStreamInfo) +
			pStreamInfo->NextEntryOffset))
	{
		// skip main data stream
		constexpr WCHAR sData[] = L"::$DATA";
		if (_countof(sData) - 1 == pStreamInfo->StreamNameLength / sizeof(WCHAR) &&
			_wcsnicmp(pStreamInfo->StreamName, sData, _countof(sData) - 1) == 0)
		{
			if (pStreamInfo->NextEntryOffset == 0) break;
			continue;
		}

		// remove the stream
		std::wstring sStream(pStreamInfo->StreamName, pStreamInfo->StreamNameLength / sizeof(WCHAR));
		if (std::regex_match(sStream, tRegex))
		{
			std::wstring sFullStreamName = (tObjectEntry.Name + sStream);
			bool bDeleted = InputOutput::InWhatIfMode();
			DWORD iDeleteError = ERROR_SUCCESS;
			if (!bDeleted)
			{
				// clear only read-only protection and restore it even if stream deletion fails
				const DWORD iAttributes = GetFileAttributes(tObjectEntry.Name.c_str());
				const bool bReadOnly = iAttributes != INVALID_FILE_ATTRIBUTES &&
					CheckBitSet(iAttributes, FILE_ATTRIBUTE_READONLY);
				if (iAttributes != INVALID_FILE_ATTRIBUTES && (!bReadOnly ||
					SetFileAttributes(tObjectEntry.Name.c_str(), iAttributes & ~FILE_ATTRIBUTE_READONLY)))
				{
					bDeleted = DeleteFile(sFullStreamName.c_str()) != 0;
					iDeleteError = bDeleted ? ERROR_SUCCESS : GetLastError();
					if (bReadOnly && !SetFileAttributes(tObjectEntry.Name.c_str(), iAttributes))
						InputOutput::AddError(L"Unable to restore file attributes after stream deletion.");
				}
				else iDeleteError = GetLastError();
			}
			if (bDeleted)
			{
				InputOutput::AddInfo(L"Removed stream: " + sStream, L"");
			}
			else
			{
				InputOutput::AddError(L"Unable to delete stream: " + sStream + L" (" + std::to_wstring(iDeleteError) + L")");
			}
		}
		// break if no next stream
		if (pStreamInfo->NextEntryOffset == 0) break;
	}
}
