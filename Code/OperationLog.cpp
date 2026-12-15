#include "OperationLog.h"
#include "InputOutput.h"
#include "Helpers.h"

#include <locale>
#include <mutex>

SmartPointer<HANDLE, CloseHandle> OperationLog::hLogHandle;

OperationLog::OperationLog(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	const auto sPath = NextArgument(oArgList);

	// exit immediately if command had already been called
	if (hLogHandle.IsValid())
	{
		Print(L"ERROR: {} cannot be specified more than once.", sCommand);
		std::exit(-1);
	}

	// fetch params
	const HANDLE hRawHandle = CreateFile(sPath.c_str(), GENERIC_WRITE,
		FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (hRawHandle == INVALID_HANDLE_VALUE)
	{
		Print(L"ERROR: Could not create log file '{}'.", sPath);
		std::exit(-1);
	}
	hLogHandle = hRawHandle;

	// write out the header
	if (WriteToFile(L"\uFEFF" + OutToCsv(L"Time", L"Type", L"Path", L"Message"), hLogHandle) == 0)
	{
		Print(L"ERROR: Could not write header to log file for parameter '{}'.", sCommand);
		std::exit(-1);
	}

	// enable input/output routines to try to log data using this class
	InputOutput::Log() = true;
}

OperationLog::~OperationLog()
{
	hLogHandle.Release();
}

void OperationLog::LogFileItem(const std::wstring & sInfoLevel, const std::wstring & sPath, const std::wstring & sMessage)
{
	// sanity check
	if (!hLogHandle.IsValid()) return;

	// get time string
	std::array<WCHAR, 20> sDate{};
	const __time64_t tUtcTime = _time64(nullptr);
	tm tLocalTime;
	_localtime64_s(&tLocalTime, &tUtcTime);
	std::ignore = wcsftime(sDate.data(), sDate.size(), L"%Y-%m-%d %H:%M:%S", &tLocalTime);

	// serialize concurrent writes from worker threads to avoid interleaved CSV rows
	static std::mutex oWriteMutex;
	std::lock_guard<std::mutex> oLock(oWriteMutex);

	// write out information
	if (WriteToFile(OutToCsv(sDate.data(), sInfoLevel, sPath, sMessage), hLogHandle) == 0)
	{
		Print(L"ERROR: Could not write data to log file for parameter 'Log'.");
		std::exit(-1);
	}
}