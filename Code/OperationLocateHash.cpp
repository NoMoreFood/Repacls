#include "OperationLocateHash.h"
#include "InputOutput.h"
#include "Helpers.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

#include <sal.h>

OperationLocateHash::OperationLocateHash(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// validate the filters before opening the report
	const auto sPath = NextArgument(oArgList);
	const auto [sFile, sFilter] = PatternArgument(oArgList);
	tRegex = CompileRegex(sFile, sCommand);
	const auto iColon = sFilter.find(L':');
	const auto sHash = sFilter.substr(0, iColon);
	if (iColon != std::wstring::npos)
		iSizeToMatch = ParseNumber(sFilter.substr(iColon + 1), sCommand);

	// determine hash algorithm based on hash string length
	const size_t iHashStringLength = sHash.size();
	static const std::map<size_t, LPCWSTR> hashAlgorithms = {
		{ 32, BCRYPT_MD5_ALGORITHM },
		{ 40, BCRYPT_SHA1_ALGORITHM },
		{ 64, BCRYPT_SHA256_ALGORITHM },
		{ 96, BCRYPT_SHA384_ALGORITHM },
		{ 128, BCRYPT_SHA512_ALGORITHM }
	};
	const auto hashAlg = hashAlgorithms.find(iHashStringLength);
	if (hashAlg == hashAlgorithms.end())
	{
		Print(L"ERROR: Invalid hash '{}' specified for parameter '{}'.", sHash, sCommand);
		std::exit(-1);
	}

	// initialize hashing environment (algorithm handle only; per-thread hash handles
	// are created lazily inside ProcessObjectAction)
	DWORD ResultLength = 0;
	if (BCryptOpenAlgorithmProvider(&hAlgHandle, hashAlg->second, nullptr, BCRYPT_HASH_REUSABLE_FLAG) != 0 ||
		BCryptGetProperty(hAlgHandle, BCRYPT_HASH_LENGTH, (PBYTE)&iHashLength, sizeof(DWORD), &ResultLength, 0) != 0)
	{
		Print(L"ERROR: Could not setup hashing environment.");
		std::exit(-1);
	}

	// determine hash to match
	sHashText = sHash;
	std::ranges::transform(sHashText, sHashText.begin(), towlower);
	aHashToMatch.resize(iHashLength);
	DWORD iBytesRead = iHashLength;
	if (CryptStringToBinary(sHash.c_str(), static_cast<DWORD>(sHash.size()),
		CRYPT_STRING_HEX_ANY, aHashToMatch.data(), &iBytesRead, nullptr, nullptr) == FALSE || iBytesRead != (DWORD)iHashLength)
	{
		Print(L"ERROR: Invalid hash '{}' specified for parameter '{}'.", sHash, sCommand);
		std::exit(-1);
	}

	hReportFile = OpenReport(sPath, sCommand, OutToCsv(L"Path", L"Creation Time", L"Modified Time",
		L"Size", L"Attributes", L"Hash"));
	AppliesToObject = true;
}

OperationLocateHash::~OperationLocateHash()
{
	if (hAlgHandle != nullptr)
	{
		BCryptCloseAlgorithmProvider(hAlgHandle, 0);
	}
}

void OperationLocateHash::ProcessObjectAction(ObjectEntry & tObjectEntry)
{
	// skip directories
	if (IsDirectory(tObjectEntry.Attributes)) return;

	// skip any files that do not match the size (if specified)
	if (iSizeToMatch != -1 && tObjectEntry.FileSize.QuadPart != iSizeToMatch) return;

	// skip any file names that do not match the regex
	const WCHAR* sFileName = tObjectEntry.Name.c_str();
	const WCHAR* sLastSep = wcsrchr(sFileName, L'\\');
	if (sLastSep != nullptr) sFileName = sLastSep + 1;
	if (!std::regex_match(sFileName, tRegex)) return;

	// each supported digest size identifies a separate reusable hash on this thread
	thread_local std::map<DWORD, SmartPointer<BCRYPT_HASH_HANDLE>> oHashHandles;
	auto& tHashHandle = oHashHandles.try_emplace(iHashLength, BCryptDestroyHash).first->second;
	thread_local std::vector<BYTE> tHash;
	thread_local std::vector<BYTE> tBuffer(2ull * 1024ull * 1024ull);
	if (!tHashHandle.IsValid())
	{
		if (BCryptCreateHash(hAlgHandle, &tHashHandle, nullptr, 0, nullptr, 0, BCRYPT_HASH_REUSABLE_FLAG) != 0)
		{
			InputOutput::AddError(L"Could not setup per-thread hashing environment.");
			return;
		}
	}
	tHash.resize(iHashLength);

	SmartPointer<HANDLE> hFile(CloseHandle, CreateFile(tObjectEntry.Name.c_str(), GENERIC_READ,
		FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
	if (!hFile.IsValid())
	{
		InputOutput::AddError(L"Unable to open file for reading.");
		return;
	}

	DWORD iReadResult = 0;
	DWORD iHashResult = 0;
	DWORD iReadBytes = 0;
	while ((iReadResult = ReadFile(hFile, tBuffer.data(), static_cast<DWORD>(tBuffer.size()), &iReadBytes, nullptr)) != 0 && iReadBytes > 0)
	{
		iHashResult = BCryptHashData(tHashHandle, tBuffer.data(), iReadBytes, 0);
		if (iHashResult != 0) break;
	}

	// complete hash data
	if (BCryptFinishHash(tHashHandle, tHash.data(), iHashLength, 0) != 0)
	{
		tHashHandle.Release();
		InputOutput::AddError(L"Could not finalize file data for hashing.");
		return;
	}

	// file read failed
	if (iHashResult != 0 || iReadResult == 0)
	{
		InputOutput::AddError(L"Could not hash/read file data.");
		return;
	}

	// the validated search digest is the result for every match
	if (aHashToMatch != tHash) return;

	// get common file attributes
	const std::wstring sSize = FileSizeToString(tObjectEntry.FileSize);
	const std::wstring sAttributes = FileAttributesToString(tObjectEntry.Attributes);
	const std::wstring sModifiedTime = FileTimeToString(tObjectEntry.ModifiedTime);
	const std::wstring sCreationTime = FileTimeToString(tObjectEntry.CreationTime);

	// write output to file
	if (WriteToFile(OutToCsv(tObjectEntry.Name, sCreationTime, sModifiedTime,
		sSize, sAttributes, sHashText), hReportFile) == 0)
	{
		InputOutput::AddError(L"Unable to write information to report file.");
	}
}