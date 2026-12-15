#pragma once

#include <Windows.h>
#include <regex>
#include <vector>

#include "Helpers.h"

class OperationLocateHash final : public Operation
{

	// operation specific
	HANDLE hReportFile = INVALID_HANDLE_VALUE;
	std::wregex tRegex;
	std::vector<BYTE> aHashToMatch;
	std::wstring sHashText;
	LONGLONG iSizeToMatch = -1;

	// hashing environment (algorithm handle and hash length are read-only after construction;
	// per-thread hash/buffer state lives as thread_local inside ProcessObjectAction)
	static void CloseAlgorithm(BCRYPT_ALG_HANDLE h) noexcept { BCryptCloseAlgorithmProvider(h, 0); }
	SmartPointer<BCRYPT_ALG_HANDLE, CloseAlgorithm> hAlgHandle;
	DWORD iHashLength = 0;

public:

	// overrides
	void ProcessObjectAction(ObjectEntry & tObjectEntry) override;

	// constructors
	OperationLocateHash(std::queue<std::wstring> & oArgList, const std::wstring & sCommand);
};