#pragma once

#include <atomic>

#include "ConcurrentQueue.h"
#include "Operation.h"

class Processor final
{
protected:

	SECURITY_INFORMATION iInformationToLookup = 0;
	std::vector<std::reference_wrapper<Operation>> oOperationList;

	ConcurrentQueue<ObjectEntry> oQueue;

public:

	std::atomic<ULONGLONG> ItemsScanned = 0;
	std::atomic<ULONGLONG> ItemsUpdatedSuccess = 0;
	std::atomic<ULONGLONG> ItemsUpdatedFailure = 0;
	std::atomic<ULONGLONG> ItemsEnumerationFailures = 0;
	std::atomic<ULONGLONG> ItemsReadFailures = 0;

	ConcurrentQueue<ObjectEntry>& GetQueue() noexcept { return oQueue; }

	void AnalyzeSecurity(ObjectEntry& oEntry);

	explicit Processor(std::vector<std::reference_wrapper<Operation>> oOperations);
};
