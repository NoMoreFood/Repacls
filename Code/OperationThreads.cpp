#include "OperationThreads.h"
#include "InputOutput.h"
#include "Helpers.h"

OperationThreads::OperationThreads(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// limit the number of workers
	const auto iThreads = ParseNumber(NextArgument(oArgList), sCommand, 100);
	if (iThreads == 0)
	{
		Print(L"ERROR: Invalid number of threads specified for parameter '{}'.", sCommand);
		std::exit(-1);
	}
	InputOutput::MaxThreads() = static_cast<short>(iThreads);
};
