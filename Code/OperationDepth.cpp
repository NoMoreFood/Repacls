#include "OperationDepth.h"
#include "Helpers.h"

OperationDepth::OperationDepth(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// limit the scan to the requested depth
	const auto iDepth = ParseNumber(NextArgument(oArgList), sCommand);
	if (FAILED(LongLongToUInt(iDepth, &MaxDepth())))
	{
		Print(L"ERROR: Invalid number '{}' specified for parameter '{}'.", iDepth, sCommand);
		std::exit(-1);
	}
}
