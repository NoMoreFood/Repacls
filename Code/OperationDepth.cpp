#include "OperationDepth.h"
#include "Helpers.h"

OperationDepth::OperationDepth(std::queue<std::wstring> & oArgList, const std::wstring & sCommand)
{
	// limit the scan to the requested depth
	MaxDepth() = static_cast<unsigned int>(ParseNumber(NextArgument(oArgList), sCommand, UINT_MAX));
}
