#include "OperationQuiet.h"
#include "InputOutput.h"

OperationQuiet::OperationQuiet(std::queue<std::wstring>&, const std::wstring&) noexcept
{
	InputOutput::InQuietMode() = true;
}