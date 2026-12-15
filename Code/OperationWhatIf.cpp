#include "OperationWhatIf.h"
#include "InputOutput.h"

OperationWhatIf::OperationWhatIf(std::queue<std::wstring>&, const std::wstring&) noexcept
{
	InputOutput::InWhatIfMode() = true;
}