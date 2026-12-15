#include "InputOutput.h"
#include "ObjectAds.h"
#include "Helpers.h"
#include "OperationDepth.h"

#include <Windows.h>

#include <ActiveDS.h>
#include <atlbase.h>

#pragma comment(lib,"activeds.lib")
#pragma comment(lib,"adsiid.lib")

void ObjectAds::GetBaseObject(std::wstring sPath)
{
    // initialize com for this thread
    InitThreadCom();

    // build initial object
    ObjectEntry tAds = {};
    tAds.Depth = 0;
    tAds.ObjectType = SE_DS_OBJECT;
    tAds.Name = std::wstring(L"LDAP://") + sPath;
    tAds.Attributes = FILE_ATTRIBUTE_DIRECTORY;
	oProcessor.GetQueue().Push(std::move(tAds));
}

void ObjectAds::GetChildObjects(ObjectEntry& oEntry)
{
    // initialize com for this thread
    InitThreadCom();

    // analyze security on this node
    oProcessor.AnalyzeSecurity(oEntry);
	if (oEntry.Depth >= OperationDepth::MaxDepth()) return;

    // enumerate children
    CComPtr<IADsContainer> pContainer = nullptr;
    IEnumVARIANT* pEnumerator = nullptr;
    if (FAILED(ADsOpenObject(oEntry.Name.c_str(), nullptr, nullptr, ADS_SECURE_AUTHENTICATION, IID_PPV_ARGS(&pContainer))) ||
        FAILED(ADsBuildEnumerator(pContainer, &pEnumerator)))
    {
        // complain
        InputOutput::AddError(L"Error occurred while enumerating distinguished name");
        InputOutput::WriteToScreen();
        ++oProcessor.ItemsEnumerationFailures;
        return;
    }

    // enumerate the object as a container
    ULONG iFetched = 0L;
    VARIANT vVar;
    VariantInit(&vVar);
    HRESULT hResult;
    while (SUCCEEDED(hResult = ADsEnumerateNext(pEnumerator, 1, &vVar, &iFetched)) && (iFetched > 0))
    {
        CComPtr<IADs> pADs = nullptr;
        if (V_VT(&vVar) == VT_DISPATCH && V_DISPATCH(&vVar) &&
            SUCCEEDED(V_DISPATCH(&vVar)->QueryInterface(IID_PPV_ARGS(&pADs))))
        {
            CComBSTR sDistinguishedName;
            if (SUCCEEDED(pADs->get_ADsPath(&sDistinguishedName)) && sDistinguishedName.Length())
            {
                ObjectEntry tAds = {};
                tAds.Depth = oEntry.Depth + 1;
                tAds.ObjectType = SE_DS_OBJECT;
                tAds.Name = sDistinguishedName;
                tAds.Attributes = FILE_ATTRIBUTE_DIRECTORY;
                oProcessor.GetQueue().Push(std::move(tAds));
            }
            else
            {
                InputOutput::AddError(L"Failed to obtain distinguished name");
                ++oProcessor.ItemsEnumerationFailures;
            }
        }
        else
        {
            InputOutput::AddError(L"Failed to read directory object");
            ++oProcessor.ItemsEnumerationFailures;
        }

        VariantClear(&vVar);
    }

    // a failed page must not be reported as a complete enumeration
    VariantClear(&vVar);
    if (FAILED(hResult))
    {
        InputOutput::AddError(L"Error occurred while enumerating distinguished name");
        ++oProcessor.ItemsEnumerationFailures;
    }

    // cleanup
    ADsFreeEnumerator(pEnumerator);
    InputOutput::WriteToScreen();
}
