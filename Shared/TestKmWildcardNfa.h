/*
* Windows Kernel Wildcard Matching Engine
* Copyright 2026 Alexander Danileiko
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at:
*
*     http://www.apache.org/licenses/LICENSE-2.0
*
* This software is provided on an "AS IS" basis, WITHOUT WARRANTIES OR CONDITIONS
* OF ANY KIND, either express or implied.
*/

// -------------------------------------------------------------------------------------
// Unified Test Logic for KmWildcardNfa (Kernel & User Mode)
// -------------------------------------------------------------------------------------
// Test Suite & Benchmark Architecture Overview:
// This file implements a comprehensive kernel and user-mode unit test and benchmarking
// harness for the KmWildcardNfa engine. It validates functional correctness across
// 8-bit CHAR and 16-bit WCHAR string pipelines, wildcard scopes, escapes, and SWAR
// optimizations (including anchored/leading-'*' partitioning, leading-'?' stripping
// with 128-bit prefiltering, 2-char digraph / 16-byte next-LUT skipping, cached
// dynamic Word-0 skipping, and deterministic Radix compression), while providing
// high-resolution multi-threaded performance benchmarks pinned to physical P-cores.
// -------------------------------------------------------------------------------------
#pragma once

#define TEST_POOL__TAG 'WCMp'

extern volatile LONG g_lAbortTests;

VOID FlushLogToFile();

#define MAX_TEST_THREADS 64

// Orders all prior loads and stores before any subsequent loads and stores.
// Compiler-only barrier on x64 and ARM64 (both KM and UM) so hot benchmark loops
// do not inject a hardware dmb ish fence on every iteration; inter-thread synchronization
// is handled explicitly via Acquire/Release primitives.
__forceinline void KmReadWriteBarrier() noexcept
{
    _ReadWriteBarrier();
}

// Configuration structure allowing callers to selectively run modules
struct TEST_SUITE_CONFIG
{
    BOOLEAN bRunCorrectness; // Flag to execute the functional correctness test suite
    BOOLEAN bRunPerformance; // Flag to execute the high-throughput performance test suite
};

// Context tracking state for individual test worker threads
struct TEST_WORKER_CONTEXT
{
    ULONG          ulThreadId;    // Unique identifier assigned to the worker thread
    PKEVENT        pStartEvent;   // Kernel event used to synchronize thread startup
    volatile LONG* plStopFlag;    // Shared flag signaling all threads to safely terminate
    PVOID          pUserContext;  // Opaque pointer to user-defined test state data
    BOOLEAN        bSetAffinity;  // Flag to apply explicit thread affinity locking
    USHORT         AffinityGroup; // Processor group assigned for thread affinity
    KAFFINITY      AffinityMask;  // Logical processor mask assigned for thread affinity
};

typedef VOID(*PTEST_WORKER_FUNC)(_Inout_ TEST_WORKER_CONTEXT* pContext);

// Manager handling thread pooling and synchronization
struct TEST_THREAD_MANAGER
{
    PETHREAD            pThreads[MAX_TEST_THREADS]; // Array of kernel thread object pointers
    TEST_WORKER_CONTEXT Contexts[MAX_TEST_THREADS]; // Pre-allocated contexts for each worker
    ULONG               ulThreadCount;              // Total number of actively running threads
    KEVENT              StartEvent;                 // Master event to unblock all workers simultaneously
    volatile LONG       lStopFlag;                  // Master termination signal flag for the pool
};

// -------------------------------------------------------------------------------------
// Processor Topology & Robust P-Core Detector (Excludes E-cores and LP-cores)
// Used to prevent thread throttling and context switching during performance tiers.
// -------------------------------------------------------------------------------------
struct PCORE_THREAD_INFO
{
    USHORT    Group;      // Processor group index
    KAFFINITY ThreadMask; // Isolated 1-bit mask representing a distinct logical processor on a P-core
};

inline ULONG GetPCoreLogicalThreads(_Out_writes_(ulMaxCores) PCORE_THREAD_INFO* pCoreThreads,
                                    _In_                     ULONG              ulMaxCores)
{
    ULONG ulCount = 0;
    ULONG length  = 0;

    NTSTATUS status = KeQueryLogicalProcessorRelationship(NULL, RelationProcessorCore, NULL, &length);
    if ((status != STATUS_INFO_LENGTH_MISMATCH && status != STATUS_BUFFER_TOO_SMALL) || length == 0)
    {
        return 0;
    }

    PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX buffer =
        static_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(ExAllocatePool2(POOL_FLAG_PAGED, length, TEST_POOL__TAG));

    if (!buffer)
    {
        return 0;
    }

    status = KeQueryLogicalProcessorRelationship(NULL, RelationProcessorCore, buffer, &length);
    if (!NT_SUCCESS(status))
    {
        ExFreePoolWithTag(buffer, TEST_POOL__TAG);
        return 0;
    }

    UCHAR   maxEfficiencyClass = 0;
    BOOLEAN foundCore          = FALSE;
    ULONG   offset             = 0;

    while (offset < length)
    {
        PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(reinterpret_cast<PUCHAR>(buffer) + offset);

        if (info->Relationship == RelationProcessorCore)
        {
            foundCore = TRUE;
            if (info->Processor.EfficiencyClass > maxEfficiencyClass)
            {
                maxEfficiencyClass = info->Processor.EfficiencyClass;
            }
        }

        if (info->Size == 0)
        {
            break;
        }

        offset += info->Size;
    }

    if (!foundCore)
    {
        ExFreePoolWithTag(buffer, TEST_POOL__TAG);
        return 0;
    }

    offset = 0;
    while (offset < length && ulCount < ulMaxCores)
    {
        PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX info = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(reinterpret_cast<PUCHAR>(buffer) + offset);

        if (info->Relationship == RelationProcessorCore && info->Processor.EfficiencyClass == maxEfficiencyClass)
        {
            for (USHORT g = 0; g < info->Processor.GroupCount && ulCount < ulMaxCores; ++g)
            {
                KAFFINITY coreMask = info->Processor.GroupMask[g].Mask;
                USHORT    group    = info->Processor.GroupMask[g].Group;

                // Unpack each logical SMT/HT thread bit belonging to this physical P-core
                while (coreMask != 0 && ulCount < ulMaxCores)
                {
                    KAFFINITY singleThreadMask = coreMask & (~coreMask + 1);
                    coreMask &= ~singleThreadMask;

                    pCoreThreads[ulCount].Group      = group;
                    pCoreThreads[ulCount].ThreadMask = singleThreadMask;
                    ulCount++;
                }
            }
        }

        if (info->Size == 0)
        {
            break;
        }

        offset += info->Size;
    }

    ExFreePoolWithTag(buffer, TEST_POOL__TAG);
    return ulCount;
}

// -------------------------------------------------------------------------------------
// String Length Helpers abstracting char/WCHAR native operations
// -------------------------------------------------------------------------------------
inline size_t KStringLength(_In_z_ const char* __restrict s)
{
    return strlen(s);
}

inline size_t KStringLength(_In_z_ const wchar_t* __restrict s)
{
    return wcslen(s);
}

// -------------------------------------------------------------------------------------
// Initializes and starts a pool of worker threads synchronized on an event.
// Automatically pins threads to logical P-core threads to eliminate preemption.
// -------------------------------------------------------------------------------------
VOID StartThreads(_Inout_  TEST_THREAD_MANAGER* pMgr,
                  _In_     ULONG                ulCount,
                  _In_     PTEST_WORKER_FUNC    pFunc,
                  _In_opt_ PVOID                pUserContext)
{
    PAGED_CODE();

    PCORE_THREAD_INFO pCoreThreads[MAX_TEST_THREADS];
    ULONG             ulCoreCount = GetPCoreLogicalThreads(pCoreThreads, MAX_TEST_THREADS);

    if (ulCoreCount > 0)
    {
        if (ulCount > ulCoreCount)
        {
            ulCount = ulCoreCount;
        }
    }
    else
    {
        ULONG activeProcs = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
        if (activeProcs > 0 && ulCount > activeProcs)
        {
            ulCount = activeProcs;
        }
    }

    if (ulCount > MAX_TEST_THREADS) [[unlikely]]
    {
        ulCount = MAX_TEST_THREADS;
    }

    pMgr->ulThreadCount = ulCount;
    WriteNoFence(&pMgr->lStopFlag, 0);

    KeInitializeEvent(&pMgr->StartEvent, NotificationEvent, FALSE);

    for (ULONG ulIndex = 0; ulIndex < ulCount; ++ulIndex)
    {
        pMgr->Contexts[ulIndex].ulThreadId   = ulIndex;
        pMgr->Contexts[ulIndex].pStartEvent  = &pMgr->StartEvent;
        pMgr->Contexts[ulIndex].plStopFlag   = &pMgr->lStopFlag;
        pMgr->Contexts[ulIndex].pUserContext = pUserContext;

        if (ulIndex < ulCoreCount)
        {
            pMgr->Contexts[ulIndex].bSetAffinity  = TRUE;
            pMgr->Contexts[ulIndex].AffinityGroup = pCoreThreads[ulIndex].Group;
            pMgr->Contexts[ulIndex].AffinityMask  = pCoreThreads[ulIndex].ThreadMask;
        }
        else
        {
            pMgr->Contexts[ulIndex].bSetAffinity  = FALSE;
            pMgr->Contexts[ulIndex].AffinityGroup = 0;
            pMgr->Contexts[ulIndex].AffinityMask  = 0;
        }

        HANDLE   hThread;
        NTSTATUS ntStatus = PsCreateSystemThread(&hThread,
                                                 0,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 reinterpret_cast<PKSTART_ROUTINE>(pFunc),
                                                 &pMgr->Contexts[ulIndex]);
        if (NT_SUCCESS(ntStatus)) [[likely]]
        {
            ntStatus = ObReferenceObjectByHandle(hThread,
                                                 0,
                                                 NULL,
                                                 KernelMode,
                                                 reinterpret_cast<PVOID*>(&pMgr->pThreads[ulIndex]),
                                                 NULL);
            if (NT_SUCCESS(ntStatus)) [[likely]]
            {
                KeSetPriorityThread(pMgr->pThreads[ulIndex], 15);
                ZwClose(hThread);
            }
            else
            {
                pMgr->pThreads[ulIndex] = NULL;
                pMgr->ulThreadCount     = ulIndex;
                WriteRelease(&pMgr->lStopFlag, 1);
                WriteRelease(&g_lAbortTests, 1);

                KeSetEvent(&pMgr->StartEvent, IO_NO_INCREMENT, FALSE);
                ZwClose(hThread);
                break;
            }
        }
        else
        {
            pMgr->pThreads[ulIndex] = NULL;
        }
    }

    KeSetEvent(&pMgr->StartEvent, IO_NO_INCREMENT, FALSE);
}

// -------------------------------------------------------------------------------------
// Signals threads to stop and waits for them to terminate safely.
// -------------------------------------------------------------------------------------
VOID StopAndWaitThreads(_Inout_ TEST_THREAD_MANAGER* pMgr,
                        _In_    int                  nSleepSeconds)
{
    PAGED_CODE();

    if (nSleepSeconds > 0)
    {
        int nIterations = nSleepSeconds * 100;

        for (int nIndex = 0; nIndex < nIterations; ++nIndex)
        {
            if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
            {
                break;
            }

            LARGE_INTEGER liDelay;
            liDelay.QuadPart = -100000LL;
            KeDelayExecutionThread(KernelMode, FALSE, &liDelay);
        }
    }

    WriteRelease(&pMgr->lStopFlag, 1);

    for (ULONG ulIndex = 0; ulIndex < pMgr->ulThreadCount; ++ulIndex)
    {
        if (pMgr->pThreads[ulIndex] != NULL)
        {
            KeWaitForSingleObject(pMgr->pThreads[ulIndex], Executive, KernelMode, FALSE, NULL);
            ObDereferenceObject(pMgr->pThreads[ulIndex]);
        }
    }
}

// -------------------------------------------------------------------------------------
// NFA Target Context
// -------------------------------------------------------------------------------------
struct PatternContext
{
    ULONG ulPatternId;
};

// -------------------------------------------------------------------------------------
// Data-driven descriptors for multi-pattern correctness validation without boilerplate.
// -------------------------------------------------------------------------------------
template <typename TChar>
struct PATTERN_RULE
{
    const TChar* pszPattern;  // Pattern string to register
    UINT8        ucScope;     // 0 = SCOPE_DEFAULT, 1 = SCOPE_PATH_SEGMENT
    ULONG        ulPatternId; // Unique pattern ID (0..31 for bitmask verification)
};

template <typename TChar>
struct MATCH_EXPECTATION
{
    const TChar* pszText;           // Input text (NULL allowed when bUseExplicitLen is TRUE)
    size_t       cchExplicitLen;    // Explicit length used when bUseExplicitLen is TRUE
    BOOLEAN      bUseExplicitLen;   // TRUE to pass cchExplicitLen instead of KStringLength(pszText)
    ULONG        ulExpectedCount;   // Exact total match count expected from MatchAll
    ULONG        ulExpectedIdMask;  // Bitmask of expected pattern IDs (bits 0..31)
    ULONG        ulMaxMatchesCap;   // Output array capacity passed to MatchAll (<= 31)
    ULONG        ulRequiredFirstId; // Exact MatchFirst ID if != MAXULONG, else any bit in ulExpectedIdMask
    const char*  pszCaseName;       // Diagnostic label for log output
};

// -------------------------------------------------------------------------------------
// Test Function: RunRuleSetCorrectnessTest
// Data-driven multi-pattern harness validating MatchAll (including ulMaxMatches
// saturation and canary guard) and MatchFirst (including context preservation on miss).
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunRuleSetCorrectnessTest(_In_reads_(ulRuleCount) const PATTERN_RULE<TChar>*      pRules,
                                  _In_                    ULONG                           ulRuleCount,
                                  _In_reads_(ulCaseCount) const MATCH_EXPECTATION<TChar>* pCases,
                                  _In_                    ULONG                           ulCaseCount,
                                  _In_                    BOOLEAN                         bCaseInsensitive,
                                  _In_                    const char*                     pszSuiteName)
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);

    for (ULONG i = 0; i < ulRuleCount; i++)
    {
        PatternContext ctx = { pRules[i].ulPatternId };
        if (!NT_SUCCESS(Nfa.AddPattern(pRules[i].pszPattern,
                                       KStringLength(pRules[i].pszPattern),
                                       static_cast<typename KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE>(pRules[i].ucScope),
                                       ctx))) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] %s - AddPattern Failed (Rule %u)\n", pszSuiteName, i);
            return FALSE;
        }
    }

    if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
    {
        LOG_ERR("[NFA_TEST] [!] %s - Compile Failed\n", pszSuiteName);
        return FALSE;
    }

    constexpr ULONG kCanaryId       = 0xDEADBEEFUL;
    constexpr ULONG kMissSentinelId = 0xCAFEBABEUL;

    for (ULONG c = 0; c < ulCaseCount; c++)
    {
        const MATCH_EXPECTATION<TChar>& rCase        = pCases[c];
        size_t                          cchLen       = rCase.bUseExplicitLen ? rCase.cchExplicitLen : KStringLength(rCase.pszText);
        BOOLEAN                         bShouldMatch = (rCase.ulExpectedCount > 0) ? TRUE : FALSE;
        ULONG                           ulCap        = (rCase.ulMaxMatchesCap <= 31UL) ? rCase.ulMaxMatchesCap : 31UL;

        PatternContext Results[32];
        for (ULONG k = 0; k < 32; k++)
        {
            Results[k].ulPatternId = kCanaryId;
        }

        ULONG   ulCount = 0xFFFFFFFFUL;
        BOOLEAN bAll    = Nfa.MatchAll(rCase.pszText, cchLen, Results, ulCap, &ulCount);

        if (bAll != bShouldMatch || ulCount != rCase.ulExpectedCount) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: %s :: %s (MatchAll Expected=%d Count=%u, Got=%d Count=%u)\n",
                    pszSuiteName, rCase.pszCaseName, bShouldMatch, rCase.ulExpectedCount, bAll, ulCount);
            return FALSE;
        }

        // Verify ulMaxMatches saturation never writes past Results[ulCap - 1]
        if (Results[ulCap].ulPatternId != kCanaryId) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: %s :: %s (MatchAll Buffer Overrun Past ulMaxMatches=%u)\n",
                    pszSuiteName, rCase.pszCaseName, ulCap);
            return FALSE;
        }

        ULONG ulStored   = (ulCount < ulCap) ? ulCount : ulCap;
        ULONG ulSeenMask = 0;

        for (ULONG k = 0; k < ulStored; k++)
        {
            ULONG ulId = Results[k].ulPatternId;
            if (ulId >= 32UL || ((1UL << ulId) & rCase.ulExpectedIdMask) == 0 || ((1UL << ulId) & ulSeenMask) != 0) [[unlikely]]
            {
                LOG_ERR("[NFA_TEST] [!] FAIL: %s :: %s (Unexpected/Duplicate MatchAll ID=%u)\n",
                        pszSuiteName, rCase.pszCaseName, ulId);
                return FALSE;
            }

            ulSeenMask |= (1UL << ulId);
        }

        if (ulCap >= ulCount && ulSeenMask != rCase.ulExpectedIdMask) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: %s :: %s (MatchAll ID Mask Mismatch Expected=0x%X, Got=0x%X)\n",
                    pszSuiteName, rCase.pszCaseName, rCase.ulExpectedIdMask, ulSeenMask);
            return FALSE;
        }

        PatternContext FirstRes = { kMissSentinelId };
        BOOLEAN        bFirst   = Nfa.MatchFirst(rCase.pszText, cchLen, &FirstRes);

        if (bFirst != bShouldMatch) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: %s :: %s (MatchFirst Expected=%d, Got=%d)\n",
                    pszSuiteName, rCase.pszCaseName, bShouldMatch, bFirst);
            return FALSE;
        }

        if (!bFirst)
        {
            if (FirstRes.ulPatternId != kMissSentinelId) [[unlikely]]
            {
                LOG_ERR("[NFA_TEST] [!] FAIL: %s :: %s (MatchFirst Clobbered Context on Miss)\n",
                        pszSuiteName, rCase.pszCaseName);
                return FALSE;
            }
        }
        else if (rCase.ulRequiredFirstId != MAXULONG)
        {
            if (FirstRes.ulPatternId != rCase.ulRequiredFirstId) [[unlikely]]
            {
                LOG_ERR("[NFA_TEST] [!] FAIL: %s :: %s (MatchFirst Expected ID=%u, Got=%u)\n",
                        pszSuiteName, rCase.pszCaseName, rCase.ulRequiredFirstId, FirstRes.ulPatternId);
                return FALSE;
            }
        }
        else if (FirstRes.ulPatternId >= 32UL || ((1UL << FirstRes.ulPatternId) & rCase.ulExpectedIdMask) == 0) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: %s :: %s (MatchFirst Returned Invalid ID=%u)\n",
                    pszSuiteName, rCase.pszCaseName, FirstRes.ulPatternId);
            return FALSE;
        }
    }

    LOG_INFO("[NFA_TEST] [+] PASS: %s (%u cases)\n", pszSuiteName, ulCaseCount);
    return TRUE;
}

// -------------------------------------------------------------------------------------
// Test Function: RunSingleCorrectnessTest
// Validates functional correctness of a single wildcard pattern and text pair across
// both MatchAll and MatchFirst evaluation pipelines.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunSingleCorrectnessTest(_In_ const TChar* __restrict pszText,
                                 _In_ const TChar* __restrict pszPattern,
                                 _In_ UINT8                   ucScope,
                                 _In_ BOOLEAN                 bShouldMatch,
                                 _In_ BOOLEAN                 bCaseInsensitive,
                                 _In_ const char*             pszTestName)
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);
    PatternContext                       ctx = { 100 };

    if (!NT_SUCCESS(Nfa.AddPattern(pszPattern, KStringLength(pszPattern), static_cast<typename KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE>(ucScope), ctx))) [[unlikely]]
    {
        LOG_ERR("[NFA_TEST] [!] %s - AddPattern Failed\n", pszTestName);
        return FALSE;
    }

    if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
    {
        LOG_ERR("[NFA_TEST] [!] %s - Compile Failed\n", pszTestName);
        return FALSE;
    }

    PatternContext matchedCtxAll[2];
    ULONG          ulMatchCount = 0;
    BOOLEAN        bMatchedAll  = Nfa.MatchAll(pszText, KStringLength(pszText), matchedCtxAll, 2, &ulMatchCount);

    PatternContext matchedCtxFirst;
    BOOLEAN        bMatchedFirst = Nfa.MatchFirst(pszText, KStringLength(pszText), &matchedCtxFirst);

    if (bMatchedAll == bShouldMatch && bMatchedFirst == bShouldMatch) [[likely]]
    {
        LOG_INFO("[NFA_TEST] [+] PASS: %s\n", pszTestName);
        return TRUE;
    }

    LOG_ERR("[NFA_TEST] [!] FAIL: %s (Expected %d, Got MatchAll: %d, MatchFirst: %d)\n", pszTestName, bShouldMatch, bMatchedAll, bMatchedFirst);
    return FALSE;
}

// -------------------------------------------------------------------------------------
// Test Function: RunMultiPatternCorrectnessTest
// Validates overlapping rules to ensure MatchFirst properly extracts a single context
// among multiple registered patterns.
// -------------------------------------------------------------------------------------
template <typename TChar> BOOLEAN RunMultiPatternCorrectnessTest(_In_ const TChar* __restrict pszPattern1,
                                                                 _In_ const TChar* __restrict pszPattern2,
                                                                 _In_ const TChar* __restrict pszText,
                                                                 _In_ BOOLEAN                 bCaseInsensitive)
{
    PAGED_CODE();

    KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);
    PatternContext                       ctx1 = { 1 };
    PatternContext                       ctx2 = { 2 };

    if (!NT_SUCCESS(Nfa.AddPattern(pszPattern1, KStringLength(pszPattern1), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx1))) [[unlikely]]
    {
        return FALSE;
    }

    if (!NT_SUCCESS(Nfa.AddPattern(pszPattern2, KStringLength(pszPattern2), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx2))) [[unlikely]]
    {
        return FALSE;
    }

    if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
    {
        return FALSE;
    }

    PatternContext results[2];
    ULONG          ulCount = 0;
    BOOLEAN        bAll    = Nfa.MatchAll(pszText, KStringLength(pszText), results, 2, &ulCount);

    PatternContext firstRes = { 0 };
    BOOLEAN        bFirst   = Nfa.MatchFirst(pszText, KStringLength(pszText), &firstRes);

    if (bAll && ulCount == 2 && bFirst && (firstRes.ulPatternId == 1 || firstRes.ulPatternId == 2)) [[likely]]
    {
        LOG_INFO("[NFA_TEST] [+] PASS: Multi-Pattern MatchAll & MatchFirst Overlap\n");
        return TRUE;
    }

    LOG_ERR("[NFA_TEST] [!] FAIL: Multi-Pattern MatchAll & MatchFirst Overlap\n");
    return FALSE;
}

// -------------------------------------------------------------------------------------
// Test Function: RunMatchAllSeveralPatternsTest
// Validates that MatchAll successfully matches several overlapping patterns concurrently
// and resolves all expected pattern contexts.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunMatchAllSeveralPatternsTest(_In_ const TChar* __restrict pat1,
                                       _In_ const TChar* __restrict pat2,
                                       _In_ const TChar* __restrict pat3,
                                       _In_ const TChar* __restrict pat4,
                                       _In_ const TChar* __restrict text,
                                       _In_ BOOLEAN                 bCaseInsensitive)
{
    PAGED_CODE();

    KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);
    PatternContext                       ctx1 = { 10 };
    PatternContext                       ctx2 = { 20 };
    PatternContext                       ctx3 = { 30 };
    PatternContext                       ctx4 = { 40 };

    if (!NT_SUCCESS(Nfa.AddPattern(pat1, KStringLength(pat1), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx1))) [[unlikely]]
    {
        return FALSE;
    }

    if (!NT_SUCCESS(Nfa.AddPattern(pat2, KStringLength(pat2), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx2))) [[unlikely]]
    {
        return FALSE;
    }

    if (!NT_SUCCESS(Nfa.AddPattern(pat3, KStringLength(pat3), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx3))) [[unlikely]]
    {
        return FALSE;
    }

    if (!NT_SUCCESS(Nfa.AddPattern(pat4, KStringLength(pat4), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx4))) [[unlikely]]
    {
        return FALSE;
    }

    if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
    {
        return FALSE;
    }

    PatternContext results[5];
    ULONG          ulCount = 0;
    BOOLEAN        bAll    = Nfa.MatchAll(text, KStringLength(text), results, 5, &ulCount);

    if (bAll && (ulCount == 3)) [[likely]]
    {
        BOOLEAN bHas1 = FALSE;
        BOOLEAN bHas2 = FALSE;
        BOOLEAN bHas4 = FALSE;

        for (ULONG i = 0; i < ulCount; i++)
        {
            if (results[i].ulPatternId == 10)
            {
                bHas1 = TRUE;
            }

            if (results[i].ulPatternId == 20)
            {
                bHas2 = TRUE;
            }

            if (results[i].ulPatternId == 40)
            {
                bHas4 = TRUE;
            }
        }

        if (bHas1 && bHas2 && bHas4)
        {
            LOG_INFO("[NFA_TEST] [+] PASS: MatchAll Successfully Resolved Several Overlapping Patterns\n");
            return TRUE;
        }
    }

    LOG_ERR("[NFA_TEST] [!] FAIL: MatchAll Failed to Resolve Multiple Expected Patterns\n");
    return FALSE;
}

// -------------------------------------------------------------------------------------
// Test Function: RunEmptyEngineTest
// Validates the engine correctly handles queries when zero patterns are registered,
// executing the early O(1) fast-fail branch.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunEmptyEngineTest(_In_ const TChar* __restrict pszText,
                           _In_ BOOLEAN                 bCaseInsensitive)
{
    PAGED_CODE();

    KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);

    PatternContext matchedCtxFirst;
    BOOLEAN        bMatchedFirst = Nfa.MatchFirst(pszText, KStringLength(pszText), &matchedCtxFirst);

    if (!bMatchedFirst) [[likely]]
    {
        LOG_INFO("[NFA_TEST] [+] PASS: Empty Engine Fast-Fail\n");
        return TRUE;
    }

    LOG_ERR("[NFA_TEST] [!] FAIL: Empty Engine Fast-Fail (Unexpected Match)\n");
    return FALSE;
}

// -------------------------------------------------------------------------------------
// Test Function: RunClearLifecycleTest
// Validates explicit engine state reset via Clear(), ensuring memory arenas
// and vectors safely flush state outside of normal destruction.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunClearLifecycleTest(_In_ const TChar* __restrict pszPattern,
                              _In_ const TChar* __restrict pszText,
                              _In_ BOOLEAN                 bCaseInsensitive)
{
    PAGED_CODE();

    KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);
    PatternContext                       ctx = { 100 };

    if (!NT_SUCCESS(Nfa.AddPattern(pszPattern, KStringLength(pszPattern), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
    {
        return FALSE;
    }

    if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
    {
        return FALSE;
    }

    PatternContext matchedCtx;
    if (!Nfa.MatchFirst(pszText, KStringLength(pszText), &matchedCtx)) [[unlikely]]
    {
        return FALSE;
    }

    Nfa.Clear();

    if (!Nfa.MatchFirst(pszText, KStringLength(pszText), &matchedCtx)) [[likely]]
    {
        LOG_INFO("[NFA_TEST] [+] PASS: Engine Clear Lifecycle\n");
        return TRUE;
    }

    LOG_ERR("[NFA_TEST] [!] FAIL: Engine Clear Lifecycle (Ghost Match)\n");
    return FALSE;
}

// -------------------------------------------------------------------------------------
// Test Function: RunDynamicStarCacheCorrectnessTest
// Validates stack-cached dynamic Word-0 steady-state skip, ucDomWord0StarBit pruning,
// and DYN_SKIP_ABSORBING across > 64-char gaps (triggering DYNAMIC_SKIP_MIN_CHARS).
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunDynamicStarCacheCorrectnessTest(_In_ const TChar* __restrict pszPatFooBar,
                                           _In_ const TChar* __restrict pszPatFoo)
{
    PAGED_CODE();

    constexpr ULONG kBufLen = 256;
    TChar*          pMatch  = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, (kBufLen + 1) * sizeof(TChar), TEST_POOL__TAG));
    TChar*          pFooOnly = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, (kBufLen + 1) * sizeof(TChar), TEST_POOL__TAG));

    if (pMatch == NULL || pFooOnly == NULL) [[unlikely]]
    {
        if (pMatch != NULL)   ExFreePoolWithTag(pMatch, TEST_POOL__TAG);
        if (pFooOnly != NULL) ExFreePoolWithTag(pFooOnly, TEST_POOL__TAG);

        return FALSE;
    }

    auto FillLongGapInput = [&](TChar* pBuf, TChar chEnd)
    {
        for (ULONG i = 0; i < kBufLen; i++)
        {
            pBuf[i] = static_cast<TChar>('x');
        }

        // Inject first "foo" at 70, second "foo" at 143 (exercises ucDomWord0StarBit pruning),
        // and "bar"/"baz" at 216 (exercises dynamic Word-0 cache hit & absorbing tail).
        pBuf[70]  = static_cast<TChar>('f'); pBuf[71]  = static_cast<TChar>('o'); pBuf[72]  = static_cast<TChar>('o');
        pBuf[143] = static_cast<TChar>('f'); pBuf[144] = static_cast<TChar>('o'); pBuf[145] = static_cast<TChar>('o');
        pBuf[216] = static_cast<TChar>('b'); pBuf[217] = static_cast<TChar>('a'); pBuf[218] = chEnd;
        pBuf[kBufLen] = static_cast<TChar>('\0');
    };

    FillLongGapInput(pMatch,   static_cast<TChar>('r'));
    FillLongGapInput(pFooOnly, static_cast<TChar>('z'));

    const PATTERN_RULE<TChar> Rules[] =
    {
        { pszPatFooBar, 0, 0 },
        { pszPatFoo,    0, 1 }
    };

    const MATCH_EXPECTATION<TChar> Cases[] =
    {
        { pMatch,   0, FALSE, 2, (1UL << 0) | (1UL << 1), 8, MAXULONG, "Dynamic Skip + ucDomWord0StarBit (Both Match)" },
        { pFooOnly, 0, FALSE, 1, (1UL << 1),              8, 1UL,      "Dynamic Skip + Absorbing Tail (*foo* Only)" }
    };

    BOOLEAN bOk = RunRuleSetCorrectnessTest<TChar>(Rules, RTL_NUMBER_OF(Rules), Cases, RTL_NUMBER_OF(Cases), TRUE,
                                                   "Dynamic Word-0 Skip Cache & ucDomWord0StarBit");

    ExFreePoolWithTag(pFooOnly, TEST_POOL__TAG);
    ExFreePoolWithTag(pMatch, TEST_POOL__TAG);
    return bOk;
}

// -------------------------------------------------------------------------------------
// Test Function: RunWcharNonAsciiPrefilterTest
// Validates WCHAR case-insensitive non-ASCII soundness across stripped leading-'?'
// 128-bit prefiltering, SkipBroadcastSwar non-ASCII fallback, and TryProbeQuadsSwar
// lazy non-ASCII lane evaluation (requires IRQL < DISPATCH_LEVEL).
// -------------------------------------------------------------------------------------
BOOLEAN RunWcharNonAsciiPrefilterTest()
{
    PAGED_CODE();

    static const PATTERN_RULE<WCHAR> NonAsciiExactRules[] =
    {
        { L"?\x00C4system",  0, 0 },
        { L"*\x00C4system*", 0, 1 }
    };

    static const MATCH_EXPECTATION<WCHAR> NonAsciiExactCases[] =
    {
        { L"x\x00C4system",         0, FALSE, 2, (1UL << 0) | (1UL << 1), 8, MAXULONG, "WCHAR Non-ASCII Prefilter & Digraph (Exact Upper)" },
        { L"01234567\x00C4system9", 0, FALSE, 1, (1UL << 1),              8, 1UL,      "WCHAR Non-ASCII Digraph Skip Match" },
        { L"01234567abcdefghi",     0, FALSE, 0, 0,                       8, MAXULONG, "WCHAR Non-ASCII Digraph Pure-ASCII Fast Miss" }
    };

    if (!RunRuleSetCorrectnessTest<WCHAR>(NonAsciiExactRules, RTL_NUMBER_OF(NonAsciiExactRules),
                                          NonAsciiExactCases, RTL_NUMBER_OF(NonAsciiExactCases),
                                          TRUE, "WCHAR Non-ASCII Prefilter & Digraph"))
    {
        return FALSE;
    }

    static const PATTERN_RULE<WCHAR> SwarFilterNonAsciiRules[] =
    {
        { L"*alpha*", 0, 0 },
        { L"*beta*",  0, 1 },
        { L"*gamma*", 0, 2 },
        { L"*delta*", 0, 3 }
    };

    static const MATCH_EXPECTATION<WCHAR> SwarFilterNonAsciiCases[] =
    {
        { L"01234567\x00E4_GAMMA_end",     0, FALSE, 1, (1UL << 2), 8, 2UL,      "WCHAR SwarFilter Non-ASCII Quad Hit" },
        { L"01234567\x00E4\x00F6\x00FC_z", 0, FALSE, 0, 0,          8, MAXULONG, "WCHAR SwarFilter Non-ASCII Quad Miss" }
    };

    if (!RunRuleSetCorrectnessTest<WCHAR>(SwarFilterNonAsciiRules, RTL_NUMBER_OF(SwarFilterNonAsciiRules),
                                          SwarFilterNonAsciiCases, RTL_NUMBER_OF(SwarFilterNonAsciiCases),
                                          TRUE, "WCHAR SwarFilter Non-ASCII Lanes"))
    {
        return FALSE;
    }

    // Validate non-ASCII Unicode folding when supported by the active kernel/UM NLS table
    if (RtlUpcaseUnicodeChar(0x00E4) == L'\x00C4')
    {
        static const PATTERN_RULE<WCHAR> NonAsciiFoldRules[] =
        {
            { L"?\x00E4system",  0, 0 },
            { L"*\x00E4system*", 0, 1 }
        };

        static const MATCH_EXPECTATION<WCHAR> NonAsciiFoldCases[] =
        {
            { L"x\x00C4system",         0, FALSE, 2, (1UL << 0) | (1UL << 1), 8, MAXULONG, "WCHAR Non-ASCII Folding (a-umlaut -> A-umlaut)" },
            { L"01234567\x00C4system9", 0, FALSE, 1, (1UL << 1),              8, 1UL,      "WCHAR Non-ASCII Folded Digraph Skip Match" }
        };

        if (!RunRuleSetCorrectnessTest<WCHAR>(NonAsciiFoldRules, RTL_NUMBER_OF(NonAsciiFoldRules),
                                              NonAsciiFoldCases, RTL_NUMBER_OF(NonAsciiFoldCases),
                                              TRUE, "WCHAR Non-ASCII Case Folding (U+00E4)"))
        {
            return FALSE;
        }
    }
    else
    {
        LOG_INFO("[NFA_TEST] [i] SKIP: WCHAR Non-ASCII Case Folding (RtlUpcaseUnicodeChar(0x00E4) != 0x00C4 in current UM/NLS environment)\n");
    }

    // Validate U+017F (Latin Small Letter Long S -> 'S') when mapped by the active OS NLS table
    if (RtlUpcaseUnicodeChar(0x017F) == L'S')
    {
        static const PATTERN_RULE<WCHAR> LongSRules[] =
        {
            { L"?system",  0, 0 },
            { L"*system*", 0, 1 }
        };

        static const MATCH_EXPECTATION<WCHAR> LongSCases[] =
        {
            { L"x\x017Fystem",         0, FALSE, 2, (1UL << 0) | (1UL << 1), 8, MAXULONG, "WCHAR Long-S (U+017F -> 'S') Prefilter & Digraph" },
            { L"01234567\x017Fystem9", 0, FALSE, 1, (1UL << 1),              8, 1UL,      "WCHAR Long-S Digraph Mid-String Match" }
        };

        if (!RunRuleSetCorrectnessTest<WCHAR>(LongSRules, RTL_NUMBER_OF(LongSRules),
                                              LongSCases, RTL_NUMBER_OF(LongSCases),
                                              TRUE, "WCHAR Long-S (U+017F) Soundness"))
        {
            return FALSE;
        }
    }

    return TRUE;
}

// -------------------------------------------------------------------------------------
// Test Function: RunLargeScaleHierarchyCorrectnessTest
// Validates both the 64-word Path A boundary (Word 63 / bit 63 active, 4,067 states)
// and Path B (> 4,096 states) with simultaneous Radix, leading-'*' partitioning, and
// leading-'?' stripping active.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunLargeScaleHierarchyCorrectnessTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    TChar* pPatBuf = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, 128 * sizeof(TChar), TEST_POOL__TAG));
    if (pPatBuf == NULL) [[unlikely]]
    {
        return FALSE;
    }

    // Subtest A: 310 non-Radix "*P%03u_abcdefghij*" patterns -> 4,067 states = 64 words (Word 63 active in Path A)
    {
        KmWildcardNfa<PatternContext, TChar> Nfa64(TRUE);

        for (ULONG i = 0; i < 310; i++)
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(pPatBuf), 128, "*P%03u_abcdefghij*", static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(pPatBuf), 128, L"*P%03u_abcdefghij*", static_cast<unsigned int>(i));
            }

            PatternContext ctx = { i };
            if (!NT_SUCCESS(Nfa64.AddPattern(pPatBuf, KStringLength(pPatBuf), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
            {
                ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
                return FALSE;
            }
        }

        if (!NT_SUCCESS(Nfa64.Compile())) [[unlikely]]
        {
            ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
            return FALSE;
        }

        auto Verify64 = [&](const char* pszNarrow [[maybe_unused]], const wchar_t* pszWide [[maybe_unused]], BOOLEAN bExpect, ULONG ulExpectedId) -> BOOLEAN
        {
            const TChar*   pszInput = nullptr;
            if constexpr (sizeof(TChar) == 1) pszInput = reinterpret_cast<const TChar*>(pszNarrow);
            else                              pszInput = reinterpret_cast<const TChar*>(pszWide);

            PatternContext ResAll[4];
            PatternContext ResFirst = { MAXULONG };
            ULONG          ulCount  = 0;
            BOOLEAN        bAll     = Nfa64.MatchAll(pszInput, KStringLength(pszInput), ResAll, 4, &ulCount);
            BOOLEAN        bFirst   = Nfa64.MatchFirst(pszInput, KStringLength(pszInput), &ResFirst);

            if (bAll != bExpect || bFirst != bExpect) return FALSE;
            if (bExpect && (ulCount != 1 || ResAll[0].ulPatternId != ulExpectedId || ResFirst.ulPatternId != ulExpectedId)) return FALSE;
            return TRUE;
        };

        if (!Verify64("zzzP000_abcdefghijzzz", L"zzzP000_abcdefghijzzz", TRUE, 0) ||
            !Verify64("zzzP309_abcdefghijzzz", L"zzzP309_abcdefghijzzz", TRUE, 309) ||
            !Verify64("zzzP999_abcdefghijzzz", L"zzzP999_abcdefghijzzz", FALSE, 0)) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: 64-Word Path A Boundary (Word 63 / Bit 63)\n");
            ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
            return FALSE;
        }
    }

    // Subtest B: Path B (> 4,096 states) combining non-Radix anchored, Radix-under-'?',
    // stripped leading-'?', and partitioned leading-'*' sub-engine simultaneously.
    {
        KmWildcardNfa<PatternContext, TChar> NfaPathB(TRUE);

        for (ULONG i = 0; i < 600; i++)
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(pPatBuf), 128, "K%04u*tail_abcdefghij", static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(pPatBuf), 128, L"K%04u*tail_abcdefghij", static_cast<unsigned int>(i));
            }

            PatternContext ctx = { i };
            if (!NT_SUCCESS(NfaPathB.AddPattern(pPatBuf, KStringLength(pPatBuf), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
            {
                ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
                return FALSE;
            }
        }

        for (ULONG i = 0; i < 10; i++)
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(pPatBuf), 128, "\\Device\\HarddiskVolume?\\Windows\\System32\\rad_%04u.dll", static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(pPatBuf), 128, L"\\Device\\HarddiskVolume?\\Windows\\System32\\rad_%04u.dll", static_cast<unsigned int>(i));
            }

            PatternContext ctx = { 1000UL + i };
            if (!NT_SUCCESS(NfaPathB.AddPattern(pPatBuf, KStringLength(pPatBuf), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_PATH_SEGMENT, ctx))) [[unlikely]]
            {
                ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
                return FALSE;
            }
        }

        for (ULONG i = 0; i < 4; i++)
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(pPatBuf), 128, "?:\\Secret\\guard_%u.dat", static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(pPatBuf), 128, L"?:\\Secret\\guard_%u.dat", static_cast<unsigned int>(i));
            }

            PatternContext ctx = { 2000UL + i };
            if (!NT_SUCCESS(NfaPathB.AddPattern(pPatBuf, KStringLength(pPatBuf), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_PATH_SEGMENT, ctx))) [[unlikely]]
            {
                ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
                return FALSE;
            }
        }

        static const char*    kStarA[2] = { "*.exe", "*mimikatz*" };
        static const wchar_t* kStarW[2] = { L"*.exe", L"*mimikatz*" };
        for (ULONG i = 0; i < 2; i++)
        {
            const TChar* pszStar = nullptr;
            if constexpr (sizeof(TChar) == 1) pszStar = reinterpret_cast<const TChar*>(kStarA[i]);
            else                              pszStar = reinterpret_cast<const TChar*>(kStarW[i]);

            PatternContext ctx = { 3000UL + i };
            if (!NT_SUCCESS(NfaPathB.AddPattern(pszStar, KStringLength(pszStar), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
            {
                ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
                return FALSE;
            }
        }

        if (!NT_SUCCESS(NfaPathB.Compile())) [[unlikely]]
        {
            ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
            return FALSE;
        }

        auto VerifyB = [&](const char* pszNarrow [[maybe_unused]], const wchar_t* pszWide [[maybe_unused]], BOOLEAN bExpect, ULONG ulExpectedId) -> BOOLEAN
        {
            const TChar*   pszInput = nullptr;
            if constexpr (sizeof(TChar) == 1) pszInput = reinterpret_cast<const TChar*>(pszNarrow);
            else                              pszInput = reinterpret_cast<const TChar*>(pszWide);

            PatternContext ResAll[4];
            PatternContext ResFirst = { MAXULONG };
            ULONG          ulCount  = 0;
            BOOLEAN        bAll     = NfaPathB.MatchAll(pszInput, KStringLength(pszInput), ResAll, 4, &ulCount);
            BOOLEAN        bFirst   = NfaPathB.MatchFirst(pszInput, KStringLength(pszInput), &ResFirst);

            if (bAll != bExpect || bFirst != bExpect) return FALSE;
            if (bExpect && (ulCount != 1 || ResAll[0].ulPatternId != ulExpectedId || ResFirst.ulPatternId != ulExpectedId)) return FALSE;
            return TRUE;
        };

        if (!VerifyB("K0599_middle_tail_abcdefghij",                       L"K0599_middle_tail_abcdefghij",                       TRUE,  599)  ||
            !VerifyB("\\Device\\HarddiskVolume4\\Windows\\System32\\rad_0007.dll", L"\\Device\\HarddiskVolume4\\Windows\\System32\\rad_0007.dll", TRUE,  1007) ||
            !VerifyB("D:\\Secret\\guard_2.dat",                             L"D:\\Secret\\guard_2.dat",                             TRUE,  2002) ||
            !VerifyB("\\:\\Secret\\guard_2.dat",                            L"\\:\\Secret\\guard_2.dat",                            FALSE, 0)    ||
            !VerifyB("C:\\Tools\\mimikatz_x64.bin",                         L"C:\\Tools\\mimikatz_x64.bin",                         TRUE,  3001) ||
            !VerifyB("C:\\Safe\\clean_file.txt",                            L"C:\\Safe\\clean_file.txt",                            FALSE, 0)) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: Path B Combined Partitioning + Stripped '?' + Radix\n");
            ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
            return FALSE;
        }
    }

    ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
    LOG_INFO("[NFA_TEST] [+] PASS: 64-Word Path A Boundary & Path B Combined Suite\n");
    return TRUE;
}

// -------------------------------------------------------------------------------------
// Selects a narrow or wide string literal based on TChar at compile time.
// -------------------------------------------------------------------------------------
template <typename TChar>
__forceinline const TChar* SelectStr(_In_z_ const char*    pszNarrow,
                                     _In_z_ const wchar_t* pszWide) noexcept
{
    if constexpr (sizeof(TChar) == 1)
    {
        UNREFERENCED_PARAMETER(pszWide);
        return reinterpret_cast<const TChar*>(pszNarrow);
    }
    else
    {
        UNREFERENCED_PARAMETER(pszNarrow);
        return reinterpret_cast<const TChar*>(pszWide);
    }
}

// -------------------------------------------------------------------------------------
// Case-folding helper mirroring KmWildcardNfa::UpcaseChar for the independent DP oracle.
// -------------------------------------------------------------------------------------
template <typename TChar>
__forceinline TChar FuzzUpcaseChar(_In_ TChar ch) noexcept
{
    if constexpr (sizeof(TChar) == 1)
    {
        UCHAR uc = static_cast<UCHAR>(ch);
        return (uc >= 'a' && uc <= 'z') ? static_cast<TChar>(uc - ('a' - 'A')) : ch;
    }
    else
    {
        USHORT us = static_cast<USHORT>(ch);
        if (us < 0x80U)
        {
            return (us >= L'a' && us <= L'z') ? static_cast<TChar>(us - (L'a' - L'A')) : ch;
        }

        return static_cast<TChar>(RtlUpcaseUnicodeChar(static_cast<WCHAR>(ch)));
    }
}

// -------------------------------------------------------------------------------------
// Helper filling a TChar buffer with cchRepeat copies of chFill and appending pszSuffix.
// Returns total written character count (excluding null terminator).
// -------------------------------------------------------------------------------------
template <typename TChar>
inline size_t BuildRepeatedPrefixString(_Out_writes_(cchCap) TChar* __restrict       pDst,
                                        _In_                 size_t                  cchCap,
                                        _In_                 TChar                   chFill,
                                        _In_                 size_t                  cchRepeat,
                                        _In_z_               const TChar* __restrict pszSuffix) noexcept
{
    size_t cchSuffix = KStringLength(pszSuffix);
    size_t cchTotal  = cchRepeat + cchSuffix;
    if (cchTotal + 1 > cchCap) [[unlikely]]
    {
        return 0;
    }

    for (size_t i = 0; i < cchRepeat; i++)
    {
        pDst[i] = chFill;
    }

    RtlCopyMemory(pDst + cchRepeat, pszSuffix, (cchSuffix + 1) * sizeof(TChar));
    return cchTotal;
}

// -------------------------------------------------------------------------------------
// Test Function: RunPathSegmentLongSwarGuardsTest
// Validates SCOPE_PATH_SEGMENT enforcement across trailing-'*' non-permanent early-exit,
// long (>= 64-char) leading-'*' SwarFilter / Digraph skippers, mid-pattern dynamic
// Word-0 skippers, and Path B (> 64 state words).
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunPathSegmentLongSwarGuardsTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr size_t kBufCap = 256;
    TChar*           pBufA   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pBufB   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pBufC   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));

    if (pBufA == NULL || pBufB == NULL || pBufC == NULL) [[unlikely]]
    {
        if (pBufC != NULL) ExFreePoolWithTag(pBufC, TEST_POOL__TAG);
        if (pBufB != NULL) ExFreePoolWithTag(pBufB, TEST_POOL__TAG);
        if (pBufA != NULL) ExFreePoolWithTag(pBufA, TEST_POOL__TAG);

        return FALSE;
    }

    BOOLEAN bOk = TRUE;

    // Subtest A: Trailing '*' with SCOPE_PATH_SEGMENT must never enter permanent-accept early exit
    {
        const TChar* pszPrefix = SelectStr<TChar>("prefix\\", L"prefix\\");
        const TChar* pszSub    = SelectStr<TChar>("prefix\\sub\\", L"prefix\\sub\\");
        const TChar* pszExt    = SelectStr<TChar>(".txt", L".txt");

        size_t cchPos = 0;
        RtlCopyMemory(pBufA, pszPrefix, 7 * sizeof(TChar));
        cchPos = 7;
        for (size_t i = 0; i < 80; i++) pBufA[cchPos++] = static_cast<TChar>('a');
        RtlCopyMemory(pBufA + cchPos, pszExt, 5 * sizeof(TChar));

        RtlCopyMemory(pBufB, pszSub, 11 * sizeof(TChar));
        cchPos = 11;
        for (size_t i = 0; i < 80; i++) pBufB[cchPos++] = static_cast<TChar>('a');
        RtlCopyMemory(pBufB + cchPos, pszExt, 5 * sizeof(TChar));

        const PATTERN_RULE<TChar> Rules[] =
        {
            { SelectStr<TChar>("prefix\\*", L"prefix\\*"), 1, 0 }
        };

        const MATCH_EXPECTATION<TChar> Cases[] =
        {
            { SelectStr<TChar>("prefix\\", L"prefix\\"),               0, FALSE, 1, (1UL << 0), 8, 0UL,      "Trailing PathSeg * Empty Tail" },
            { pBufA,                                                   0, FALSE, 1, (1UL << 0), 8, 0UL,      "Trailing PathSeg * Long Clean Tail" },
            { SelectStr<TChar>("prefix\\dir/file.txt", L"prefix\\dir/file.txt"), 0, FALSE, 1, (1UL << 0), 8, 0UL, "Trailing PathSeg * Allows Forward Slash" },
            { pBufB,                                                   0, FALSE, 0, 0,          8, MAXULONG, "Trailing PathSeg * Blocks Backslash (No Perm-Accept)" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(Rules, RTL_NUMBER_OF(Rules), Cases, RTL_NUMBER_OF(Cases), TRUE,
                                                      "PathSegment Trailing-* Non-Permanent Guard");
    }

    // Subtest B: Long (>= 64-char) Leading-* SwarFilter & Digraph PathSegment Guards
    if (bOk)
    {
        BuildRepeatedPrefixString(pBufA, kBufCap, static_cast<TChar>('z'), 90, SelectStr<TChar>("delta_end", L"delta_end"));

        for (size_t i = 0; i < 45; i++) pBufB[i] = static_cast<TChar>('z');
        pBufB[45] = static_cast<TChar>('\\');
        BuildRepeatedPrefixString(pBufB + 46, kBufCap - 46, static_cast<TChar>('z'), 45, SelectStr<TChar>("delta_end", L"delta_end"));

        const PATTERN_RULE<TChar> FilterRules[] =
        {
            { SelectStr<TChar>("*alpha_end", L"*alpha_end"), 1, 0 },
            { SelectStr<TChar>("*beta_end",  L"*beta_end"),  1, 1 },
            { SelectStr<TChar>("*gamma_end", L"*gamma_end"), 1, 2 },
            { SelectStr<TChar>("*delta_end", L"*delta_end"), 1, 3 }
        };

        const MATCH_EXPECTATION<TChar> FilterCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 3), 8, 3UL,      "PathSeg Leading-* SwarFilter Clean Match" },
            { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "PathSeg Leading-* SwarFilter Blocked By Slash" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(FilterRules, RTL_NUMBER_OF(FilterRules), FilterCases, RTL_NUMBER_OF(FilterCases), TRUE,
                                                      "PathSegment Long Leading-* SwarFilter Guard");

        const PATTERN_RULE<TChar> DigraphRules[] =
        {
            { SelectStr<TChar>("*delta_end", L"*delta_end"), 1, 0 }
        };

        const MATCH_EXPECTATION<TChar> DigraphCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "PathSeg Leading-* Digraph Clean Match" },
            { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "PathSeg Leading-* Digraph Blocked By Slash" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(DigraphRules, RTL_NUMBER_OF(DigraphRules), DigraphCases, RTL_NUMBER_OF(DigraphCases), TRUE,
                                                      "PathSegment Long Leading-* Digraph Guard");
    }

    // Subtest C: Long (>= 64-char) Mid-Pattern Dynamic Word-0 PathSegment Guard
    if (bOk)
    {
        auto BuildMidGap = [&](TChar* pDst, BOOLEAN bSlashInFirstGap, BOOLEAN bSlashInSecondGap)
        {
            const TChar* pszHead = SelectStr<TChar>("head_", L"head_");
            const TChar* pszMid  = SelectStr<TChar>("_mid_", L"_mid_");
            const TChar* pszTail = SelectStr<TChar>("_tail", L"_tail");

            size_t cch = 0;
            RtlCopyMemory(pDst + cch, pszHead, 5 * sizeof(TChar));
            cch += 5;

            for (size_t i = 0; i < 80; i++)
            {
                pDst[cch++] = (bSlashInFirstGap && i == 40) ? static_cast<TChar>('\\') : static_cast<TChar>('x');
            }

            RtlCopyMemory(pDst + cch, pszMid, 5 * sizeof(TChar));
            cch += 5;

            for (size_t i = 0; i < 80; i++)
            {
                pDst[cch++] = (bSlashInSecondGap && i == 40) ? static_cast<TChar>('\\') : static_cast<TChar>('y');
            }

            RtlCopyMemory(pDst + cch, pszTail, 6 * sizeof(TChar));
        };

        BuildMidGap(pBufA, FALSE, FALSE);
        BuildMidGap(pBufB, TRUE,  FALSE);
        BuildMidGap(pBufC, FALSE, TRUE);

        const PATTERN_RULE<TChar> MidRules[] =
        {
            { SelectStr<TChar>("head_*_mid_*_tail", L"head_*_mid_*_tail"), 1, 0 }
        };

        const MATCH_EXPECTATION<TChar> MidCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "PathSeg Mid-* Dynamic Clean Match" },
            { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "PathSeg Mid-* Dynamic Slash In Gap 1" },
            { pBufC, 0, FALSE, 0, 0,          8, MAXULONG, "PathSeg Mid-* Dynamic Slash In Gap 2" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(MidRules, RTL_NUMBER_OF(MidRules), MidCases, RTL_NUMBER_OF(MidCases), TRUE,
                                                      "PathSegment Mid-Pattern Dynamic Word-0 Guard");
    }

    // Subtest D: Path B (> 64 state words: 600 rules -> 9,068 states = 142 words) SCOPE_PATH_SEGMENT
    if (bOk)
    {
        KmWildcardNfa<PatternContext, TChar> NfaPathB(TRUE);

        for (ULONG i = 0; i < 600; i++)
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(pBufA), kBufCap, "P%04u_\\*\\tail_%04u", static_cast<unsigned int>(i), static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(pBufA), kBufCap, L"P%04u_\\*\\tail_%04u", static_cast<unsigned int>(i), static_cast<unsigned int>(i));
            }

            PatternContext ctx = { i };
            if (!NT_SUCCESS(NfaPathB.AddPattern(pBufA, KStringLength(pBufA), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_PATH_SEGMENT, ctx))) [[unlikely]]
            {
                bOk = FALSE;
                break;
            }
        }

        if (bOk && !NT_SUCCESS(NfaPathB.Compile())) [[unlikely]]
        {
            bOk = FALSE;
        }

        if (bOk)
        {
            const TChar*   pszHit  = SelectStr<TChar>("p0321_\\segment\\tail_0321",   L"p0321_\\segment\\tail_0321");
            const TChar*   pszMiss = SelectStr<TChar>("p0321_\\seg1\\seg2\\tail_0321", L"p0321_\\seg1\\seg2\\tail_0321");
            PatternContext ResAll[4];
            PatternContext ResFirst = { MAXULONG };
            ULONG          ulCount  = 0;

            BOOLEAN bHitAll    = NfaPathB.MatchAll(pszHit, KStringLength(pszHit), ResAll, 4, &ulCount);
            BOOLEAN bHitFirst  = NfaPathB.MatchFirst(pszHit, KStringLength(pszHit), &ResFirst);
            BOOLEAN bMissAll   = NfaPathB.MatchAll(pszMiss, KStringLength(pszMiss), ResAll, 4, &ulCount);
            BOOLEAN bMissFirst = NfaPathB.MatchFirst(pszMiss, KStringLength(pszMiss), &ResFirst);

            if (!bHitAll || !bHitFirst || ResAll[0].ulPatternId != 321UL || ResFirst.ulPatternId != 321UL ||
                bMissAll || bMissFirst || ulCount != 0) [[unlikely]]
            {
                LOG_ERR("[NFA_TEST] [!] FAIL: Path B SCOPE_PATH_SEGMENT Enforcement\n");
                bOk = FALSE;
            }
            else
            {
                LOG_INFO("[NFA_TEST] [+] PASS: Path B SCOPE_PATH_SEGMENT Enforcement\n");
            }
        }
    }

    ExFreePoolWithTag(pBufC, TEST_POOL__TAG);
    ExFreePoolWithTag(pBufB, TEST_POOL__TAG);
    ExFreePoolWithTag(pBufA, TEST_POOL__TAG);
    return bOk;
}

// -------------------------------------------------------------------------------------
// Test Function: RunEscapeLongSwarDecoyTest
// Validates '|' escape sequences across long (>= 64-char) SWAR fast paths (root prefix,
// mid-Trie Radix, digraph, NextLut, DualBroadcast, SwarFilter) with '\\' (0x5C) vs
// '|' (0x7C) bit-5 decoys under case-insensitive mode (0x5C | 0x20 == 0x7C).
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunEscapeLongSwarDecoyTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr size_t kBufCap = 256;
    TChar*           pPatA   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pPatB   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pTxtA   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pTxtB   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pTxtC   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pTxtD   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));

    if (pPatA == NULL || pPatB == NULL || pTxtA == NULL || pTxtB == NULL || pTxtC == NULL || pTxtD == NULL) [[unlikely]]
    {
        if (pTxtD != NULL) ExFreePoolWithTag(pTxtD, TEST_POOL__TAG);
        if (pTxtC != NULL) ExFreePoolWithTag(pTxtC, TEST_POOL__TAG);
        if (pTxtB != NULL) ExFreePoolWithTag(pTxtB, TEST_POOL__TAG);
        if (pTxtA != NULL) ExFreePoolWithTag(pTxtA, TEST_POOL__TAG);
        if (pPatB != NULL) ExFreePoolWithTag(pPatB, TEST_POOL__TAG);
        if (pPatA != NULL) ExFreePoolWithTag(pPatA, TEST_POOL__TAG);
        return FALSE;
    }

    BOOLEAN bOk = TRUE;

    // 1. Shared Root Prefix (> 64 chars) with |*|?|| and bit-5 '\' decoy
    {
        size_t cch = 0;
        RtlCopyMemory(pPatA, SelectStr<TChar>("prefix_", L"prefix_"), 7 * sizeof(TChar));
        cch = 7;
        for (size_t i = 0; i < 30; i++) pPatA[cch++] = static_cast<TChar>('a');
        RtlCopyMemory(pPatA + cch, SelectStr<TChar>("|*|?||", L"|*|?||"), 6 * sizeof(TChar));
        cch += 6;
        for (size_t i = 0; i < 30; i++) pPatA[cch++] = static_cast<TChar>('b');
        pPatA[cch++] = static_cast<TChar>('*');
        pPatA[cch]   = static_cast<TChar>('\0');

        auto BuildRootInput = [&](TChar* pDst, const char* pszMidA, const wchar_t* pszMidW)
        {
            size_t pos = 0;
            RtlCopyMemory(pDst, SelectStr<TChar>("PREFIX_", L"PREFIX_"), 7 * sizeof(TChar));
            pos = 7;
            for (size_t i = 0; i < 30; i++) pDst[pos++] = static_cast<TChar>('A');
            RtlCopyMemory(pDst + pos, SelectStr<TChar>(pszMidA, pszMidW), 3 * sizeof(TChar));
            pos += 3;
            for (size_t i = 0; i < 30; i++) pDst[pos++] = static_cast<TChar>('B');
            RtlCopyMemory(pDst + pos, SelectStr<TChar>("_tail", L"_tail"), 6 * sizeof(TChar));
        };

        BuildRootInput(pTxtA, "*?|",  L"*?|");
        BuildRootInput(pTxtB, "x?|",  L"x?|");
        BuildRootInput(pTxtC, "*?\\", L"*?\\");

        const PATTERN_RULE<TChar>      Rules[] = { { pPatA, 0, 0 } };
        const MATCH_EXPECTATION<TChar> Cases[] =
        {
            { pTxtA, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "Root Prefix >64 Escaped Match" },
            { pTxtB, 0, FALSE, 0, 0,          8, MAXULONG, "Root Prefix >64 Escaped * Mismatch" },
            { pTxtC, 0, FALSE, 0, 0,          8, MAXULONG, "Root Prefix >64 Bit-5 '\\' vs '|' Decoy Miss" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(Rules, 1, Cases, RTL_NUMBER_OF(Cases), TRUE,
                                                      "Escaped SWAR Root Prefix (>64) + Bit-5 Decoy");
    }

    // 2. Mid-Trie Radix Chains with |*|?|| and bit-5 '\' decoy
    if (bOk)
    {
        auto BuildRadixPat = [&](TChar* pDst, TChar chLead, TChar chFill)
        {
            pDst[0] = chLead;
            pDst[1] = static_cast<TChar>('_');
            for (size_t i = 0; i < 32; i++)
            {
                pDst[2 + i] = chFill;
            }

            RtlCopyMemory(pDst + 34, SelectStr<TChar>("|*|?||_end", L"|*|?||_end"), 11 * sizeof(TChar));
        };

        auto BuildRadixTxt = [&](TChar* pDst, const char* pszMidA, const wchar_t* pszMidW)
        {
            pDst[0] = static_cast<TChar>('A');
            pDst[1] = static_cast<TChar>('_');
            for (size_t i = 0; i < 32; i++)
            {
                pDst[2 + i] = static_cast<TChar>('M');
            }

            RtlCopyMemory(pDst + 34, SelectStr<TChar>(pszMidA, pszMidW), 8 * sizeof(TChar));
        };

        BuildRadixPat(pPatA, static_cast<TChar>('a'), static_cast<TChar>('m'));
        BuildRadixPat(pPatB, static_cast<TChar>('b'), static_cast<TChar>('n'));
        BuildRadixTxt(pTxtA, "*?|_END",  L"*?|_END");
        BuildRadixTxt(pTxtB, "*x|_END",  L"*x|_END");
        BuildRadixTxt(pTxtC, "*?\\_END", L"*?\\_END");

        const PATTERN_RULE<TChar>      Rules[] = { { pPatA, 0, 0 }, { pPatB, 0, 1 } };
        const MATCH_EXPECTATION<TChar> Cases[] =
        {
            { pTxtA, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "Radix Escaped Match" },
            { pTxtB, 0, FALSE, 0, 0,          8, MAXULONG, "Radix Escaped ? Mismatch" },
            { pTxtC, 0, FALSE, 0, 0,          8, MAXULONG, "Radix Bit-5 '\\' vs '|' Decoy Miss" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(Rules, 2, Cases, RTL_NUMBER_OF(Cases), TRUE,
                                                      "Escaped Mid-Trie Radix + Bit-5 Decoy");
    }

    // 3. Root '*' Digraph (*||end with 90 '\' decoys, and *|*end)
    if (bOk)
    {
        BuildRepeatedPrefixString(pTxtA, kBufCap, static_cast<TChar>('\\'), 90, SelectStr<TChar>("|END",  L"|END"));
        BuildRepeatedPrefixString(pTxtB, kBufCap, static_cast<TChar>('\\'), 90, SelectStr<TChar>("\\END", L"\\END"));

        const PATTERN_RULE<TChar>      PipeRules[] = { { SelectStr<TChar>("*||end", L"*||end"), 0, 0 } };
        const MATCH_EXPECTATION<TChar> PipeCases[] =
        {
            { pTxtA, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "Digraph *||end Past 90 '\\' Decoys" },
            { pTxtB, 0, FALSE, 0, 0,          8, MAXULONG, "Digraph *||end Rejects '\\' Bit-5 Decoy" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(PipeRules, 1, PipeCases, 2, TRUE,
                                                      "Escaped Digraph (*||end) Bit-5 Decoy");

        BuildRepeatedPrefixString(pTxtA, kBufCap, static_cast<TChar>('q'), 90, SelectStr<TChar>("*END", L"*END"));
        BuildRepeatedPrefixString(pTxtB, kBufCap, static_cast<TChar>('q'), 90, SelectStr<TChar>("xEND", L"xEND"));

        const PATTERN_RULE<TChar>      StarRules[] = { { SelectStr<TChar>("*|*end", L"*|*end"), 0, 0 } };
        const MATCH_EXPECTATION<TChar> StarCases[] =
        {
            { pTxtA, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "Digraph *|*end Match" },
            { pTxtB, 0, FALSE, 0, 0,          8, MAXULONG, "Digraph *|*end Rejects Non-*" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(StarRules, 1, StarCases, 2, TRUE,
                                                      "Escaped Digraph (*|*end)");
    }

    // 4. NextLut (*|*a_end, *|*b_end) & DualBroadcast (*|*end, *|?end)
    if (bOk)
    {
        BuildRepeatedPrefixString(pTxtA, kBufCap, static_cast<TChar>('q'), 90, SelectStr<TChar>("*c*B_END", L"*c*B_END"));
        BuildRepeatedPrefixString(pTxtB, kBufCap, static_cast<TChar>('q'), 90, SelectStr<TChar>("*c_END",   L"*c_END"));

        const PATTERN_RULE<TChar> NextLutRules[] =
        {
            { SelectStr<TChar>("*|*a_end", L"*|*a_end"), 0, 0 },
            { SelectStr<TChar>("*|*b_end", L"*|*b_end"), 0, 1 }
        };
        const MATCH_EXPECTATION<TChar> NextLutCases[] =
        {
            { pTxtA, 0, FALSE, 1, (1UL << 1), 8, 1UL,      "Escaped NextLut Match" },
            { pTxtB, 0, FALSE, 0, 0,          8, MAXULONG, "Escaped NextLut Miss" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(NextLutRules, 2, NextLutCases, 2, TRUE,
                                                      "Escaped NextLut (*|*a_end / *|*b_end)");

        BuildRepeatedPrefixString(pTxtA, kBufCap, static_cast<TChar>('q'), 90, SelectStr<TChar>("?END", L"?END"));
        BuildRepeatedPrefixString(pTxtB, kBufCap, static_cast<TChar>('q'), 90, SelectStr<TChar>("xEND", L"xEND"));

        const PATTERN_RULE<TChar> DualRules[] =
        {
            { SelectStr<TChar>("*|*end", L"*|*end"), 0, 0 },
            { SelectStr<TChar>("*|?end", L"*|?end"), 0, 1 }
        };
        const MATCH_EXPECTATION<TChar> DualCases[] =
        {
            { pTxtA, 0, FALSE, 1, (1UL << 1), 8, 1UL,      "Escaped DualBroadcast Match" },
            { pTxtB, 0, FALSE, 0, 0,          8, MAXULONG, "Escaped DualBroadcast Miss" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(DualRules, 2, DualCases, 2, TRUE,
                                                      "Escaped DualBroadcast (*|*end / *|?end)");
    }

    // 5. SwarFilter (*|*end, *|?end, *||end, *alpha_end) with 90 '\' decoys
    if (bOk)
    {
        BuildRepeatedPrefixString(pTxtA, kBufCap, static_cast<TChar>('\\'), 90, SelectStr<TChar>("|END",  L"|END"));
        BuildRepeatedPrefixString(pTxtB, kBufCap, static_cast<TChar>('\\'), 90, SelectStr<TChar>("*END",  L"*END"));
        BuildRepeatedPrefixString(pTxtC, kBufCap, static_cast<TChar>('\\'), 90, SelectStr<TChar>("?END",  L"?END"));
        BuildRepeatedPrefixString(pTxtD, kBufCap, static_cast<TChar>('\\'), 90, SelectStr<TChar>("\\END", L"\\END"));

        const PATTERN_RULE<TChar> SwarRules[] =
        {
            { SelectStr<TChar>("*|*end",     L"*|*end"),     0, 0 },
            { SelectStr<TChar>("*|?end",     L"*|?end"),     0, 1 },
            { SelectStr<TChar>("*||end",     L"*||end"),     0, 2 },
            { SelectStr<TChar>("*alpha_end", L"*alpha_end"), 0, 3 }
        };
        const MATCH_EXPECTATION<TChar> SwarCases[] =
        {
            { pTxtA, 0, FALSE, 1, (1UL << 2), 8, 2UL,      "Escaped SwarFilter Match *||end" },
            { pTxtB, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "Escaped SwarFilter Match *|*end" },
            { pTxtC, 0, FALSE, 1, (1UL << 1), 8, 1UL,      "Escaped SwarFilter Match *|?end" },
            { pTxtD, 0, FALSE, 0, 0,          8, MAXULONG, "Escaped SwarFilter Rejects '\\' Bit-5 Decoy" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(SwarRules, 4, SwarCases, 4, TRUE,
                                                      "Escaped SwarFilter + Bit-5 Decoy");
    }

    ExFreePoolWithTag(pTxtD, TEST_POOL__TAG);
    ExFreePoolWithTag(pTxtC, TEST_POOL__TAG);
    ExFreePoolWithTag(pTxtB, TEST_POOL__TAG);
    ExFreePoolWithTag(pTxtA, TEST_POOL__TAG);
    ExFreePoolWithTag(pPatB, TEST_POOL__TAG);
    ExFreePoolWithTag(pPatA, TEST_POOL__TAG);
    return bOk;
}

// -------------------------------------------------------------------------------------
// Test Function: RunDynamicStarCacheExtendedTest
// Validates multi-branch permanent-star subsumption, non-subsumed sibling branch
// preservation (ucDomWord0StarBit), and co-active '?' inside dynamic Word-0 skipping.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunDynamicStarCacheExtendedTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr size_t kBufCap = 256;
    TChar*           pBufA   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pBufB   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pBufC   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));

    if (pBufA == NULL || pBufB == NULL || pBufC == NULL) [[unlikely]]
    {
        if (pBufC != NULL) ExFreePoolWithTag(pBufC, TEST_POOL__TAG);
        if (pBufB != NULL) ExFreePoolWithTag(pBufB, TEST_POOL__TAG);
        if (pBufA != NULL) ExFreePoolWithTag(pBufA, TEST_POOL__TAG);
        return FALSE;
    }

    BOOLEAN bOk = TRUE;

    // Part 1: Multi-Branch Subsumed Chain
    {
        size_t cch = BuildRepeatedPrefixString(pBufA, kBufCap, static_cast<TChar>('x'), 70, SelectStr<TChar>(" allocation ", L" allocation "));
        BuildRepeatedPrefixString(pBufA + cch, kBufCap - cch, static_cast<TChar>('y'), 70, SelectStr<TChar>(" allocation 42 efficiently", L" allocation 42 efficiently"));

        const PATTERN_RULE<TChar> Rules[] =
        {
            { SelectStr<TChar>("*allocation*0*",  L"*allocation*0*"),  0, 0 },
            { SelectStr<TChar>("*allocation*4*",  L"*allocation*4*"),  0, 1 },
            { SelectStr<TChar>("*allocation*42*", L"*allocation*42*"), 0, 2 },
            { SelectStr<TChar>("*allocation*2*",  L"*allocation*2*"),  0, 3 },
            { SelectStr<TChar>("*allocation*",    L"*allocation*"),    0, 4 }
        };

        const MATCH_EXPECTATION<TChar> Cases[] =
        {
            { pBufA, 0, FALSE, 4, (1UL << 1) | (1UL << 2) | (1UL << 3) | (1UL << 4), 8, MAXULONG, "Multi-Branch Subsumed Chain" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(Rules, RTL_NUMBER_OF(Rules), Cases, 1, TRUE,
                                                      "Dynamic Word-0 Multi-Branch Subsumption");
    }

    // Part 2: Non-Subsumed Sibling Branch Preservation (*allocated must survive *allocation*)
    if (bOk)
    {
        size_t cch = BuildRepeatedPrefixString(pBufA, kBufCap, static_cast<TChar>('x'), 70, SelectStr<TChar>(" allocation ", L" allocation "));
        BuildRepeatedPrefixString(pBufA + cch, kBufCap - cch, static_cast<TChar>('y'), 80, SelectStr<TChar>(" allocated", L" allocated"));

        const PATTERN_RULE<TChar> Rules[] =
        {
            { SelectStr<TChar>("*allocation*0*", L"*allocation*0*"), 0, 0 },
            { SelectStr<TChar>("*allocation*",   L"*allocation*"),   0, 1 },
            { SelectStr<TChar>("*allocated",     L"*allocated"),     0, 2 }
        };

        const MATCH_EXPECTATION<TChar> Cases[] =
        {
            { pBufA, 0, FALSE, 2, (1UL << 1) | (1UL << 2), 8, MAXULONG, "Non-Subsumed Sibling *allocated Preserved" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(Rules, RTL_NUMBER_OF(Rules), Cases, 1, TRUE,
                                                      "Dynamic Word-0 Non-Subsumed Sibling Preservation");
    }

    // Part 3: Co-Active '?' Inside Dynamic Word-0 Skip (*foo*?bar)
    if (bOk)
    {
        BuildRepeatedPrefixString(pBufA, kBufCap, static_cast<TChar>('x'), 70, SelectStr<TChar>("foobar",  L"foobar"));
        BuildRepeatedPrefixString(pBufB, kBufCap, static_cast<TChar>('x'), 70, SelectStr<TChar>("fooXbar", L"fooXbar"));
        size_t cch = BuildRepeatedPrefixString(pBufC, kBufCap, static_cast<TChar>('x'), 70, SelectStr<TChar>("foo", L"foo"));
        BuildRepeatedPrefixString(pBufC + cch, kBufCap - cch, static_cast<TChar>('y'), 80, SelectStr<TChar>("bar", L"bar"));

        const PATTERN_RULE<TChar> Rules[] =
        {
            { SelectStr<TChar>("*foo*?bar", L"*foo*?bar"), 0, 0 }
        };

        const MATCH_EXPECTATION<TChar> Cases[] =
        {
            { pBufA, 0, FALSE, 0, 0,          8, MAXULONG, "Co-Active ? Rejects 0-Char Gap" },
            { pBufB, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "Co-Active ? Matches 1-Char Gap" },
            { pBufC, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "Co-Active ? Matches 80-Char Dynamic Gap" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(Rules, 1, Cases, RTL_NUMBER_OF(Cases), TRUE,
                                                      "Dynamic Word-0 Co-Active '?' (*foo*?bar)");
    }

    ExFreePoolWithTag(pBufC, TEST_POOL__TAG);
    ExFreePoolWithTag(pBufB, TEST_POOL__TAG);
    ExFreePoolWithTag(pBufA, TEST_POOL__TAG);
    return bOk;
}

// -------------------------------------------------------------------------------------
// Test Function: RunRadixOverflowTargetsTest
// Validates multi-word endNode overflow targets (usExtraCount > 0 in LITERAL_RUN_DESC::EndInst)
// under both CS (75 distinct printable ASCII chars) and CI (65 distinct case-folded
// printable ASCII chars), with a disjoint sibling keeping ulPrefixLength == 0.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunRadixOverflowTargetsTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    auto RunMode = [&](BOOLEAN bCaseInsensitive, ULONG ulTargetCount) -> BOOLEAN
    {
        KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);
        TChar                                szBuf[64];
        TChar                                chMap[80];
        ULONG                                ulAdded   = 0;
        const TChar*                         pszPrefix = SelectStr<TChar>("a_radix_overflow_chain_0123456789_", L"a_radix_overflow_chain_0123456789_");
        size_t                               cchPrefix = KStringLength(pszPrefix);

        RtlCopyMemory(szBuf, pszPrefix, cchPrefix * sizeof(TChar));
        szBuf[cchPrefix + 1] = static_cast<TChar>('\0');

        for (ULONG c = 0x20UL; c < 0x7EUL && ulAdded < ulTargetCount; c++)
        {
            if (c == '*' || c == '?' || c == '|')
            {
                continue;
            }

            if (bCaseInsensitive && c >= 'a' && c <= 'z')
            {
                continue;
            }

            TChar ch         = static_cast<TChar>(c);
            szBuf[cchPrefix] = ch;
            chMap[ulAdded]   = ch;

            PatternContext ctx = { ulAdded };
            if (!NT_SUCCESS(Nfa.AddPattern(szBuf, cchPrefix + 1, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
            {
                return FALSE;
            }

            ulAdded++;
        }

        if (ulAdded != ulTargetCount) [[unlikely]]
        {
            return FALSE;
        }

        const TChar*   pszDisjoint = SelectStr<TChar>("b_disjoint_0123456789", L"b_disjoint_0123456789");
        PatternContext ctxDisjoint = { 999UL };
        if (!NT_SUCCESS(Nfa.AddPattern(pszDisjoint, KStringLength(pszDisjoint), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctxDisjoint)) ||
            !NT_SUCCESS(Nfa.Compile())) [[unlikely]]
        {
            return FALSE;
        }

        for (ULONG i = 0; i < ulAdded; i++)
        {
            szBuf[cchPrefix] = chMap[i];

            PatternContext ResAll[4];
            PatternContext ResFirst = { MAXULONG };
            ULONG          ulCount  = 0;

            if (!Nfa.MatchAll(szBuf, cchPrefix + 1, ResAll, 4, &ulCount) ||
                ulCount != 1 || ResAll[0].ulPatternId != i ||
                !Nfa.MatchFirst(szBuf, cchPrefix + 1, &ResFirst) ||
                ResFirst.ulPatternId != i) [[unlikely]]
            {
                LOG_ERR("[NFA_TEST] [!] FAIL: Radix Overflow Target Mismatch (CI=%d, ID=%u)\n", bCaseInsensitive, i);
                return FALSE;
            }
        }

        // '~' (0x7E) was excluded above and must miss
        szBuf[cchPrefix] = static_cast<TChar>('~');
        PatternContext ResMiss  = { 0xCAFEBABEUL };
        ULONG          ulMissCt = 0xFFFFFFFFUL;
        if (Nfa.MatchFirst(szBuf, cchPrefix + 1, &ResMiss) ||
            ResMiss.ulPatternId != 0xCAFEBABEUL ||
            Nfa.MatchAll(szBuf, cchPrefix + 1, &ResMiss, 1, &ulMissCt) ||
            ulMissCt != 0) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: Radix Overflow Target Miss Check (CI=%d)\n", bCaseInsensitive);
            return FALSE;
        }

        return TRUE;
    };

    if (!RunMode(FALSE, 75UL) || !RunMode(TRUE, 65UL)) [[unlikely]]
    {
        return FALSE;
    }

    LOG_INFO("[NFA_TEST] [+] PASS: Radix Multi-Word Overflow Targets (CS=75, CI=65)\n");
    return TRUE;
}

// -------------------------------------------------------------------------------------
// Test Function: RunLeadingAnyCap63And64Test
// Validates leading-'?' stripping right at MAX_STRIPPED_LEADING_ANY (63) and fallback
// to in-Trie Op::Any at 64.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunLeadingAnyCap63And64Test()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr size_t kBufCap = 128;
    TChar*           pPat    = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pHit    = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pShort  = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pLong   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));

    if (pPat == NULL || pHit == NULL || pShort == NULL || pLong == NULL) [[unlikely]]
    {
        if (pLong  != NULL) ExFreePoolWithTag(pLong,  TEST_POOL__TAG);
        if (pShort != NULL) ExFreePoolWithTag(pShort, TEST_POOL__TAG);
        if (pHit   != NULL) ExFreePoolWithTag(pHit,   TEST_POOL__TAG);
        if (pPat   != NULL) ExFreePoolWithTag(pPat,   TEST_POOL__TAG);
        return FALSE;
    }

    auto RunCap = [&](size_t cchQ, const char* pszPatSuffixA, const wchar_t* pszPatSuffixW, const char* pszTxtSuffixA, const wchar_t* pszTxtSuffixW, const char* pszLabel) -> BOOLEAN
    {
        BuildRepeatedPrefixString(pPat,   kBufCap, static_cast<TChar>('?'), cchQ,     SelectStr<TChar>(pszPatSuffixA, pszPatSuffixW));
        BuildRepeatedPrefixString(pHit,   kBufCap, static_cast<TChar>('x'), cchQ,     SelectStr<TChar>(pszTxtSuffixA, pszTxtSuffixW));
        BuildRepeatedPrefixString(pShort, kBufCap, static_cast<TChar>('x'), cchQ - 1, SelectStr<TChar>(pszTxtSuffixA, pszTxtSuffixW));
        BuildRepeatedPrefixString(pLong,  kBufCap, static_cast<TChar>('x'), cchQ + 1, SelectStr<TChar>(pszTxtSuffixA, pszTxtSuffixW));

        const PATTERN_RULE<TChar>      Rules[] = { { pPat, 0, 0 } };
        const MATCH_EXPECTATION<TChar> Cases[] =
        {
            { pHit,   0, FALSE, 1, (1UL << 0), 8, 0UL,      "Exact Leading-? Depth Match" },
            { pShort, 0, FALSE, 0, 0,          8, MAXULONG, "Leading-? Depth - 1 Miss" },
            { pLong,  0, FALSE, 0, 0,          8, MAXULONG, "Leading-? Depth + 1 Miss" }
        };

        return RunRuleSetCorrectnessTest<TChar>(Rules, 1, Cases, RTL_NUMBER_OF(Cases), TRUE, pszLabel);
    };

    BOOLEAN bOk = RunCap(63, "end_63", L"end_63", "END_63", L"END_63", "Leading-? Cap Boundary (k == 63 Stripped)") &&
                  RunCap(64, "end_64", L"end_64", "END_64", L"END_64", "Leading-? Cap Fallback (k == 64 In-Trie)");

    ExFreePoolWithTag(pLong,  TEST_POOL__TAG);
    ExFreePoolWithTag(pShort, TEST_POOL__TAG);
    ExFreePoolWithTag(pHit,   TEST_POOL__TAG);
    ExFreePoolWithTag(pPat,   TEST_POOL__TAG);
    return bOk;
}

// -------------------------------------------------------------------------------------
// Test Function: RunExactTierBoundaryParityTest
// Validates exact execution parity across both internal VM tier boundaries:
//   - 1,024 vs 1,025 states (16-word small Path A vs 64-word Path A)
//   - 4,096 vs 4,097 states (64-word Path A vs 65-word Path B ulSuperMask)
// Stem {"b_hit_target", "b_hit_*", "b*hit_target"} = 26 non-root states (and 'b' has
// Op::Star child suppressing Radix), so adding "b" + (N - 27)*'p' yields exact N states.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunExactTierBoundaryParityTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr size_t kMaxPadCap = 4200;
    TChar*           pPadA      = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kMaxPadCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pPadB      = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kMaxPadCap * sizeof(TChar), TEST_POOL__TAG));

    if (pPadA == NULL || pPadB == NULL) [[unlikely]]
    {
        if (pPadB != NULL) ExFreePoolWithTag(pPadB, TEST_POOL__TAG);
        if (pPadA != NULL) ExFreePoolWithTag(pPadA, TEST_POOL__TAG);
        return FALSE;
    }

    auto RunPair = [&](ULONG ulStatesA, ULONG ulStatesB, const char* pszLabel) -> BOOLEAN
    {
        if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
        {
            return FALSE;
        }

        KmWildcardNfa<PatternContext, TChar> NfaA(TRUE);
        KmWildcardNfa<PatternContext, TChar> NfaB(TRUE);

        const TChar* pszStem[3] =
        {
            SelectStr<TChar>("b_hit_target", L"b_hit_target"),
            SelectStr<TChar>("b_hit_*",      L"b_hit_*"),
            SelectStr<TChar>("b*hit_target", L"b*hit_target")
        };

        for (ULONG i = 0; i < 3; i++)
        {
            PatternContext ctx = { i };
            if (!NT_SUCCESS(NfaA.AddPattern(pszStem[i], KStringLength(pszStem[i]), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx)) ||
                !NT_SUCCESS(NfaB.AddPattern(pszStem[i], KStringLength(pszStem[i]), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
            {
                return FALSE;
            }
        }

        auto BuildPad = [](TChar* pBuf, ULONG ulTotalStates) -> size_t
        {
            size_t cchP = static_cast<size_t>(ulTotalStates - 27UL);
            pBuf[0] = static_cast<TChar>('b');
            for (size_t i = 0; i < cchP; i++)
            {
                pBuf[1 + i] = static_cast<TChar>('p');
            }

            pBuf[1 + cchP] = static_cast<TChar>('\0');
            return 1 + cchP;
        };

        size_t         cchPadA = BuildPad(pPadA, ulStatesA);
        size_t         cchPadB = BuildPad(pPadB, ulStatesB);
        PatternContext ctxPad  = { 3UL };

        if (!NT_SUCCESS(NfaA.AddPattern(pPadA, cchPadA, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctxPad)) ||
            !NT_SUCCESS(NfaB.AddPattern(pPadB, cchPadB, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctxPad)) ||
            !NT_SUCCESS(NfaA.Compile()) ||
            !NT_SUCCESS(NfaB.Compile())) [[unlikely]]
        {
            return FALSE;
        }

        struct PROBE
        {
            const TChar* pszText;
            ULONG        ulExpectedCount;
            ULONG        ulExpectedMask;
        };

        const PROBE Probes[] =
        {
            { SelectStr<TChar>("b_hit_target",   L"b_hit_target"),   3, (1UL << 0) | (1UL << 1) | (1UL << 2) },
            { SelectStr<TChar>("b_hit_other",    L"b_hit_other"),    1, (1UL << 1) },
            { SelectStr<TChar>("bxxxHIT_TARGET", L"bxxxHIT_TARGET"), 1, (1UL << 2) },
            { SelectStr<TChar>("nomatch",        L"nomatch"),        0, 0 },
            { SelectStr<TChar>("",               L""),               0, 0 }
        };

        for (ULONG p = 0; p < RTL_NUMBER_OF(Probes); p++)
        {
            size_t         cchLen = KStringLength(Probes[p].pszText);
            PatternContext ResAllA[4];
            PatternContext ResAllB[4];
            PatternContext ResFirstA = { 0xCAFEBABEUL };
            PatternContext ResFirstB = { 0xCAFEBABEUL };
            ULONG          ulCntA    = 0xFFFFFFFFUL;
            ULONG          ulCntB    = 0xFFFFFFFFUL;

            BOOLEAN bAllA   = NfaA.MatchAll(Probes[p].pszText, cchLen, ResAllA, 4, &ulCntA);
            BOOLEAN bAllB   = NfaB.MatchAll(Probes[p].pszText, cchLen, ResAllB, 4, &ulCntB);
            BOOLEAN bFirstA = NfaA.MatchFirst(Probes[p].pszText, cchLen, &ResFirstA);
            BOOLEAN bFirstB = NfaB.MatchFirst(Probes[p].pszText, cchLen, &ResFirstB);

            BOOLEAN bExpect = (Probes[p].ulExpectedCount > 0) ? TRUE : FALSE;
            if (bAllA != bExpect || bAllB != bExpect || ulCntA != Probes[p].ulExpectedCount || ulCntB != Probes[p].ulExpectedCount ||
                bFirstA != bExpect || bFirstB != bExpect || ResFirstA.ulPatternId != ResFirstB.ulPatternId) [[unlikely]]
            {
                LOG_ERR("[NFA_TEST] [!] FAIL: %s Parity Probe %u\n", pszLabel, p);
                return FALSE;
            }

            ULONG ulMaskA = 0;
            ULONG ulMaskB = 0;
            for (ULONG k = 0; k < ulCntA; k++)
            {
                ulMaskA |= (1UL << ResAllA[k].ulPatternId);
                ulMaskB |= (1UL << ResAllB[k].ulPatternId);
            }

            if (ulMaskA != Probes[p].ulExpectedMask || ulMaskB != Probes[p].ulExpectedMask) [[unlikely]]
            {
                LOG_ERR("[NFA_TEST] [!] FAIL: %s Mask Mismatch Probe %u\n", pszLabel, p);
                return FALSE;
            }
        }

        // Verify each engine matches its exact padded literal and rejects a 1-char tail mutation
        auto VerifyPad = [&](KmWildcardNfa<PatternContext, TChar>& rNfa, TChar* pBuf, size_t cchLen) -> BOOLEAN
        {
            PatternContext ResAll[2];
            PatternContext ResFirst = { MAXULONG };
            ULONG          ulCount  = 0;

            if (!rNfa.MatchAll(pBuf, cchLen, ResAll, 2, &ulCount) || ulCount != 1 || ResAll[0].ulPatternId != 3UL ||
                !rNfa.MatchFirst(pBuf, cchLen, &ResFirst) || ResFirst.ulPatternId != 3UL) [[unlikely]]
            {
                return FALSE;
            }

            pBuf[cchLen - 1] = static_cast<TChar>('q');
            if (rNfa.MatchAll(pBuf, cchLen, ResAll, 2, &ulCount) || ulCount != 0 ||
                rNfa.MatchFirst(pBuf, cchLen, &ResFirst)) [[unlikely]]
            {
                return FALSE;
            }

            return TRUE;
        };

        if (!VerifyPad(NfaA, pPadA, cchPadA) || !VerifyPad(NfaB, pPadB, cchPadB)) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: %s Full Padded Tail Verification\n", pszLabel);
            return FALSE;
        }

        LOG_INFO("[NFA_TEST] [+] PASS: %s\n", pszLabel);
        return TRUE;
    };

    BOOLEAN bOk = RunPair(1024UL, 1025UL, "Exact Tier Boundary Parity (1,024 vs 1,025 States)") &&
                  RunPair(4096UL, 4097UL, "Exact Tier Boundary Parity (4,096 vs 4,097 States)");

    ExFreePoolWithTag(pPadB, TEST_POOL__TAG);
    ExFreePoolWithTag(pPadA, TEST_POOL__TAG);
    return bOk;
}

// -------------------------------------------------------------------------------------
// Test Function: RunSwarLengthsAndRedosTest
// Validates progressive SWAR prefix lengths (2, 4, 7, 16, 65 chars) and linear-time
// ReDoS immunity against 16 interleaved wildcards over 200 repeated characters.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunSwarLengthsAndRedosTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr size_t kBufCap = 256;
    TChar*           pPat65  = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pTxt71  = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    TChar*           pTxtMut = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));

    if (pPat65 == NULL || pTxt71 == NULL || pTxtMut == NULL) [[unlikely]]
    {
        if (pTxtMut != NULL) ExFreePoolWithTag(pTxtMut, TEST_POOL__TAG);
        if (pTxt71  != NULL) ExFreePoolWithTag(pTxt71,  TEST_POOL__TAG);
        if (pPat65  != NULL) ExFreePoolWithTag(pPat65,  TEST_POOL__TAG);
        return FALSE;
    }

    // Build 71-char deterministic text starting with "abcdefghijklmnop..."
    const TChar* pszAlpha = SelectStr<TChar>("abcdefghijklmnopqrstuvwxyz0123456789", L"abcdefghijklmnopqrstuvwxyz0123456789");
    for (size_t i = 0; i < 71; i++)
    {
        pTxt71[i] = pszAlpha[i % 36];
    }

    pTxt71[71] = static_cast<TChar>('\0');

    RtlCopyMemory(pPat65, pTxt71, 65 * sizeof(TChar));
    pPat65[65] = static_cast<TChar>('*');
    pPat65[66] = static_cast<TChar>('\0');

    RtlCopyMemory(pTxtMut, pTxt71, 72 * sizeof(TChar));
    pTxtMut[64] = static_cast<TChar>('Z'); // Mutates 65th char (index 64)

    const PATTERN_RULE<TChar> ProgRules[] =
    {
        { SelectStr<TChar>("ab*",               L"ab*"),               0, 0 },
        { SelectStr<TChar>("abcd*",             L"abcd*"),             0, 1 },
        { SelectStr<TChar>("abcdefg*",          L"abcdefg*"),          0, 2 },
        { SelectStr<TChar>("abcdefghijklmnop*", L"abcdefghijklmnop*"), 0, 3 },
        { pPat65,                                                      0, 4 }
    };

    const MATCH_EXPECTATION<TChar> ProgCases[] =
    {
        { pTxt71,  0, FALSE, 5, 0x1FUL, 8, MAXULONG, "Progressive Prefix All 5 Match" },
        { pTxtMut, 0, FALSE, 4, 0x0FUL, 8, MAXULONG, "Progressive Prefix Index-64 Mutation Rejects 65-Char Rule" }
    };

    BOOLEAN bOk = RunRuleSetCorrectnessTest<TChar>(ProgRules, RTL_NUMBER_OF(ProgRules), ProgCases, RTL_NUMBER_OF(ProgCases), TRUE,
                                                   "SWAR Progressive Prefix Lengths (2/4/7/16/65)");

    // ReDoS Immunity: 16 '*' separated by 'a' ending in 'b' over 200 'a's + 'c' / 'b'
    if (bOk)
    {
        BuildRepeatedPrefixString(pTxt71,  kBufCap, static_cast<TChar>('a'), 200, SelectStr<TChar>("c", L"c"));
        BuildRepeatedPrefixString(pTxtMut, kBufCap, static_cast<TChar>('a'), 200, SelectStr<TChar>("b", L"b"));

        const PATTERN_RULE<TChar> RedosRules[] =
        {
            { SelectStr<TChar>("a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b", L"a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b"), 0, 0 }
        };

        const MATCH_EXPECTATION<TChar> RedosCases[] =
        {
            { pTxt71,  0, FALSE, 0, 0,          8, MAXULONG, "ReDoS 200*'a'+'c' Linear Miss" },
            { pTxtMut, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "ReDoS 200*'a'+'b' Linear Match" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(RedosRules, 1, RedosCases, 2, TRUE, "ReDoS Immunity (16* Over 200 Chars)");
    }

    ExFreePoolWithTag(pTxtMut, TEST_POOL__TAG);
    ExFreePoolWithTag(pTxt71,  TEST_POOL__TAG);
    ExFreePoolWithTag(pPat65,  TEST_POOL__TAG);
    return bOk;
}

// -------------------------------------------------------------------------------------
// Test Function: RunApiContractAndBoundariesTest
// Validates strict FIFO duplicate ordering, engine lifecycle/invalid parameter contracts,
// embedded NUL ('\0') handling, and exact-length non-null-terminated buffer boundaries
// (both decoy-at-cchLen logical checks and exact-size allocations for Special Pool/ASan).
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunApiContractAndBoundariesTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr ULONG kSentinel = 0xCAFEBABEUL;

    // 1. Strict FIFO Duplicate Pattern Ordering ([101, 102, 103] exact index order)
    {
        KmWildcardNfa<PatternContext, TChar> Nfa(TRUE);
        const TChar*                         pszPat = SelectStr<TChar>("service_*_start", L"service_*_start");
        const TChar*                         pszTxt = SelectStr<TChar>("service_auth_start", L"service_auth_start");
        const ULONG                          ulIds[3] = { 101UL, 102UL, 103UL };

        for (ULONG i = 0; i < 3; i++)
        {
            PatternContext ctx = { ulIds[i] };
            if (!NT_SUCCESS(Nfa.AddPattern(pszPat, KStringLength(pszPat), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
            {
                return FALSE;
            }
        }

        if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
        {
            return FALSE;
        }

        PatternContext FirstRes = { kSentinel };
        PatternContext AllRes[4];
        ULONG          ulCount  = 0;

        if (!Nfa.MatchFirst(pszTxt, KStringLength(pszTxt), &FirstRes) || FirstRes.ulPatternId != 101UL ||
            !Nfa.MatchAll(pszTxt, KStringLength(pszTxt), AllRes, 4, &ulCount) || ulCount != 3UL ||
            AllRes[0].ulPatternId != 101UL || AllRes[1].ulPatternId != 102UL || AllRes[2].ulPatternId != 103UL) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: Strict FIFO Duplicate Pattern Ordering\n");
            return FALSE;
        }
    }

    // 2. Engine Lifecycle, Invalid Arguments & Optional NULL Output Pointers
    {
        KmWildcardNfa<PatternContext, TChar> Nfa(TRUE);
        const TChar*                         pszPat = SelectStr<TChar>("alpha.txt", L"alpha.txt");
        const TChar*                         pszPat2 = SelectStr<TChar>("beta.txt", L"beta.txt");
        PatternContext                       ctx1   = { 100UL };
        PatternContext                       ctx2   = { 200UL };
        PatternContext                       Res    = { kSentinel };
        ULONG                                ulCnt  = 0xFFFFFFFFUL;

        // Empty Compile() succeeds and cleanly returns FALSE with ulCount == 0
        if (!NT_SUCCESS(Nfa.Compile()) ||
            Nfa.MatchFirst(pszPat, KStringLength(pszPat), &Res) || Res.ulPatternId != kSentinel ||
            Nfa.MatchAll(pszPat, KStringLength(pszPat), &Res, 1, &ulCnt) || ulCnt != 0) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: Empty Compile() Contract\n");
            return FALSE;
        }

        // Invalid parameters rejected
        if (NT_SUCCESS(Nfa.AddPattern(NULL, 5, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx1)) ||
            NT_SUCCESS(Nfa.AddPattern(pszPat, KStringLength(pszPat), static_cast<typename KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE>(99), ctx1))) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: AddPattern Invalid Parameter Rejection\n");
            return FALSE;
        }

        // AddPattern(NULL, 0) accepted (matches empty input)
        if (!NT_SUCCESS(Nfa.AddPattern(NULL, 0, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx1))) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: AddPattern(NULL, 0) Acceptance\n");
            return FALSE;
        }

        // Pre-Compile() fast-fail
        ulCnt = 0xFFFFFFFFUL;
        if (Nfa.MatchFirst(NULL, 0, &Res) || Nfa.MatchAll(NULL, 0, &Res, 1, &ulCnt) || ulCnt != 0) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: Pre-Compile() Fast-Fail\n");
            return FALSE;
        }

        if (!NT_SUCCESS(Nfa.Compile()) ||
            !Nfa.MatchFirst(NULL, 0, &Res) || Res.ulPatternId != 100UL ||
            !Nfa.MatchFirst(SelectStr<TChar>("", L""), 0, &Res) || Res.ulPatternId != 100UL) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: (NULL, 0) Empty Pattern Match\n");
            return FALSE;
        }

        // MatchFirst/MatchAll with (NULL, 5) fail cleanly without touching sentinel
        Res.ulPatternId = kSentinel;
        ulCnt           = 0xFFFFFFFFUL;
        if (Nfa.MatchFirst(NULL, 5, &Res) || Res.ulPatternId != kSentinel ||
            Nfa.MatchAll(NULL, 5, &Res, 1, &ulCnt) || ulCnt != 0 || Res.ulPatternId != kSentinel) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: MatchFirst/MatchAll (NULL, 5) Safety\n");
            return FALSE;
        }

        // Post-Compile() AddPattern invalidates compiled state until re-Compile()
        if (!NT_SUCCESS(Nfa.AddPattern(pszPat, KStringLength(pszPat), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx1))) [[unlikely]]
        {
            return FALSE;
        }

        ulCnt = 0xFFFFFFFFUL;
        if (Nfa.MatchFirst(NULL, 0, &Res) || Nfa.MatchAll(NULL, 0, &Res, 1, &ulCnt) || ulCnt != 0) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: Post-Compile() AddPattern Invalidation\n");
            return FALSE;
        }

        // Re-compile and test optional NULL output pointers (count-only MatchAll, NULL pulMatchCount, NULL pOutContext)
        if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
        {
            return FALSE;
        }

        ulCnt = 0xFFFFFFFFUL;
        if (!Nfa.MatchAll(pszPat, KStringLength(pszPat), NULL, 0, &ulCnt) || ulCnt != 1UL ||
            !Nfa.MatchAll(pszPat, KStringLength(pszPat), &Res, 1, NULL) ||
            !Nfa.MatchAll(pszPat, KStringLength(pszPat), NULL, 0, NULL) ||
            !Nfa.MatchFirst(pszPat, KStringLength(pszPat), NULL)) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: Optional NULL Output Pointer Contract\n");
            return FALSE;
        }

        // Post-Clear() reuse with new context ID 200
        Nfa.Clear();
        if (!NT_SUCCESS(Nfa.AddPattern(pszPat2, KStringLength(pszPat2), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx2)) ||
            !NT_SUCCESS(Nfa.Compile()) ||
            Nfa.MatchFirst(pszPat, KStringLength(pszPat), &Res) ||
            !Nfa.MatchFirst(pszPat2, KStringLength(pszPat2), &Res) ||
            Res.ulPatternId != 200UL) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: Post-Clear() Engine Reuse\n");
            return FALSE;
        }
    }

    // 3. Embedded NUL ('\0') Across Literal, '?', and Root '*' Broadcast
    {
        const TChar szPatExact[3] = { static_cast<TChar>('a'), static_cast<TChar>('\0'), static_cast<TChar>('b') };
        const TChar szPatAny[4]   = { static_cast<TChar>('a'), static_cast<TChar>('\0'), static_cast<TChar>('?'), static_cast<TChar>('b') };
        const TChar szPatStar[5]  = { static_cast<TChar>('*'), static_cast<TChar>('\0'), static_cast<TChar>('a'), static_cast<TChar>('b'), static_cast<TChar>('c') };

        KmWildcardNfa<PatternContext, TChar> NfaExact(TRUE);
        KmWildcardNfa<PatternContext, TChar> NfaStar(TRUE);
        PatternContext                       ctx0 = { 0 };
        PatternContext                       ctx1 = { 1 };
        PatternContext                       Res  = { MAXULONG };
        ULONG                                ulCnt = 0;

        if (!NT_SUCCESS(NfaExact.AddPattern(szPatExact, 3, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx0)) ||
            !NT_SUCCESS(NfaExact.AddPattern(szPatAny,   4, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx1)) ||
            !NT_SUCCESS(NfaExact.Compile()) ||
            !NT_SUCCESS(NfaStar.AddPattern(szPatStar,   5, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx0)) ||
            !NT_SUCCESS(NfaStar.Compile())) [[unlikely]]
        {
            return FALSE;
        }

        const TChar szHit0[3] = { static_cast<TChar>('A'), static_cast<TChar>('\0'), static_cast<TChar>('B') };
        const TChar szHit1[4] = { static_cast<TChar>('A'), static_cast<TChar>('\0'), static_cast<TChar>('X'), static_cast<TChar>('B') };
        const TChar szMiss[3] = { static_cast<TChar>('A'), static_cast<TChar>('x'),  static_cast<TChar>('B') };

        if (!NfaExact.MatchFirst(szHit0, 3, &Res) || Res.ulPatternId != 0UL ||
            !NfaExact.MatchFirst(szHit1, 4, &Res) || Res.ulPatternId != 1UL ||
            NfaExact.MatchFirst(szMiss,  3, &Res)) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: Embedded NUL Exact / '?' Match\n");
            return FALSE;
        }

        TChar* pNulBuf = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, 80 * sizeof(TChar), TEST_POOL__TAG));
        if (pNulBuf == NULL) [[unlikely]]
        {
            return FALSE;
        }

        for (size_t i = 0; i < 70; i++) pNulBuf[i] = static_cast<TChar>('x');
        pNulBuf[70] = static_cast<TChar>('\0');
        pNulBuf[71] = static_cast<TChar>('A');
        pNulBuf[72] = static_cast<TChar>('B');
        pNulBuf[73] = static_cast<TChar>('C');

        BOOLEAN bNulHit = NfaStar.MatchAll(pNulBuf, 74, &Res, 1, &ulCnt) && ulCnt == 1UL &&
                          NfaStar.MatchFirst(pNulBuf, 74, &Res);

        // Without NUL: <70 'x's> + "ABC" (length 73) must miss
        pNulBuf[70] = static_cast<TChar>('A');
        pNulBuf[71] = static_cast<TChar>('B');
        pNulBuf[72] = static_cast<TChar>('C');
        BOOLEAN bNoNulMiss = !NfaStar.MatchAll(pNulBuf, 73, &Res, 1, &ulCnt) &&
                             !NfaStar.MatchFirst(pNulBuf, 73, &Res);

        ExFreePoolWithTag(pNulBuf, TEST_POOL__TAG);

        if (!bNulHit || !bNoNulMiss) [[unlikely]]
        {
            LOG_ERR("[NFA_TEST] [!] FAIL: Embedded NUL Root '*' Broadcast\n");
            return FALSE;
        }
    }

    // 4. Non-Null-Terminated Buffer Boundaries (3,4,5,7,8,9,15,16,17,63,64,65):
    //    (a) (cchLen + 1) allocation with completion decoy at pBuf[cchLen] (logical guard)
    //    (b) Exact cchLen * sizeof(TChar) allocation with no +1 (physical overread guard)
    {
        static const size_t kLengths[] = { 3, 4, 5, 7, 8, 9, 15, 16, 17, 63, 64, 65 };
        TChar*              pPatBuf    = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, 80 * sizeof(TChar), TEST_POOL__TAG));
        TChar*              pSibBuf    = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, 80 * sizeof(TChar), TEST_POOL__TAG));

        if (pPatBuf == NULL || pSibBuf == NULL) [[unlikely]]
        {
            if (pSibBuf != NULL) ExFreePoolWithTag(pSibBuf, TEST_POOL__TAG);
            if (pPatBuf != NULL) ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
            return FALSE;
        }

        BOOLEAN bBoundsOk = TRUE;

        for (ULONG idx = 0; idx < RTL_NUMBER_OF(kLengths) && bBoundsOk; idx++)
        {
            size_t cchLen = kLengths[idx];

            // Build exact literal & Radix sibling of length (cchLen + 1), ending with 'Z'
            for (size_t k = 0; k < cchLen; k++)
            {
                pPatBuf[k] = static_cast<TChar>('a' + (k % 20));
                pSibBuf[k] = static_cast<TChar>('b' + (k % 20));
            }
            pPatBuf[0]      = static_cast<TChar>('a');
            pSibBuf[0]      = static_cast<TChar>('b');
            pPatBuf[cchLen] = static_cast<TChar>('Z');
            pSibBuf[cchLen] = static_cast<TChar>('Z');

            // Engine 1: Shared Root Prefix (1 exact literal of length cchLen + 1)
            // Engine 2: Radix (2 disjoint literals of length cchLen + 1)
            // Engine 3: Digraph (*<lastChar>Z)
            // Engine 4: SwarFilter (*<lastChar>Z, *1Z, *2Z, *3Z)
            KmWildcardNfa<PatternContext, TChar> NfaRoot(TRUE);
            KmWildcardNfa<PatternContext, TChar> NfaRadix(TRUE);
            KmWildcardNfa<PatternContext, TChar> NfaDigraph(TRUE);
            KmWildcardNfa<PatternContext, TChar> NfaFilter(TRUE);

            TChar szDigraph[3] = { static_cast<TChar>('*'), pPatBuf[cchLen - 1], static_cast<TChar>('Z') };
            TChar szF1[3]      = { static_cast<TChar>('*'), static_cast<TChar>('1'), static_cast<TChar>('Z') };
            TChar szF2[3]      = { static_cast<TChar>('*'), static_cast<TChar>('2'), static_cast<TChar>('Z') };
            TChar szF3[3]      = { static_cast<TChar>('*'), static_cast<TChar>('3'), static_cast<TChar>('Z') };

            PatternContext ctx0 = { 0 };
            PatternContext ctx1 = { 1 };
            PatternContext ctx2 = { 2 };
            PatternContext ctx3 = { 3 };

            if (!NT_SUCCESS(NfaRoot.AddPattern(pPatBuf, cchLen + 1, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx0)) ||
                !NT_SUCCESS(NfaRoot.Compile()) ||
                !NT_SUCCESS(NfaRadix.AddPattern(pPatBuf, cchLen + 1, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx0)) ||
                !NT_SUCCESS(NfaRadix.AddPattern(pSibBuf, cchLen + 1, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx1)) ||
                !NT_SUCCESS(NfaRadix.Compile()) ||
                !NT_SUCCESS(NfaDigraph.AddPattern(szDigraph, 3, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx0)) ||
                !NT_SUCCESS(NfaDigraph.Compile()) ||
                !NT_SUCCESS(NfaFilter.AddPattern(szDigraph, 3, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx0)) ||
                !NT_SUCCESS(NfaFilter.AddPattern(szF1, 3, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx1)) ||
                !NT_SUCCESS(NfaFilter.AddPattern(szF2, 3, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx2)) ||
                !NT_SUCCESS(NfaFilter.AddPattern(szF3, 3, KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx3)) ||
                !NT_SUCCESS(NfaFilter.Compile())) [[unlikely]]
            {
                bBoundsOk = FALSE;
                break;
            }

            // (a) Decoy-at-cchLen buffer (no NUL terminator; pDecoy[cchLen] == 'Z' completes all 4 engines if read)
            TChar* pDecoy = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, (cchLen + 1) * sizeof(TChar), TEST_POOL__TAG));
            // (b) Exact-size buffer (no NUL terminator, no +1 byte; detects physical SWAR overreads under Special Pool/ASan)
            TChar* pExact = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, cchLen * sizeof(TChar), TEST_POOL__TAG));

            if (pDecoy == NULL || pExact == NULL) [[unlikely]]
            {
                if (pExact != NULL) ExFreePoolWithTag(pExact, TEST_POOL__TAG);
                if (pDecoy != NULL) ExFreePoolWithTag(pDecoy, TEST_POOL__TAG);
                bBoundsOk = FALSE;
                break;
            }

            RtlCopyMemory(pDecoy, pPatBuf, (cchLen + 1) * sizeof(TChar));
            RtlCopyMemory(pExact, pPatBuf, cchLen * sizeof(TChar));

            auto VerifyNeverMatchesPastLen = [&](const KmWildcardNfa<PatternContext, TChar>& rNfa) -> BOOLEAN
            {
                PatternContext Res   = { kSentinel };
                ULONG          ulCnt = 0xFFFFFFFFUL;

                if (rNfa.MatchFirst(pDecoy, cchLen, &Res) || rNfa.MatchAll(pDecoy, cchLen, &Res, 1, &ulCnt) || ulCnt != 0 ||
                    rNfa.MatchFirst(pExact, cchLen, &Res) || rNfa.MatchAll(pExact, cchLen, &Res, 1, &ulCnt) || ulCnt != 0) [[unlikely]]
                {
                    return FALSE;
                }

                // Confirm the full (cchLen + 1) buffer DOES match
                if (!rNfa.MatchFirst(pDecoy, cchLen + 1, &Res) || !rNfa.MatchAll(pDecoy, cchLen + 1, &Res, 1, &ulCnt) || ulCnt != 1UL) [[unlikely]]
                {
                    return FALSE;
                }

                return TRUE;
            };

            if (!VerifyNeverMatchesPastLen(NfaRoot) ||
                !VerifyNeverMatchesPastLen(NfaRadix) ||
                !VerifyNeverMatchesPastLen(NfaDigraph) ||
                !VerifyNeverMatchesPastLen(NfaFilter)) [[unlikely]]
            {
                LOG_ERR("[NFA_TEST] [!] FAIL: Non-NUL Buffer Boundary At Length %Iu\n", cchLen);
                bBoundsOk = FALSE;
            }

            ExFreePoolWithTag(pExact, TEST_POOL__TAG);
            ExFreePoolWithTag(pDecoy, TEST_POOL__TAG);
        }

        ExFreePoolWithTag(pSibBuf, TEST_POOL__TAG);
        ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);

        if (!bBoundsOk) [[unlikely]]
        {
            return FALSE;
        }
    }

    LOG_INFO("[NFA_TEST] [+] PASS: API Contract, FIFO, Embedded NUL & Exact Buffer Boundaries\n");
    return TRUE;
}

// -------------------------------------------------------------------------------------
// Context and worker for Path B (> 64 state words) multi-threaded contention stress test.
// -------------------------------------------------------------------------------------
template <typename TChar>
struct PATHB_STRESS_CTX
{
    const KmWildcardNfa<PatternContext, TChar>* pNfa;
    volatile LONG                               lFailed;
};

template <typename TChar>
VOID PathBStressWorkerT(_Inout_ TEST_WORKER_CONTEXT* __restrict pCtx)
{
    PAGED_CODE();

    PATHB_STRESS_CTX<TChar>* pStress = static_cast<PATHB_STRESS_CTX<TChar>*>(pCtx->pUserContext);
    KeWaitForSingleObject(pCtx->pStartEvent, Executive, KernelMode, FALSE, NULL);

    constexpr size_t kBufCap = 128;
    TChar*           pBuf    = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));

    if (pBuf == NULL) [[unlikely]]
    {
        WriteRelease(&pStress->lFailed, 1);
        PsTerminateSystemThread(STATUS_SUCCESS);
        return;
    }

    // Run a fixed 500 iterations ignoring plStopFlag so StopAndWaitThreads(pMgr, 0)
    // joins cleanly after all iterations complete without aborting early.
    for (ULONG iter = 0; iter < 500; iter++)
    {
        if (ReadAcquire(&g_lAbortTests) != 0 || ReadAcquire(&pStress->lFailed) != 0) [[unlikely]]
        {
            break;
        }

        ULONG ulRuleIdx    = (pCtx->ulThreadId * 97UL + iter) % 600UL;
        ULONG ulExpectedId = ulRuleIdx + 1UL;

        if constexpr (sizeof(TChar) == 1)
        {
            sprintf_s(reinterpret_cast<char*>(pBuf), kBufCap, "p%04u_branch_middle_payload_tail_%04u",
                      static_cast<unsigned int>(ulRuleIdx), static_cast<unsigned int>(ulRuleIdx));
        }
        else
        {
            swprintf_s(reinterpret_cast<wchar_t*>(pBuf), kBufCap, L"p%04u_branch_middle_payload_tail_%04u",
                       static_cast<unsigned int>(ulRuleIdx), static_cast<unsigned int>(ulRuleIdx));
        }

        size_t         cchHitLen = KStringLength(pBuf);
        PatternContext ResFirst  = { MAXULONG };
        PatternContext ResAll[4];
        ULONG          ulCount   = 0;

        if (!pStress->pNfa->MatchFirst(pBuf, cchHitLen, &ResFirst) || ResFirst.ulPatternId != ulExpectedId ||
            !pStress->pNfa->MatchAll(pBuf, cchHitLen, ResAll, 4, &ulCount) || ulCount != 1UL || ResAll[0].ulPatternId != ulExpectedId) [[unlikely]]
        {
            WriteRelease(&pStress->lFailed, 1);
            break;
        }

        if constexpr (sizeof(TChar) == 1)
        {
            sprintf_s(reinterpret_cast<char*>(pBuf), kBufCap, "p%04u_branch_middle_payload_tail_9999",
                      static_cast<unsigned int>(ulRuleIdx));
        }
        else
        {
            swprintf_s(reinterpret_cast<wchar_t*>(pBuf), kBufCap, L"p%04u_branch_middle_payload_tail_9999",
                       static_cast<unsigned int>(ulRuleIdx));
        }

        size_t cchMissLen    = KStringLength(pBuf);
        ResFirst.ulPatternId = 0xCAFEBABEUL;
        ulCount              = 0xFFFFFFFFUL;

        if (pStress->pNfa->MatchFirst(pBuf, cchMissLen, &ResFirst) || ResFirst.ulPatternId != 0xCAFEBABEUL ||
            pStress->pNfa->MatchAll(pBuf, cchMissLen, ResAll, 4, &ulCount) || ulCount != 0UL) [[unlikely]]
        {
            WriteRelease(&pStress->lFailed, 1);
            break;
        }
    }

    ExFreePoolWithTag(pBuf, TEST_POOL__TAG);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// -------------------------------------------------------------------------------------
// Test Function: RunPathBMultiThreadStressTest
// Exercises Path B (> 64 state words: 600 rules -> 8,468 states = 133 words) scratch
// latch contention and ExAllocatePool2 fallback across concurrent kernel worker threads.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunPathBMultiThreadStressTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    KmWildcardNfa<PatternContext, TChar> Nfa(TRUE);
    constexpr size_t                     kPatCap = 128;
    TChar*                               pPatBuf = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kPatCap * sizeof(TChar), TEST_POOL__TAG));

    if (pPatBuf == NULL) [[unlikely]]
    {
        return FALSE;
    }

    for (ULONG i = 0; i < 600; i++)
    {
        if constexpr (sizeof(TChar) == 1)
        {
            sprintf_s(reinterpret_cast<char*>(pPatBuf), kPatCap, "P%04u_branch_*_tail_%04u",
                      static_cast<unsigned int>(i), static_cast<unsigned int>(i));
        }
        else
        {
            swprintf_s(reinterpret_cast<wchar_t*>(pPatBuf), kPatCap, L"P%04u_branch_*_tail_%04u",
                       static_cast<unsigned int>(i), static_cast<unsigned int>(i));
        }

        PatternContext ctx = { i + 1UL };
        if (!NT_SUCCESS(Nfa.AddPattern(pPatBuf, KStringLength(pPatBuf), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
        {
            ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);
            return FALSE;
        }
    }

    ExFreePoolWithTag(pPatBuf, TEST_POOL__TAG);

    if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
    {
        return FALSE;
    }

    // TEST_THREAD_MANAGER embeds KEVENT StartEvent and MUST reside in Non-Paged Pool
    TEST_THREAD_MANAGER* pMgr = static_cast<TEST_THREAD_MANAGER*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(TEST_THREAD_MANAGER), TEST_POOL__TAG));

    if (pMgr == NULL) [[unlikely]]
    {
        return FALSE;
    }

    PATHB_STRESS_CTX<TChar> StressCtx = { &Nfa, 0 };
    StartThreads(pMgr, 8, PathBStressWorkerT<TChar>, &StressCtx);
    StopAndWaitThreads(pMgr, 0);

    ExFreePoolWithTag(pMgr, TEST_POOL__TAG);

    if (ReadAcquire(&StressCtx.lFailed) != 0) [[unlikely]]
    {
        LOG_ERR("[NFA_TEST] [!] FAIL: Path B Multi-Threaded Contention Stress\n");
        return FALSE;
    }

    LOG_INFO("[NFA_TEST] [+] PASS: Path B Multi-Threaded Contention Stress\n");
    return TRUE;
}

// -------------------------------------------------------------------------------------
// Independent O(P * T) rolling-row DP wildcard oracle matching KmWildcardNfa grammar.
// Expects pDpRows to hold at least 2 * (cchText + 1) BOOLEAN entries.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunFuzzDpOracleMatch(_In_reads_(cchPat)  const TChar* __restrict pPat,
                             _In_                size_t                  cchPat,
                             _In_                UINT8                   ucScope,
                             _In_reads_(cchText) const TChar* __restrict pText,
                             _In_                size_t                  cchText,
                             _In_                BOOLEAN                 bCaseInsensitive,
                             _Out_writes_(2 * (cchText + 1)) BOOLEAN*    pDpRows) noexcept
{
    struct FUZZ_TOKEN
    {
        UINT8 ucType; // 0 = Literal, 1 = Any ('?'), 2 = Star ('*')
        TChar ch;
    };

    FUZZ_TOKEN Tokens[64];
    ULONG      ulTokCount = 0;

    for (size_t i = 0; i < cchPat && ulTokCount < RTL_NUMBER_OF(Tokens); i++)
    {
        TChar ch = pPat[i];

        if (ch == static_cast<TChar>('|') && (i + 1) < cchPat)
        {
            TChar chNext = pPat[i + 1];
            if (chNext == static_cast<TChar>('*') ||
                chNext == static_cast<TChar>('?') ||
                chNext == static_cast<TChar>('|'))
            {
                i++;
                Tokens[ulTokCount].ucType = 0;
                Tokens[ulTokCount].ch     = bCaseInsensitive ? FuzzUpcaseChar(chNext) : chNext;
                ulTokCount++;
                continue;
            }
        }

        if (ch == static_cast<TChar>('*'))
        {
            if (ulTokCount == 0 || Tokens[ulTokCount - 1].ucType != 2)
            {
                Tokens[ulTokCount].ucType = 2;
                Tokens[ulTokCount].ch     = 0;
                ulTokCount++;
            }
        }
        else if (ch == static_cast<TChar>('?'))
        {
            Tokens[ulTokCount].ucType = 1;
            Tokens[ulTokCount].ch     = 0;
            ulTokCount++;
        }
        else
        {
            Tokens[ulTokCount].ucType = 0;
            Tokens[ulTokCount].ch     = bCaseInsensitive ? FuzzUpcaseChar(ch) : ch;
            ulTokCount++;
        }
    }

    size_t   cchRow = cchText + 1;
    BOOLEAN* pPrev  = pDpRows;
    BOOLEAN* pCur   = pDpRows + cchRow;

    RtlZeroMemory(pPrev, cchRow * sizeof(BOOLEAN));
    pPrev[0] = TRUE;

    for (ULONG t = 0; t < ulTokCount; t++)
    {
        if (Tokens[t].ucType == 2)
        {
            pCur[0] = pPrev[0];
            for (size_t j = 1; j <= cchText; j++)
            {
                BOOLEAN bCanCross = (ucScope == 0) || (pText[j - 1] != static_cast<TChar>('\\'));
                pCur[j]           = (pPrev[j] || (bCanCross && pCur[j - 1])) ? TRUE : FALSE;
            }
        }
        else if (Tokens[t].ucType == 1)
        {
            pCur[0] = FALSE;
            for (size_t j = 1; j <= cchText; j++)
            {
                BOOLEAN bCanCross = (ucScope == 0) || (pText[j - 1] != static_cast<TChar>('\\'));
                pCur[j]           = (bCanCross && pPrev[j - 1]) ? TRUE : FALSE;
            }
        }
        else
        {
            pCur[0] = FALSE;
            for (size_t j = 1; j <= cchText; j++)
            {
                TChar chIn = bCaseInsensitive ? FuzzUpcaseChar(pText[j - 1]) : pText[j - 1];
                pCur[j]    = (pPrev[j - 1] && (chIn == Tokens[t].ch)) ? TRUE : FALSE;
            }
        }

        BOOLEAN* pTmp = pPrev;
        pPrev         = pCur;
        pCur          = pTmp;
    }

    return pPrev[cchText];
}

// -------------------------------------------------------------------------------------
// Test Function: RunDifferentialFuzzOracleTest
// Deterministic xorshift64 differential fuzzer comparing KmWildcardNfa against an
// independent O(P * T) DP oracle across 120 random engines (CS & CI, mixed scopes,
// Radix chains, short and >= 70-char probes, plus non-ASCII/high-bit symbols).
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunDifferentialFuzzOracleTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr ULONG  kNumEngines    = 120;
    constexpr ULONG  kProbesPerEng  = 20;
    constexpr ULONG  kMaxPatterns   = 10;
    constexpr size_t kMaxPatLen     = 40;
    constexpr size_t kMaxTextLen    = 128;
    constexpr size_t kDpBytes       = 2 * (kMaxTextLen + 1) * sizeof(BOOLEAN); // 258 bytes

    TChar*   pPats   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kMaxPatterns * kMaxPatLen * sizeof(TChar), TEST_POOL__TAG));
    TChar*   pText   = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, (kMaxTextLen + 1) * sizeof(TChar), TEST_POOL__TAG));
    BOOLEAN* pDpRows = static_cast<BOOLEAN*>(ExAllocatePool2(POOL_FLAG_PAGED, kDpBytes, TEST_POOL__TAG));

    if (pPats == NULL || pText == NULL || pDpRows == NULL) [[unlikely]]
    {
        if (pDpRows != NULL) ExFreePoolWithTag(pDpRows, TEST_POOL__TAG);
        if (pText   != NULL) ExFreePoolWithTag(pText,   TEST_POOL__TAG);
        if (pPats   != NULL) ExFreePoolWithTag(pPats,   TEST_POOL__TAG);
        return FALSE;
    }

    ULONG64 ullRng = 0x9E3779B97F4A7C15ULL;
    auto NextRand = [&]() noexcept -> ULONG64
    {
        ullRng ^= ullRng << 13;
        ullRng ^= ullRng >> 7;
        ullRng ^= ullRng << 17;
        return ullRng;
    };

    TChar Alphabet[14] =
    {
        static_cast<TChar>('a'),  static_cast<TChar>('b'), static_cast<TChar>('c'),
        static_cast<TChar>('A'),  static_cast<TChar>('B'), static_cast<TChar>('\\'),
        static_cast<TChar>('*'),  static_cast<TChar>('?'), static_cast<TChar>('|'),
        static_cast<TChar>('a'),  static_cast<TChar>('b'), static_cast<TChar>('*'),
        static_cast<TChar>('a'),  static_cast<TChar>('b')
    };

    ULONG ulAlphaCount = 12;
    if constexpr (sizeof(TChar) == 1)
    {
        Alphabet[12] = static_cast<TChar>(0xE1);
        ulAlphaCount = 13;
    }
    else
    {
        if (RtlUpcaseUnicodeChar(0x00E9) == 0x00C9)
        {
            Alphabet[12] = static_cast<TChar>(0x00E9);
            Alphabet[13] = static_cast<TChar>(0x00C9);
            ulAlphaCount = 14;
        }
    }

    BOOLEAN bOk = TRUE;

    for (ULONG eng = 0; eng < kNumEngines && bOk; eng++)
    {
        if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
        {
            bOk = FALSE;
            break;
        }

        BOOLEAN                              bCaseInsensitive = ((eng & 1UL) != 0) ? TRUE : FALSE;
        ULONG                                ulPatCount       = static_cast<ULONG>(NextRand() % kMaxPatterns) + 1UL;
        size_t                               cchPatLens[kMaxPatterns];
        UINT8                                ucScopes[kMaxPatterns];
        KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);

        for (ULONG p = 0; p < ulPatCount; p++)
        {
            size_t cchLen = static_cast<size_t>(NextRand() % 14ULL);
            if ((NextRand() & 3ULL) == 0)
            {
                cchLen += 10; // Trigger Radix literal-run compression
            }

            TChar* pCurPat = pPats + (p * kMaxPatLen);
            for (size_t c = 0; c < cchLen; c++)
            {
                pCurPat[c] = Alphabet[NextRand() % ulAlphaCount];
            }

            cchPatLens[p] = cchLen;
            ucScopes[p]   = ((NextRand() & 3ULL) == 0) ? 1U : 0U;

            PatternContext ctx = { p };
            if (!NT_SUCCESS(Nfa.AddPattern(pCurPat,
                                           cchLen,
                                           static_cast<typename KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE>(ucScopes[p]),
                                           ctx))) [[unlikely]]
            {
                bOk = FALSE;
                break;
            }
        }

        if (!bOk || !NT_SUCCESS(Nfa.Compile())) [[unlikely]]
        {
            bOk = FALSE;
            break;
        }

        for (ULONG probe = 0; probe < kProbesPerEng && bOk; probe++)
        {
            size_t cchText = ((probe & 3UL) == 0)
                ? (70 + static_cast<size_t>(NextRand() % 40ULL)) // Long 70..109-char probes
                : static_cast<size_t>(NextRand() % 24ULL);       // Short 0..23-char probes

            for (size_t c = 0; c < cchText; c++)
            {
                pText[c] = Alphabet[NextRand() % ulAlphaCount];
            }

            ULONG ulExpectedMask  = 0;
            ULONG ulExpectedCount = 0;
            for (ULONG p = 0; p < ulPatCount; p++)
            {
                if (RunFuzzDpOracleMatch(pPats + (p * kMaxPatLen),
                                         cchPatLens[p],
                                         ucScopes[p],
                                         pText,
                                         cchText,
                                         bCaseInsensitive,
                                         pDpRows))
                {
                    ulExpectedMask |= (1UL << p);
                    ulExpectedCount++;
                }
            }

            BOOLEAN        bExpect  = (ulExpectedCount > 0) ? TRUE : FALSE;
            PatternContext ResAll[16];
            PatternContext ResFirst = { 0xCAFEBABEUL };
            ULONG          ulCount  = 0xFFFFFFFFUL;

            BOOLEAN bAll   = Nfa.MatchAll(pText, cchText, ResAll, 16, &ulCount);
            BOOLEAN bFirst = Nfa.MatchFirst(pText, cchText, &ResFirst);

            ULONG ulActualMask = 0;
            if (bAll)
            {
                for (ULONG k = 0; k < ulCount && k < 16UL; k++)
                {
                    ulActualMask |= (1UL << ResAll[k].ulPatternId);
                }
            }

            BOOLEAN bFirstValid = (!bExpect)
                ? (!bFirst && ResFirst.ulPatternId == 0xCAFEBABEUL)
                : (bFirst && ResFirst.ulPatternId < ulPatCount && ((1UL << ResFirst.ulPatternId) & ulExpectedMask) != 0);

            if (bAll != bExpect || ulCount != ulExpectedCount || ulActualMask != ulExpectedMask || !bFirstValid) [[unlikely]]
            {
                LOG_ERR("[NFA_TEST] [!] FAIL: Differential Fuzz Oracle (Eng=%u, Probe=%u, CI=%d, ExpMask=0x%X, GotMask=0x%X)\n",
                        eng, probe, bCaseInsensitive, ulExpectedMask, ulActualMask);
                bOk = FALSE;
                break;
            }
        }
    }

    ExFreePoolWithTag(pDpRows, TEST_POOL__TAG);
    ExFreePoolWithTag(pText,   TEST_POOL__TAG);
    ExFreePoolWithTag(pPats,   TEST_POOL__TAG);

    if (bOk) [[likely]]
    {
        LOG_INFO("[NFA_TEST] [+] PASS: Differential Fuzz Oracle (%u Engines x %u Probes)\n", kNumEngines, kProbesPerEng);
    }

    return bOk;
}

// -------------------------------------------------------------------------------------
// Test Function: RunUnalignedBufferOffsetTest
// Validates unaligned 64-bit SWAR loads across root prefix, Radix, digraph, and
// SwarFilter at sub-quad pointer offsets (+1/+3/+7 for CHAR, +1/+2/+3 for WCHAR).
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunUnalignedBufferOffsetTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr size_t kBufCap = 160;
    TChar*           pRaw    = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(TChar), TEST_POOL__TAG));
    if (pRaw == NULL) [[unlikely]]
    {
        return FALSE;
    }

    const size_t kOffsets[3] = { 1, (sizeof(TChar) == 1) ? 3U : 2U, (sizeof(TChar) == 1) ? 7U : 3U };
    BOOLEAN      bOk         = TRUE;

    for (ULONG idx = 0; idx < 3 && bOk; idx++)
    {
        TChar* pHit  = pRaw + kOffsets[idx];
        size_t cchCap = kBufCap - kOffsets[idx];

        // 1. Shared Root Prefix (> 16 chars)
        RtlCopyMemory(pHit, SelectStr<TChar>("Unaligned_Root_Prefix_0123456789", L"Unaligned_Root_Prefix_0123456789"), 33 * sizeof(TChar));
        const PATTERN_RULE<TChar>      RootRules[] = { { SelectStr<TChar>("unaligned_root_prefix_0123456789", L"unaligned_root_prefix_0123456789"), 0, 0 } };
        const MATCH_EXPECTATION<TChar> RootCases[] = { { pHit, 0, FALSE, 1, (1UL << 0), 8, 0UL, "Unaligned Root Prefix" } };
        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(RootRules, 1, RootCases, 1, TRUE, "Unaligned SWAR Root Prefix");

        // 2. Radix Chain
        RtlCopyMemory(pHit, SelectStr<TChar>("a_Unaligned_Radix_0123456789_end", L"a_Unaligned_Radix_0123456789_end"), 33 * sizeof(TChar));
        const PATTERN_RULE<TChar> RadixRules[] =
        {
            { SelectStr<TChar>("a_unaligned_radix_0123456789_end", L"a_unaligned_radix_0123456789_end"), 0, 0 },
            { SelectStr<TChar>("b_unaligned_radix_0123456789_end", L"b_unaligned_radix_0123456789_end"), 0, 1 }
        };
        const MATCH_EXPECTATION<TChar> RadixCases[] = { { pHit, 0, FALSE, 1, (1UL << 0), 8, 0UL, "Unaligned Radix Chain" } };
        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(RadixRules, 2, RadixCases, 1, TRUE, "Unaligned SWAR Radix");

        // 3. Digraph & SwarFilter over 80-char padding
        BuildRepeatedPrefixString(pHit, cchCap, static_cast<TChar>('q'), 80, SelectStr<TChar>("GAMMA_END", L"GAMMA_END"));
        const PATTERN_RULE<TChar>      DigraphRules[] = { { SelectStr<TChar>("*gamma_end", L"*gamma_end"), 0, 0 } };
        const MATCH_EXPECTATION<TChar> DigraphCases[] = { { pHit, 0, FALSE, 1, (1UL << 0), 8, 0UL, "Unaligned Digraph" } };
        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(DigraphRules, 1, DigraphCases, 1, TRUE, "Unaligned SWAR Digraph");

        const PATTERN_RULE<TChar> FilterRules[] =
        {
            { SelectStr<TChar>("*alpha_end", L"*alpha_end"), 0, 0 },
            { SelectStr<TChar>("*beta_end",  L"*beta_end"),  0, 1 },
            { SelectStr<TChar>("*gamma_end", L"*gamma_end"), 0, 2 },
            { SelectStr<TChar>("*delta_end", L"*delta_end"), 0, 3 }
        };
        const MATCH_EXPECTATION<TChar> FilterCases[] = { { pHit, 0, FALSE, 1, (1UL << 2), 8, 2UL, "Unaligned SwarFilter" } };
        bOk = bOk && RunRuleSetCorrectnessTest<TChar>(FilterRules, 4, FilterCases, 1, TRUE, "Unaligned SWAR Filter");
    }

    ExFreePoolWithTag(pRaw, TEST_POOL__TAG);
    return bOk;
}

// -------------------------------------------------------------------------------------
// Test Function: RunDispatchLevelContractTest
// Validates native kernel IRQL == DISPATCH_LEVEL execution of MatchFirst, MatchAll, and
// Clear on non-paged buffers for CHAR (CI/CS), WCHAR (CS), and pure-ASCII WCHAR (CI).
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunDispatchLevelContractTest()
{
    PAGED_CODE();

#ifdef _KERNEL_MODE
    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    auto RunModeAtDispatch = [](BOOLEAN bCaseInsensitive) -> BOOLEAN
    {
        KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);
        const TChar*                         pszPat1 = SelectStr<TChar>("\\Device\\HarddiskVolume?\\Windows\\*.dll", L"\\Device\\HarddiskVolume?\\Windows\\*.dll");
        const TChar*                         pszPat2 = SelectStr<TChar>("*ntdll*", L"*ntdll*");
        const TChar*                         pszSrc  = SelectStr<TChar>("\\Device\\HarddiskVolume2\\Windows\\ntdll.dll", L"\\Device\\HarddiskVolume2\\Windows\\ntdll.dll");
        size_t                               cchLen  = KStringLength(pszSrc);
        PatternContext                       ctx1    = { 1 };
        PatternContext                       ctx2    = { 2 };

        if (!NT_SUCCESS(Nfa.AddPattern(pszPat1, KStringLength(pszPat1), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_PATH_SEGMENT, ctx1)) ||
            !NT_SUCCESS(Nfa.AddPattern(pszPat2, KStringLength(pszPat2), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx2)) ||
            !NT_SUCCESS(Nfa.Compile())) [[unlikely]]
        {
            return FALSE;
        }

        // Input buffer must reside in Non-Paged Pool when evaluated at DISPATCH_LEVEL
        TChar* pNonPagedText = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_NON_PAGED, (cchLen + 1) * sizeof(TChar), TEST_POOL__TAG));
        if (pNonPagedText == NULL) [[unlikely]]
        {
            return FALSE;
        }

        RtlCopyMemory(pNonPagedText, pszSrc, (cchLen + 1) * sizeof(TChar));

        PatternContext ResFirst = { MAXULONG };
        PatternContext ResAll[4];
        ULONG          ulCount  = 0;
        KIRQL          oldIrql  = PASSIVE_LEVEL;

        KeRaiseIrql(DISPATCH_LEVEL, &oldIrql);
        BOOLEAN bFirst = Nfa.MatchFirst(pNonPagedText, cchLen, &ResFirst);
        BOOLEAN bAll   = Nfa.MatchAll(pNonPagedText, cchLen, ResAll, 4, &ulCount);
        Nfa.Clear();
        BOOLEAN bAfterClear = Nfa.MatchFirst(pNonPagedText, cchLen, &ResFirst);
        KeLowerIrql(oldIrql);

        ExFreePoolWithTag(pNonPagedText, TEST_POOL__TAG);

        return (bFirst && bAll && ulCount == 2UL && !bAfterClear) ? TRUE : FALSE;
    };

    if (!RunModeAtDispatch(TRUE) || !RunModeAtDispatch(FALSE)) [[unlikely]]
    {
        LOG_ERR("[NFA_TEST] [!] FAIL: DISPATCH_LEVEL IRQL Execution & Clear Contract\n");
        return FALSE;
    }

    LOG_INFO("[NFA_TEST] [+] PASS: DISPATCH_LEVEL IRQL Execution & Clear Contract\n");
#endif
    return TRUE;
}

// -------------------------------------------------------------------------------------
// Test Function: RunCharHighBitCorrectnessTest
// Validates 8-bit signed CHAR safety for high-bit bytes (0x80..0xFF) across prefilter,
// digraph, NextLut, SwarFilter, Radix, dynamic Word-0 skip, and SWAR case-folding
// isolation (verifying 0xE1/0xFA never fold to 0xC1/0xDA or alias ASCII 'a'/'z').
// -------------------------------------------------------------------------------------
BOOLEAN RunCharHighBitCorrectnessTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr size_t kBufCap = 256;
    CHAR*            pBufA   = static_cast<CHAR*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap, TEST_POOL__TAG));
    CHAR*            pBufB   = static_cast<CHAR*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap, TEST_POOL__TAG));

    if (pBufA == NULL || pBufB == NULL) [[unlikely]]
    {
        if (pBufB != NULL) ExFreePoolWithTag(pBufB, TEST_POOL__TAG);
        if (pBufA != NULL) ExFreePoolWithTag(pBufA, TEST_POOL__TAG);
        return FALSE;
    }

    BOOLEAN bOk = TRUE;

    // 1. Leading-'?' 128-Bit Prefilter with 0x80..0xFF (hex escapes split to avoid C++ greed)
    {
        static const PATTERN_RULE<CHAR> Rules[] =
        {
            { "?\xFF" "abc", 0, 0 },
            { "?\x80" "def", 0, 1 }
        };
        static const MATCH_EXPECTATION<CHAR> Cases[] =
        {
            { "x\xFF" "abc", 0, FALSE, 1, (1UL << 0), 8, 0UL,      "CHAR High-Bit Prefilter 0xFF Match" },
            { "x\x80" "def", 0, FALSE, 1, (1UL << 1), 8, 1UL,      "CHAR High-Bit Prefilter 0x80 Match" },
            { "x\x7F" "abc", 0, FALSE, 0, 0,          8, MAXULONG, "CHAR High-Bit Prefilter 0x7F Miss" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<CHAR>(Rules, RTL_NUMBER_OF(Rules), Cases, RTL_NUMBER_OF(Cases), TRUE,
                                                     "CHAR High-Bit Leading-? Prefilter");
    }

    // 2. Root '*' Digraph, NextLut, SwarFilter, Radix & Dynamic Word-0 with High-Bit Bytes
    if (bOk)
    {
        BuildRepeatedPrefixString(pBufA, kBufCap, 'q', 70, "\xE9\xFC_ok");
        BuildRepeatedPrefixString(pBufB, kBufCap, 'q', 70, "\xE9\xFD_ok");
        static const PATTERN_RULE<CHAR> DigraphRules[] = { { "*\xE9\xFC_ok", 0, 0 } };
        const MATCH_EXPECTATION<CHAR>   DigraphCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "CHAR High-Bit Digraph Match" },
            { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "CHAR High-Bit Digraph Miss" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<CHAR>(DigraphRules, 1, DigraphCases, 2, TRUE, "CHAR High-Bit Digraph");

        BuildRepeatedPrefixString(pBufA, kBufCap, 'q', 70, "\xFF" "c\xFF\xFF" "b");
        BuildRepeatedPrefixString(pBufB, kBufCap, 'q', 70, "\xFF" "c");
        static const PATTERN_RULE<CHAR> NextLutRules[] =
        {
            { "*\xFF" "a", 0, 0 },
            { "*\xFF" "b", 0, 1 }
        };
        const MATCH_EXPECTATION<CHAR> NextLutCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 1), 8, 1UL,      "CHAR High-Bit NextLut Match" },
            { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "CHAR High-Bit NextLut Miss" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<CHAR>(NextLutRules, 2, NextLutCases, 2, TRUE, "CHAR High-Bit NextLut");

        BuildRepeatedPrefixString(pBufA, kBufCap, 'q', 70, "\xFF" "delta");
        BuildRepeatedPrefixString(pBufB, kBufCap, 'q', 70, "\xFE" "delta");
        static const PATTERN_RULE<CHAR> SwarRules[] =
        {
            { "*\x80" "alpha", 0, 0 },
            { "*\xC0" "beta",  0, 1 },
            { "*\xE0gamma",    0, 2 },
            { "*\xFF" "delta", 0, 3 }
        };
        const MATCH_EXPECTATION<CHAR> SwarCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 3), 8, 3UL,      "CHAR High-Bit SwarFilter Match" },
            { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "CHAR High-Bit SwarFilter Miss" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<CHAR>(SwarRules, 4, SwarCases, 2, TRUE, "CHAR High-Bit SwarFilter");

        // Radix & Dynamic Word-0 Skip containing 0x80, 0xFE, 0xFF
        static const PATTERN_RULE<CHAR> RadixRules[] =
        {
            { "a_radix_\x80\xFE\xFF_0123456789", 0, 0 },
            { "b_radix_\x80\xFE\xFF_0123456789", 0, 1 }
        };
        static const MATCH_EXPECTATION<CHAR> RadixCases[] =
        {
            { "A_RADIX_\x80\xFE\xFF_0123456789", 0, FALSE, 1, (1UL << 0), 8, 0UL,      "CHAR High-Bit Radix Match" },
            { "A_RADIX_\x80\xFD\xFF_0123456789", 0, FALSE, 0, 0,          8, MAXULONG, "CHAR High-Bit Radix Miss" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<CHAR>(RadixRules, 2, RadixCases, 2, TRUE, "CHAR High-Bit Radix");

        size_t cch = BuildRepeatedPrefixString(pBufA, kBufCap, 'q', 70, "\x80start_");
        BuildRepeatedPrefixString(pBufA + cch, kBufCap - cch, 'x', 70, "\xFE\xFF_end");
        static const PATTERN_RULE<CHAR> DynRules[] =
        {
            { "*\x80start*\xFE\xFF_end", 0, 0 },
            { "*\x80start*other",        0, 1 }
        };
        const MATCH_EXPECTATION<CHAR> DynCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL, "CHAR High-Bit Dynamic Word-0 Match" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<CHAR>(DynRules, 2, DynCases, 1, TRUE, "CHAR High-Bit Dynamic Word-0 Skip");
    }

    // 3. SWAR Case-Folding Isolation for High-Bit Bytes (0xE1/0xC1, 0xFA/0xDA, 0xE0/0xFB + Mixed Quad)
    if (bOk)
    {
        static const PATTERN_RULE<CHAR> IsoRules[] =
        {
            { "\xE1\xE1\xE1\xE1\xE1\xE1\xE1\xE1", 0, 0 }, // 'a' | 0x80
            { "\xFA\xFA\xFA\xFA\xFA\xFA\xFA\xFA", 0, 1 }, // 'z' | 0x80
            { "\xE0\xFB\xE0\xFB\xE0\xFB\xE0\xFB", 0, 2 }, // '`'/'{' | 0x80
            { "a\xE1" "bcdefg",                   0, 3 }  // Mixed ASCII + high-bit 8-byte quad
        };
        static const MATCH_EXPECTATION<CHAR> IsoCases[] =
        {
            { "\xE1\xE1\xE1\xE1\xE1\xE1\xE1\xE1", 0, FALSE, 1, (1UL << 0), 8, 0UL,      "CHAR 0xE1 Exact Match" },
            { "\xC1\xC1\xC1\xC1\xC1\xC1\xC1\xC1", 0, FALSE, 0, 0,          8, MAXULONG, "CHAR 0xE1 Must Not Fold To 0xC1" },
            { "aaaaaaaa",                         0, FALSE, 0, 0,          8, MAXULONG, "CHAR 0xE1 Must Not Alias 'a'" },
            { "AAAAAAAA",                         0, FALSE, 0, 0,          8, MAXULONG, "CHAR 0xE1 Must Not Alias 'A'" },
            { "\xFA\xFA\xFA\xFA\xFA\xFA\xFA\xFA", 0, FALSE, 1, (1UL << 1), 8, 1UL,      "CHAR 0xFA Exact Match" },
            { "\xDA\xDA\xDA\xDA\xDA\xDA\xDA\xDA", 0, FALSE, 0, 0,          8, MAXULONG, "CHAR 0xFA Must Not Fold To 0xDA" },
            { "\xE0\xFB\xE0\xFB\xE0\xFB\xE0\xFB", 0, FALSE, 1, (1UL << 2), 8, 2UL,      "CHAR 0xE0/0xFB Boundary Match" },
            { "\xC0\xDB\xC0\xDB\xC0\xDB\xC0\xDB", 0, FALSE, 0, 0,          8, MAXULONG, "CHAR 0xE0/0xFB Must Not Fold" },
            { "A\xE1" "BCDEFG",                   0, FALSE, 1, (1UL << 3), 8, 3UL,      "CHAR Mixed ASCII + High-Bit Quad Folds ASCII Only" },
            { "A\xC1" "BCDEFG",                   0, FALSE, 0, 0,          8, MAXULONG, "CHAR Mixed Quad Must Not Fold 0xE1 -> 0xC1" }
        };

        bOk = bOk && RunRuleSetCorrectnessTest<CHAR>(IsoRules, RTL_NUMBER_OF(IsoRules), IsoCases, RTL_NUMBER_OF(IsoCases), TRUE,
                                                     "CHAR High-Bit SWAR Case-Folding Isolation");
    }

    ExFreePoolWithTag(pBufB, TEST_POOL__TAG);
    ExFreePoolWithTag(pBufA, TEST_POOL__TAG);
    return bOk;
}

// -------------------------------------------------------------------------------------
// Test Function: RunWcharExtendedCorrectnessTest
// Validates 16-bit WCHAR non-ASCII behavior across root prefix, Radix, digraph (including
// 3-char overlapping), NextLut, dual-broadcast, dynamic Word-0 over CJK, U+017F SwarFilter,
// low-byte aliasing decoys (CI & CS), broader BMP scripts, U+FFFF, fullwidth slashes,
// NFC vs NFD, and UTF-16 surrogates under 16-bit code-unit semantics.
// -------------------------------------------------------------------------------------
BOOLEAN RunWcharExtendedCorrectnessTest()
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    constexpr size_t kBufCap = 256;
    WCHAR*           pBufA   = static_cast<WCHAR*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(WCHAR), TEST_POOL__TAG));
    WCHAR*           pBufB   = static_cast<WCHAR*>(ExAllocatePool2(POOL_FLAG_PAGED, kBufCap * sizeof(WCHAR), TEST_POOL__TAG));

    if (pBufA == NULL || pBufB == NULL) [[unlikely]]
    {
        if (pBufB != NULL) ExFreePoolWithTag(pBufB, TEST_POOL__TAG);
        if (pBufA != NULL) ExFreePoolWithTag(pBufA, TEST_POOL__TAG);
        return FALSE;
    }

    BOOLEAN bOk = TRUE;

    // 1. Non-ASCII WCHAR Across Remaining SWAR / Radix Fast Paths (gated on active NLS table)
    if (RtlUpcaseUnicodeChar(0x00E9) == 0x00C9 &&
        RtlUpcaseUnicodeChar(0x00FC) == 0x00DC &&
        RtlUpcaseUnicodeChar(0x00F1) == 0x00D1)
    {
        // Long (>= 32 wchars) shared root literal prefix (55 wchars -> unaligned tail ends on U+00F1)
        static const PATTERN_RULE<WCHAR> RootRules[] =
        {
            { L"prefix_\u00E9_0123456789_abcdefghijklmnop_\u00FC_0123456789_end_\u00F1*", 0, 0 }
        };
        static const MATCH_EXPECTATION<WCHAR> RootCases[] =
        {
            { L"PREFIX_\u00C9_0123456789_ABCDEFGHIJKLMNOP_\u00DC_0123456789_END_\u00D1_tail", 0, FALSE, 1, (1UL << 0), 8, 0UL,      "WCHAR Non-ASCII Root Prefix Hit" },
            { L"PREFIX_\u00C9_0123456789_ABCDEFGHIJKLMNOP_\u00DC_0123456789_END_\u00E9_tail", 0, FALSE, 0, 0,          8, MAXULONG, "WCHAR Non-ASCII Root Prefix Unaligned Tail Miss" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(RootRules, 1, RootCases, 2, TRUE, "WCHAR Non-ASCII Shared Root Prefix");

        // Mid-Trie Radix Chain
        static const PATTERN_RULE<WCHAR> RadixRules[] =
        {
            { L"a_radix_\u00E9_0123456789_abcdefghijklmnop_\u00FC_end", 0, 0 },
            { L"b_other_\u00E9_0123456789_abcdefghijklmnop_\u00FC_end", 0, 1 }
        };
        static const MATCH_EXPECTATION<WCHAR> RadixCases[] =
        {
            { L"A_RADIX_\u00C9_0123456789_ABCDEFGHIJKLMNOP_\u00DC_END", 0, FALSE, 1, (1UL << 0), 8, 0UL,      "WCHAR Non-ASCII Radix Hit" },
            { L"A_RADIX_\u00C9_0123456789_ABCDEFGHIJKLMNOP_\u00E9_END", 0, FALSE, 0, 0,          8, MAXULONG, "WCHAR Non-ASCII Radix Tail Miss" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(RadixRules, 2, RadixCases, 2, TRUE, "WCHAR Non-ASCII Mid-Trie Radix");

        // Root '*' Digraph Non-ASCII Positions (2nd char, both chars, and 3-char overlapping recovery)
        if (bOk)
        {
            BuildRepeatedPrefixString(pBufA, kBufCap, L'q', 50, L"a\u00E9_ok");
            static const PATTERN_RULE<WCHAR> Dig2Rules[] = { { L"*A\u00C9_ok", 0, 0 } };
            const MATCH_EXPECTATION<WCHAR>   Dig2Cases[] = { { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL, "Digraph Non-ASCII 2nd Char" } };
            bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(Dig2Rules, 1, Dig2Cases, 1, TRUE, "WCHAR Digraph Non-ASCII 2nd Char");

            BuildRepeatedPrefixString(pBufA, kBufCap, L'q', 50, L"\u00E9\u00FC_ok");
            static const PATTERN_RULE<WCHAR> DigBothRules[] = { { L"*\u00C9\u00DC_ok", 0, 0 } };
            const MATCH_EXPECTATION<WCHAR>   DigBothCases[] = { { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL, "Digraph Both Non-ASCII" } };
            bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(DigBothRules, 1, DigBothCases, 1, TRUE, "WCHAR Digraph Both Non-ASCII");

            // Three U+00E9 chars force overlap failure at [50,51] and recovery at [51,52]
            BuildRepeatedPrefixString(pBufA, kBufCap, L'q', 50, L"\u00E9\u00E9\u00E9b");
            static const PATTERN_RULE<WCHAR> DigOvlRules[] = { { L"*\u00C9\u00C9B", 0, 0 } };
            const MATCH_EXPECTATION<WCHAR>   DigOvlCases[] = { { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL, "Digraph Overlapping Non-ASCII" } };
            bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(DigOvlRules, 1, DigOvlCases, 1, TRUE, "WCHAR Digraph Overlapping Non-ASCII");
        }

        // NextLut with Non-ASCII 1st or 2nd Char
        if (bOk)
        {
            BuildRepeatedPrefixString(pBufA, kBufCap, L'q', 50, L"\u00C9c\u00E9\u00E9B");
            BuildRepeatedPrefixString(pBufB, kBufCap, L'q', 50, L"\u00C9c");
            static const PATTERN_RULE<WCHAR> Lut1Rules[] = { { L"*\u00E9a", 0, 0 }, { L"*\u00E9b", 0, 1 } };
            const MATCH_EXPECTATION<WCHAR>   Lut1Cases[] =
            {
                { pBufA, 0, FALSE, 1, (1UL << 1), 8, 1UL,      "NextLut Non-ASCII 1st Char Hit" },
                { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "NextLut Non-ASCII 1st Char Miss" }
            };
            bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(Lut1Rules, 2, Lut1Cases, 2, TRUE, "WCHAR NextLut Non-ASCII 1st Char");

            BuildRepeatedPrefixString(pBufA, kBufCap, L'q', 50, L"axaa\u00C9");
            BuildRepeatedPrefixString(pBufB, kBufCap, L'q', 50, L"a\u00FC");
            static const PATTERN_RULE<WCHAR> Lut2Rules[] = { { L"*a\u00E9", 0, 0 }, { L"*ab", 0, 1 } };
            const MATCH_EXPECTATION<WCHAR>   Lut2Cases[] =
            {
                { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "NextLut Non-ASCII 2nd Char Hit" },
                { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "NextLut Non-ASCII 2nd Char Miss" }
            };
            bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(Lut2Rules, 2, Lut2Cases, 2, TRUE, "WCHAR NextLut Non-ASCII 2nd Char");
        }

        // Dual-Exit Broadcast & Dynamic Word-0 Skip over CJK Gap
        if (bOk)
        {
            BuildRepeatedPrefixString(pBufA, kBufCap, L'q', 50, L"\u00DC_END");
            BuildRepeatedPrefixString(pBufB, kBufCap, L'q', 50, L"\u00F1_END");
            static const PATTERN_RULE<WCHAR> DualRules[] = { { L"*\u00E9_end", 0, 0 }, { L"*\u00FC_end", 0, 1 } };
            const MATCH_EXPECTATION<WCHAR>   DualCases[] =
            {
                { pBufA, 0, FALSE, 1, (1UL << 1), 8, 1UL,      "DualBroadcast Non-ASCII Hit" },
                { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "DualBroadcast Non-ASCII Miss" }
            };
            bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(DualRules, 2, DualCases, 2, TRUE, "WCHAR DualBroadcast Non-ASCII");

            size_t cch = BuildRepeatedPrefixString(pBufA, kBufCap, L'q', 50, L"start_");
            BuildRepeatedPrefixString(pBufA + cch, kBufCap - cch, static_cast<WCHAR>(0x4E2D), 80, L"\u00C9_final");
            static const PATTERN_RULE<WCHAR> DynRules[] = { { L"*start*\u00E9_final", 0, 0 }, { L"*start*other", 0, 1 } };
            const MATCH_EXPECTATION<WCHAR>   DynCases[] = { { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL, "Dynamic Word-0 Over CJK Gap" } };
            bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(DynRules, 2, DynCases, 1, TRUE, "WCHAR Dynamic Word-0 Non-ASCII Over CJK");
        }
    }

    // 2. Unconditional Case-Sensitive Non-ASCII & CJK SwarFilter
    if (bOk)
    {
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"caf\u00E9.txt", L"caf\u00C9.txt", 0, FALSE, FALSE, "WCHAR CS Non-ASCII Case Mismatch");
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"caf\u00E9.txt", L"caf\u00E9.txt", 0, TRUE,  FALSE, "WCHAR CS Non-ASCII Exact Match");

        BuildRepeatedPrefixString(pBufA, kBufCap, static_cast<WCHAR>(0x4E2D), 70, L"gamma");
        BuildRepeatedPrefixString(pBufB, kBufCap, static_cast<WCHAR>(0x4E2D), 70, L"GAMMA");
        static const PATTERN_RULE<WCHAR> CjkRules[] =
        {
            { L"*alpha", 0, 0 },
            { L"*beta",  0, 1 },
            { L"*gamma", 0, 2 }
        };
        const MATCH_EXPECTATION<WCHAR> CjkCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 2), 8, 2UL,      "WCHAR CS CJK SwarFilter Hit" },
            { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "WCHAR CS CJK SwarFilter Case Miss" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(CjkRules, 3, CjkCases, 2, FALSE, "WCHAR CS CJK SwarFilter");
    }

    // 3. U+017F (Long-S -> 'S') in Multi-Exit SwarFilter (gated on OS NLS table)
    if (bOk && RtlUpcaseUnicodeChar(0x017F) == L'S')
    {
        BuildRepeatedPrefixString(pBufA, kBufCap, L'x', 40, L"\u017Fystem_end");
        static const PATTERN_RULE<WCHAR> LongSRules[] =
        {
            { L"*alpha",      0, 0 },
            { L"*beta",       0, 1 },
            { L"*gamma",      0, 2 },
            { L"*system_end", 0, 3 }
        };
        const MATCH_EXPECTATION<WCHAR> LongSCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 3), 8, 3UL, "WCHAR Long-S Multi-Exit SwarFilter Hit" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(LongSRules, 4, LongSCases, 1, TRUE, "WCHAR Long-S (U+017F) SwarFilter");
    }

    // 4. Low-Byte Aliasing Decoys (0x0161 / 0x8061 vs 'a'=0x0061, 0x0174 vs 't'=0x0074) in CI & CS
    if (bOk)
    {
        static const PATTERN_RULE<WCHAR> AliasRules[] = { { L"*target_0123456789_end", 0, 0 } };

        // CI: uppercase target matches; 0x0161/0x8061 never alias 'a'/'A', 0x0174 never aliases 't'/'T'
        BuildRepeatedPrefixString(pBufA, kBufCap, static_cast<WCHAR>(0x0174), 70, L"TARGET_0123456789_END");
        BuildRepeatedPrefixString(pBufB, kBufCap, static_cast<WCHAR>(0x8061), 70, L"T\u0161RGET_0123456789_END");
        const MATCH_EXPECTATION<WCHAR> AliasCiCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "WCHAR Low-Byte Decoy CI Hit Past 0x0174" },
            { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "WCHAR Low-Byte Decoy CI Rejects 0x0161 For 'a'" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(AliasRules, 1, AliasCiCases, 2, TRUE, "WCHAR Low-Byte Aliasing Decoys (CI)");

        // CS: lowercase target matches; lowercase with 0x0161 fails specifically on 0x0161 != 'a'
        BuildRepeatedPrefixString(pBufA, kBufCap, static_cast<WCHAR>(0x0174), 70, L"target_0123456789_end");
        BuildRepeatedPrefixString(pBufB, kBufCap, static_cast<WCHAR>(0x8061), 70, L"t\u0161rget_0123456789_end");
        const MATCH_EXPECTATION<WCHAR> AliasCsCases[] =
        {
            { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL,      "WCHAR Low-Byte Decoy CS Hit Past 0x0174" },
            { pBufB, 0, FALSE, 0, 0,          8, MAXULONG, "WCHAR Low-Byte Decoy CS Rejects 0x0161 For 'a'" }
        };
        bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(AliasRules, 1, AliasCsCases, 2, FALSE, "WCHAR Low-Byte Aliasing Decoys (CS)");

        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"x\u0161bc", L"?abc", 0, FALSE, TRUE,  "WCHAR Low-Byte Decoy Leading-? Prefilter (CI)");
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"x\u0161bc", L"?abc", 0, FALSE, FALSE, "WCHAR Low-Byte Decoy Leading-? Prefilter (CS)");
    }

    // 5. Broader BMP Scripts, CJK Count, U+FFFF, Fullwidth Slashes & NFC vs NFD
    if (bOk)
    {
        if (RtlUpcaseUnicodeChar(0x00FC) == 0x00DC && RtlUpcaseUnicodeChar(0x00F1) == 0x00D1 && RtlUpcaseUnicodeChar(0x00FF) == 0x0178)
        {
            bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"m\u00FCnchen_\u00F1_\u00FF.log", L"M\u00DCnchen_\u00D1_\u0178.LOG", 0, TRUE,  TRUE,  "WCHAR BMP Latin-1 + U+00FF<->U+0178 (CI)");
            bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"m\u00FCnchen_\u00F1_\u00FF.log", L"m\u00DCnchen_\u00D1_\u0178.log", 0, FALSE, FALSE, "WCHAR BMP Latin-1 + U+00FF<->U+0178 (CS)");
        }

        if (RtlUpcaseUnicodeChar(0x043F) == 0x041F && RtlUpcaseUnicodeChar(0x0442) == 0x0422)
        {
            bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"\u043F\u0440\u0438\u0432\u0435\u0442", L"\u041F\u0420\u0418\u0412\u0415\u0422", 0, TRUE,  TRUE,  "WCHAR BMP Cyrillic (CI)");
            bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"\u043F\u0440\u0438\u0432\u0435\u0442", L"\u041F\u0420\u0418\u0412\u0415\u0422", 0, FALSE, FALSE, "WCHAR BMP Cyrillic (CS)");
        }

        if (RtlUpcaseUnicodeChar(0x03C3) == 0x03A3)
        {
            bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"\u03C3", L"\u03A3", 0, TRUE, TRUE, "WCHAR BMP Greek Sigma (CI)");
        }

        if (RtlUpcaseUnicodeChar(0xFF41) == 0xFF21 && RtlUpcaseUnicodeChar(0xFF43) == 0xFF23)
        {
            bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"\uFF41\uFF42\uFF43_FILE", L"\uFF21\uFF22\uFF23_file", 0, TRUE, TRUE, "WCHAR BMP Fullwidth Latin (CI)");
        }

        if (RtlUpcaseUnicodeChar(0xAB70) == 0x13A0)
        {
            bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"\uAB70_TEST", L"\u13A0_test", 0, TRUE, TRUE, "WCHAR BMP Cherokee Distant Delta (CI)");
        }

        // Unconditional BMP checks (portable across KM and UM stubs)
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"\u4E2D\u6587.txt", L"??.txt",  0, TRUE,  TRUE, "WCHAR CJK Wildcard Count (Match)");
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"\u4E2D\u6587.txt", L"???.txt", 0, FALSE, TRUE, "WCHAR CJK Wildcard Count (Miss)");

        static const WCHAR szNonCharPat[] = { L'a', static_cast<WCHAR>(0xFFFF), L'b', L'\0' };
        static const WCHAR szNonCharTxt[] = { L'A', static_cast<WCHAR>(0xFFFF), L'B', L'\0' };
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(szNonCharTxt, szNonCharPat, 0, TRUE, TRUE, "WCHAR U+FFFF Noncharacter Sentinel Safety");

        // Fullwidth slashes use ASCII filename so SCOPE_PATH_SEGMENT test runs unconditionally in UM & KM
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"dir\\\uFF0F\uFF3C\\file.txt", L"dir\\*\\FILE.TXT", 1, TRUE,  TRUE, "WCHAR Fullwidth Slashes Allowed In PathSegment");
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"cafe\u0301",                  L"caf\u00E9",        0, FALSE, TRUE, "WCHAR NFC vs NFD Non-Normalization");
    }

    // 6. UTF-16 Surrogates (0xD800..0xDFFF) under 16-Bit WCHAR Code-Unit Semantics
    if (bOk)
    {
        static const WCHAR szRevPat[]  = { L'a', static_cast<WCHAR>(0xDFFF), static_cast<WCHAR>(0xD800), L'z', L'\0' };
        static const WCHAR szRevTxt[]  = { L'A', static_cast<WCHAR>(0xDFFF), static_cast<WCHAR>(0xD800), L'Z', L'\0' };
        static const WCHAR szLonePat[] = { L'a', static_cast<WCHAR>(0xD800), L'_', static_cast<WCHAR>(0xDFFF), L'z', L'\0' };
        static const WCHAR szLoneTxt[] = { L'A', static_cast<WCHAR>(0xD800), L'_', static_cast<WCHAR>(0xDFFF), L'Z', L'\0' };
        static const WCHAR szTrunc[]   = { L'a', static_cast<WCHAR>(0xD83D), L'\0' };

        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(szRevTxt,  szRevPat,  0, TRUE,  TRUE,  "WCHAR Reversed Unpaired Surrogates (CI)");
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(szRevPat,  szRevPat,  0, TRUE,  FALSE, "WCHAR Reversed Unpaired Surrogates (CS)");
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(szLoneTxt, szLonePat, 0, TRUE,  TRUE,  "WCHAR Separated Lone Surrogates (CI)");
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(szTrunc,   L"a?",     0, TRUE,  TRUE,  "WCHAR Truncated High Surrogate At EOF");

        // KmWildcardNfa uses 16-bit WCHAR code-unit semantics (matching NTFS / RtlUpcaseUnicodeChar)
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"\U0001F600", L"??", 0, TRUE,  TRUE, "WCHAR Surrogate Pair Matches ?? (16-Bit Code Units)");
        bOk = bOk && RunSingleCorrectnessTest<WCHAR>(L"\U0001F600", L"?",  0, FALSE, TRUE, "WCHAR Surrogate Pair Rejects ? (16-Bit Code Units)");

        // Valid surrogate pair {0xD83D, 0xDE00} straddling WCHAR quad boundaries (3,4), (7,8), (15,16)
        static const size_t              kStraddleOffsets[] = { 3, 7, 15 };
        static const PATTERN_RULE<WCHAR> SurrRules[]        = { { L"*\U0001F600", 0, 0 } };
        static const PATTERN_RULE<WCHAR> SurrSwarRules[]    =
        {
            { L"*alpha",     0, 0 },
            { L"*beta",      0, 1 },
            { L"*gamma",     0, 2 },
            { L"*omega_end", 0, 3 }
        };

        for (ULONG s = 0; s < RTL_NUMBER_OF(kStraddleOffsets) && bOk; s++)
        {
            size_t cchPad = kStraddleOffsets[s];

            // Exact EOF match at lengths 5, 9, 17 for L"*\U0001F600"
            for (size_t k = 0; k < cchPad; k++) pBufA[k] = L'x';
            pBufA[cchPad]     = static_cast<WCHAR>(0xD83D);
            pBufA[cchPad + 1] = static_cast<WCHAR>(0xDE00);
            pBufA[cchPad + 2] = L'\0';

            const MATCH_EXPECTATION<WCHAR> SurrCases[] = { { pBufA, 0, FALSE, 1, (1UL << 0), 8, 0UL, "Surrogate Pair Quad-Boundary Match" } };
            bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(SurrRules, 1, SurrCases, 1, TRUE, "WCHAR Surrogate Pair Quad Boundary");

            // Pair straddling quad boundary followed by L"OMEGA_END" in SwarFilter
            RtlCopyMemory(pBufA + cchPad + 2, L"OMEGA_END", 10 * sizeof(WCHAR));
            const MATCH_EXPECTATION<WCHAR> SwarCases[] = { { pBufA, 0, FALSE, 1, (1UL << 3), 8, 3UL, "Surrogate Pair Quad-Boundary SwarFilter Skip" } };
            bOk = bOk && RunRuleSetCorrectnessTest<WCHAR>(SurrSwarRules, 4, SwarCases, 1, TRUE, "WCHAR Surrogate Pair SwarFilter Skip");
        }
    }

    ExFreePoolWithTag(pBufB, TEST_POOL__TAG);
    ExFreePoolWithTag(pBufA, TEST_POOL__TAG);
    return bOk;
}


// -------------------------------------------------------------------------------------
// Macros dynamically wrapping string literals based on the character type (CHAR vs WCHAR)
// -------------------------------------------------------------------------------------
#define WIDEN_STRING(x) L##x
#define NARROW_STRING(x) x

// -------------------------------------------------------------------------------------
// Helper macro validating all Radix, Leading-*, Leading-?, Digraph, Next-LUT, and
// Dynamic Word-0 SWAR optimization edge cases with zero code duplication across types.
// Static const rule/case tables reside in .rdata to preserve kernel stack space.
// -------------------------------------------------------------------------------------
#define EXECUTE_OPTIMIZATION_CORRECTNESS_SUITE(CharType, STR) \
    { \
        static const PATTERN_RULE<CharType> kPartRules[] = { \
            { STR("file.txt"),  0, 0 }, { STR("file.txt"), 0, 1 }, { STR("|*escaped"), 0, 2 }, \
            { STR(""),          0, 3 }, { STR("*.txt"),    0, 4 }, { STR("*seg.log"),  1, 5 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kPartCases[] = { \
            { STR("file.txt"),     0, FALSE, 3, (1UL << 0) | (1UL << 1) | (1UL << 4), 2, MAXULONG, "Saturation Across Primary + Star Engine" }, \
            { STR("file.txt"),     0, FALSE, 3, (1UL << 0) | (1UL << 1) | (1UL << 4), 8, MAXULONG, "All Matches Across Partitioned Engines" }, \
            { STR("other.txt"),    0, FALSE, 1, (1UL << 4),                           8, 4UL,      "Star Engine Only Match" }, \
            { STR("*escaped"),     0, FALSE, 1, (1UL << 2),                           8, 2UL,      "Escaped Leading * Stays Anchored" }, \
            { STR("Xescaped"),     0, FALSE, 0, 0,                                    8, MAXULONG, "Escaped Leading * Rejects Wildcard" }, \
            { STR("sub\\seg.log"), 0, FALSE, 0, 0,                                    8, MAXULONG, "PathSegment Leading * Blocked By Slash" }, \
            { STR("plainseg.log"), 0, FALSE, 1, (1UL << 5),                           8, 5UL,      "PathSegment Leading * Matches Without Slash" }, \
            { NULL,                0, TRUE,  1, (1UL << 3),                           8, 3UL,      "(NULL, 0) Matches Empty Pattern In Partitioned NFA" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kPartRules, RTL_NUMBER_OF(kPartRules), kPartCases, RTL_NUMBER_OF(kPartCases), TRUE, "Anchored / Leading-* Partitioning")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kPermStartRules[] = { \
            { STR("foo*"),    0, 0 }, { STR("?foobar"), 0, 1 }, { STR("?bar"),   1, 2 }, \
            { STR("??baz"),   0, 3 }, { STR("??baz"),   1, 4 }, { STR("???qux"), 0, 5 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kPermStartCases[] = { \
            { STR("Xfoobar"), 0, FALSE, 1, (1UL << 1),              8, 1UL,      "Permanent-Accept Cross-Start Guard (foo* vs ?foobar)" }, \
            { STR("Xfoobaz"), 0, FALSE, 0, 0,                       8, MAXULONG, "Permanent-Accept Cross-Start Negative" }, \
            { STR("\\bar"),   0, FALSE, 0, 0,                       8, MAXULONG, "Mixed Scope PathSegment Rejects Leading Slash" }, \
            { STR("xbar"),    0, FALSE, 1, (1UL << 2),              8, 2UL,      "Mixed Scope PathSegment Matches Non-Slash" }, \
            { STR("\\xbaz"),  0, FALSE, 1, (1UL << 3),              8, 3UL,      "Multi-Depth Prefix Slash Allows Default Only" }, \
            { STR("xxbaz"),   0, FALSE, 2, (1UL << 3) | (1UL << 4), 8, MAXULONG, "Multi-Depth Clean Prefix Allows Both Scopes" }, \
            { STR("xxxqux"),  0, FALSE, 1, (1UL << 5),              8, 5UL,      "Depth-3 Stripped Start Match" }, \
            { STR("fooxxx"),  0, FALSE, 1, (1UL << 0),              8, 0UL,      "Start-0 Permanent-Accept Match" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kPermStartRules, RTL_NUMBER_OF(kPermStartRules), kPermStartCases, RTL_NUMBER_OF(kPermStartCases), TRUE, "Mixed Leading-? Stripping & Perm-Accept Filter")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kUniformAnyRules[] = { \
            { STR("?:\\Windows\\System32\\*.dll"), 1, 0 }, \
            { STR("?:\\Windows\\SysWOW64\\*.dll"), 1, 1 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kUniformAnyCases[] = { \
            { STR("C:\\Windows\\System32\\ntdll.dll"),      0, FALSE, 1, (1UL << 0), 8, 0UL,      "Uniform ?: + Shared Root Prefix Match 0" }, \
            { STR("D:\\Windows\\SysWOW64\\kernel32.dll"),   0, FALSE, 1, (1UL << 1), 8, 1UL,      "Uniform ?: + Shared Root Prefix Match 1" }, \
            { STR("C/Windows\\System32\\ntdll.dll"),        0, FALSE, 0, 0,          8, MAXULONG, "128-Bit First-Char Prefilter Reject" }, \
            { STR("\\:\\Windows\\System32\\ntdll.dll"),     0, FALSE, 0, 0,          8, MAXULONG, "PathSegment Rejects Leading Backslash" }, \
            { STR("C:\\Windows\\System32\\sub\\ntdll.dll"), 0, FALSE, 0, 0,          8, MAXULONG, "PathSegment Inner * Rejects Subdir Slash" }, \
            { STR(""),                                      0, FALSE, 0, 0,          8, MAXULONG, "Empty Input Reject" }, \
            { STR("C"),                                     0, FALSE, 0, 0,          8, MAXULONG, "1-Char Input Reject" }, \
            { STR("C:\\Win"),                               0, FALSE, 0, 0,          8, MAXULONG, "Shorter Than Root Prefix Reject" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kUniformAnyRules, RTL_NUMBER_OF(kUniformAnyRules), kUniformAnyCases, RTL_NUMBER_OF(kUniformAnyCases), TRUE, "Uniform Leading-? + Shared Root Prefix")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kUniformAnyStarRules[] = { \
            { STR("?*keyword*"), 1, 0 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kUniformAnyStarCases[] = { \
            { STR(""),            0, FALSE, 0, 0,          8, MAXULONG, "Empty String Reject" }, \
            { STR("x"),           0, FALSE, 0, 0,          8, MAXULONG, "Too Short Reject" }, \
            { STR("x_keyword_y"), 0, FALSE, 1, (1UL << 0), 8, 0UL,      "Uniform ?*keyword* Match" }, \
            { STR("\\keyword"),   0, FALSE, 0, 0,          8, MAXULONG, "Leading Slash Blocked By PathSegment ?" }, \
            { STR("x\\keyword"),  0, FALSE, 0, 0,          8, MAXULONG, "Inner Slash Blocked By PathSegment *" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kUniformAnyStarRules, RTL_NUMBER_OF(kUniformAnyStarRules), kUniformAnyStarCases, RTL_NUMBER_OF(kUniformAnyStarCases), TRUE, "Uniform ?*keyword* Root * Skip")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kCombinedRules[] = { \
            { STR("?|*abc"),           0, 0 }, { STR("?|?abc"),   0, 1 }, { STR("?|abc"), 0, 2 }, \
            { STR("?|"),               0, 3 }, { STR("??"),       0, 4 }, \
            { STR("anchor_long_path"), 0, 5 }, { STR("*.exe"),    0, 6 }, \
            { STR("?||*foo"),          0, 7 }, { STR("?|||*bar"), 0, 8 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kCombinedCases[] = { \
            { STR("x*abc"),            0, FALSE, 1, (1UL << 0),              8, 0UL,      "Escaped * After Leading ?" }, \
            { STR("x?abc"),            0, FALSE, 1, (1UL << 1),              8, 1UL,      "Escaped ? After Leading ?" }, \
            { STR("x|abc"),            0, FALSE, 1, (1UL << 2),              8, 2UL,      "Non-Meta Escape After Leading ?" }, \
            { STR("x|"),               0, FALSE, 2, (1UL << 3) | (1UL << 4), 8, MAXULONG, "Dangling | And Pure ?? Overlap" }, \
            { STR("ab"),               0, FALSE, 1, (1UL << 4),              8, 4UL,      "Pure ?? Exact Length Match" }, \
            { STR("abc"),              0, FALSE, 0, 0,                       8, MAXULONG, "Pure ?? Longer Input Reject" }, \
            { STR("anchor_long_path"), 0, FALSE, 1, (1UL << 5),              8, 5UL,      "Anchored Match" }, \
            { STR("app.exe"),          0, FALSE, 1, (1UL << 6),              8, 6UL,      "Star Sub-Engine Match With Primary pMatchStartReqs != NULL" }, \
            { STR("a|FOO"),            0, FALSE, 1, (1UL << 7),              8, 7UL,      "Compound ?||*foo Empty * Match" }, \
            { STR("a|xyzFOO"),         0, FALSE, 1, (1UL << 7),              8, 7UL,      "Compound ?||*foo Wildcard * Match" }, \
            { STR("|foo"),             0, FALSE, 0, 0,                       8, MAXULONG, "Compound ?||*foo Requires Leading ?" }, \
            { STR("a|*BAR"),           0, FALSE, 1, (1UL << 8),              8, 8UL,      "Compound ?|||*bar Literal |* Match" }, \
            { STR("a|xyzbar"),         0, FALSE, 0, 0,                       8, MAXULONG, "Compound ?|||*bar Rejects Non-*" }, \
            { NULL,                    0, TRUE,  0, 0,                       8, MAXULONG, "(NULL, 0) Reject" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kCombinedRules, RTL_NUMBER_OF(kCombinedRules), kCombinedCases, RTL_NUMBER_OF(kCombinedCases), TRUE, "Escapes After ?")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kFallbackStarRules[] = { \
            { STR("foo"), 0, 0 }, { STR("?*bar"), 0, 1 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kFallbackStarCases[] = { \
            { STR("foo"),    0, FALSE, 1, (1UL << 0), 8, 0UL,      "Anchored Match" }, \
            { STR("xbar"),   0, FALSE, 1, (1UL << 1), 8, 1UL,      "?*bar Match" }, \
            { STR("xyzbar"), 0, FALSE, 1, (1UL << 1), 8, 1UL,      "?*bar Multi-Char Match" }, \
            { STR("bar"),    0, FALSE, 0, 0,          8, MAXULONG, "?*bar Requires Leading Char" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kFallbackStarRules, RTL_NUMBER_OF(kFallbackStarRules), kFallbackStarCases, RTL_NUMBER_OF(kFallbackStarCases), TRUE, "Stripping Non-Activation (Mixed ?*)")); \
        static const PATTERN_RULE<CharType> kFallbackDepthRules[] = { \
            { STR("?a"), 0, 0 }, { STR("??b"), 0, 1 }, { STR("???c"), 0, 2 }, { STR("????d"), 0, 3 }, \
            { STR("?????e"), 0, 4 }, { STR("??????f"), 0, 5 }, { STR("???????g"), 0, 6 }, \
            { STR("????????h"), 0, 7 }, { STR("?????????i"), 0, 8 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kFallbackDepthCases[] = { \
            { STR("xa"),         0, FALSE, 1, (1UL << 0), 8, 0UL,      "Depth 1 Match" }, \
            { STR("xxxxxxxxxi"), 0, FALSE, 1, (1UL << 8), 8, 8UL,      "Depth 9 Match" }, \
            { STR("xxxxxxxxi"),  0, FALSE, 0, 0,          8, MAXULONG, "Depth 9 Length Mismatch" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kFallbackDepthRules, RTL_NUMBER_OF(kFallbackDepthRules), kFallbackDepthCases, RTL_NUMBER_OF(kFallbackDepthCases), TRUE, "Stripping Non-Activation (> 8 Depths)")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kAcceptChildRules[] = { \
            { STR("*a"), 0, 0 }, { STR("*ab*"), 0, 1 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kAcceptChildCases[] = { \
            { STR("0123456789xyzuvwa"), 0, FALSE, 1, (1UL << 0),              8, 0UL,      "Accept-Child Fallback Matches *a At EOF" }, \
            { STR("0123456789ab"),      0, FALSE, 1, (1UL << 1),              8, 1UL,      "Accept-Child Fallback Matches *ab*" }, \
            { STR("0123456789aba"),     0, FALSE, 2, (1UL << 0) | (1UL << 1), 8, MAXULONG, "Accept-Child Fallback Matches Both" }, \
            { STR("0123456789xyz"),     0, FALSE, 0, 0,                       8, MAXULONG, "Accept-Child Fallback Miss" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kAcceptChildRules, RTL_NUMBER_OF(kAcceptChildRules), kAcceptChildCases, RTL_NUMBER_OF(kAcceptChildCases), TRUE, "Root * Accept-Child Fallback")); \
        static const PATTERN_RULE<CharType> kNextLutRules[] = { \
            { STR("*.exe"), 0, 0 }, { STR("*.dll"), 0, 1 }, { STR("*.sys"), 0, 2 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kNextLutCases[] = { \
            { STR("0123456789....exe"),  0, FALSE, 1, (1UL << 0), 8, 0UL,      "NextLut Repeated First-Char Advance" }, \
            { STR("a.x.y.z.w.v.u.dll"),  0, FALSE, 1, (1UL << 1), 8, 1UL,      "NextLut Multiple Rejected Hits Before Match" }, \
            { STR("path.to..sys"),       0, FALSE, 1, (1UL << 2), 8, 2UL,      "NextLut Double Dot Match" }, \
            { STR("0123456789.txt.log"), 0, FALSE, 0, 0,          8, MAXULONG, "NextLut Negative Mismatch" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kNextLutRules, RTL_NUMBER_OF(kNextLutRules), kNextLutCases, RTL_NUMBER_OF(kNextLutCases), TRUE, "16-Byte Next-Char LUT Skipping")); \
        static const PATTERN_RULE<CharType> kDigraphRules[] = { { STR("*xy*"), 0, 0 } }; \
        static const MATCH_EXPECTATION<CharType> kDigraphCiCases[] = { \
            { STR("012xy6789"),             0, FALSE, 1, (1UL << 0), 8, 0UL,      "Digraph Quad Boundary 3..4 (CI)" }, \
            { STR("0123456xy0123456"),      0, FALSE, 1, (1UL << 0), 8, 0UL,      "Digraph Quad Boundary 7..8 (CI)" }, \
            { STR("0123456789abcdeXY0123"), 0, FALSE, 1, (1UL << 0), 8, 0UL,      "Digraph Quad Boundary 15..16 Upper (CI)" }, \
            { STR("0123456789abcdxy"),      0, FALSE, 1, (1UL << 0), 8, 0UL,      "Digraph Scalar Tail cchLen - 2 (CI)" }, \
            { STR("0123456789abcdef"),      0, FALSE, 0, 0,          8, MAXULONG, "Digraph Miss (CI)" } \
        }; \
        static const MATCH_EXPECTATION<CharType> kDigraphCsCases[] = { \
            { STR("012xy6789"),             0, FALSE, 1, (1UL << 0), 8, 0UL,      "Digraph Exact Match (CS)" }, \
            { STR("0123456789abcdeXY0123"), 0, FALSE, 0, 0,          8, MAXULONG, "Digraph Case Mismatch (CS)" }, \
            { STR("0123456789abcdxy"),      0, FALSE, 1, (1UL << 0), 8, 0UL,      "Digraph Scalar Tail (CS)" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kDigraphRules, 1, kDigraphCiCases, RTL_NUMBER_OF(kDigraphCiCases), TRUE,  "2-Char SWAR Digraph Boundaries (CI)")); \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kDigraphRules, 1, kDigraphCsCases, RTL_NUMBER_OF(kDigraphCsCases), FALSE, "2-Char SWAR Digraph Boundaries (CS)")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kSwarFiltRules[] = { \
            { STR("*alpha*"), 0, 0 }, { STR("*beta*"), 0, 1 }, { STR("*gamma*"), 0, 2 }, { STR("*delta*"), 0, 3 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kSwarFiltCases[] = { \
            { STR("0123456789abcdef_GAMMA_tail"),  0, FALSE, 1, (1UL << 2),              8, 2UL,      "SwarFilter Single Match" }, \
            { STR("0123456789abcdef_delta_alpha"), 0, FALSE, 2, (1UL << 0) | (1UL << 3), 8, MAXULONG, "SwarFilter Multi Match" }, \
            { STR("0123456789abcdef_nomatch_zzz"), 0, FALSE, 0, 0,                       8, MAXULONG, "SwarFilter Miss" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kSwarFiltRules, RTL_NUMBER_OF(kSwarFiltRules), kSwarFiltCases, RTL_NUMBER_OF(kSwarFiltCases), TRUE, "3+ Leading-* Parallel SWAR Filter")); \
        CheckTest(RunDynamicStarCacheCorrectnessTest<CharType>(STR("*foo*bar*"), STR("*foo*"))); \
    } \
    { \
        static const PATTERN_RULE<CharType> kRadixRules[] = { \
            { STR("foo"), 0, 0 }, { STR("foobarbaz123456"), 0, 1 }, { STR("fooxxxxxxxxxxxx"), 0, 2 }, \
            { STR("\\Device\\HarddiskVolume?\\Windows\\System32\\?\\ntdll_module.dll"), 1, 3 }, \
            { STR("\\Device\\HarddiskVolume?\\Windows\\System32\\?\\kernel32_mod.dll"), 0, 4 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kRadixCases[] = { \
            { STR("foo"),                                                           0, FALSE, 1, (1UL << 0), 8, 0UL,      "Accept Sibling Coexists With Radix Child" }, \
            { STR("foobarbaz123456"),                                               0, FALSE, 1, (1UL << 1), 8, 1UL,      "Radix Child Chain Match" }, \
            { STR("foobarbaz12345X"),                                               0, FALSE, 0, 0,          8, MAXULONG, "Radix Child Chain Tail Mismatch" }, \
            { STR("\\Device\\HarddiskVolume3\\Windows\\System32\\A\\ntdll_module.dll"),  0, FALSE, 1, (1UL << 3), 8, 3UL,      "Multi-Segment Sole-? Radix Match (PathSeg)" }, \
            { STR("\\Device\\HarddiskVolume\\Windows\\System32\\A\\ntdll_module.dll"),   0, FALSE, 0, 0,          8, MAXULONG, "Multi-Segment Sole-? Missing Char Reject" }, \
            { STR("\\Device\\HarddiskVolume\\\\Windows\\System32\\A\\ntdll_module.dll"), 0, FALSE, 0, 0,          8, MAXULONG, "Multi-Segment Sole-? PathSeg Rejects Slash" }, \
            { STR("\\Device\\HarddiskVolume\\\\Windows\\System32\\A\\kernel32_mod.dll"), 0, FALSE, 1, (1UL << 4), 8, 4UL,      "Multi-Segment Sole-? Default Allows Slash" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kRadixRules, RTL_NUMBER_OF(kRadixRules), kRadixCases, RTL_NUMBER_OF(kRadixCases), TRUE, "Radix + Accept Sibling + Multi-Segment ?")); \
        CheckTest(RunLargeScaleHierarchyCorrectnessTest<CharType>()); \
    }\
    { \
        static const PATTERN_RULE<CharType> kCsNextLutRules[] = { \
            { STR("*.exe"), 0, 0 }, { STR("*.dll"), 0, 1 }, { STR("*.sys"), 0, 2 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kCsNextLutCases[] = { \
            { STR("01234567.x.y.DLL_pad"), 0, FALSE, 0, 0,          8, MAXULONG, "CS NextLut Rejects Uppercase .DLL In SWAR Loop" }, \
            { STR("01234567.x.y.dll"),     0, FALSE, 1, (1UL << 1), 8, 1UL,      "CS NextLut Matches Exact Lowercase .dll" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kCsNextLutRules, RTL_NUMBER_OF(kCsNextLutRules), kCsNextLutCases, RTL_NUMBER_OF(kCsNextLutCases), FALSE, "16-Byte Next-Char LUT Skipping (CS)")); \
        static const PATTERN_RULE<CharType> kCsSwarFiltRules[] = { \
            { STR("*alpha*"), 0, 0 }, { STR("*beta*"), 0, 1 }, { STR("*gamma*"), 0, 2 }, { STR("*delta*"), 0, 3 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kCsSwarFiltCases[] = { \
            { STR("0123456789abcdef_GAMMA_tail"), 0, FALSE, 0, 0,          8, MAXULONG, "CS SwarFilter Rejects Uppercase GAMMA" }, \
            { STR("0123456789abcdef_gamma_tail"), 0, FALSE, 1, (1UL << 2), 8, 2UL,      "CS SwarFilter Matches Exact gamma" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kCsSwarFiltRules, RTL_NUMBER_OF(kCsSwarFiltRules), kCsSwarFiltCases, RTL_NUMBER_OF(kCsSwarFiltCases), FALSE, "3+ Leading-* Parallel SWAR Filter (CS)")); \
        static const PATTERN_RULE<CharType> kCsPrefilterRules[] = { \
            { STR("?Windows\\System32\\*.dll"), 1, 0 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kCsPrefilterCases[] = { \
            { STR("Xwindows\\System32\\a.dll"), 0, FALSE, 0, 0,          8, MAXULONG, "CS 128-Bit Prefilter Rejects Lowercase 'w'" }, \
            { STR("XWindows\\SYSTEM32\\a.dll"), 0, FALSE, 0, 0,          8, MAXULONG, "CS Shared Root Prefix Rejects Uppercase SYSTEM32" }, \
            { STR("XWindows\\System32\\a.DLL"), 0, FALSE, 0, 0,          8, MAXULONG, "CS Tail Rejects Uppercase .DLL" }, \
            { STR("XWindows\\System32\\a.dll"), 0, FALSE, 1, (1UL << 0), 8, 0UL,      "CS Leading-? Prefilter + Root Prefix Match" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kCsPrefilterRules, 1, kCsPrefilterCases, RTL_NUMBER_OF(kCsPrefilterCases), FALSE, "Leading-? 128-Bit Prefilter & Root Prefix (CS)")); \
        static const PATTERN_RULE<CharType> kCsRadixRules[] = { \
            { STR("foobarbaz123456"), 0, 0 }, { STR("fooxxxxxxxxxxxx"), 0, 1 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kCsRadixCases[] = { \
            { STR("foobARBAZ123456"), 0, FALSE, 0, 0,          8, MAXULONG, "CS Radix Rejects Case Inside SWAR Quad" }, \
            { STR("foobarbaZ123456"), 0, FALSE, 0, 0,          8, MAXULONG, "CS Radix Rejects Case Inside SWAR Tail" }, \
            { STR("FOOBARBAZ123456"), 0, FALSE, 0, 0,          8, MAXULONG, "CS Radix Rejects Case At Trie Root" }, \
            { STR("foobarbaz123456"), 0, FALSE, 1, (1UL << 0), 8, 0UL,      "CS Radix Exact Match" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kCsRadixRules, 2, kCsRadixCases, RTL_NUMBER_OF(kCsRadixCases), FALSE, "Deterministic Radix Chain (CS)")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kMixedScopeRules[] = { \
            { STR("a*b"), 0, 0 }, { STR("a*b"), 1, 1 }, \
            { STR("c?d"), 0, 2 }, { STR("c?d"), 1, 3 }, \
            { STR("p*"),  1, 4 }, { STR("p_0123456789\\abcdefghijkl_end"), 0, 5 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kMixedScopeCases[] = { \
            { STR("axxb"),                           0, FALSE, 2, (1UL << 0) | (1UL << 1), 8, MAXULONG, "Mixed Scope a*b Matches Both" }, \
            { STR("ax\\xb"),                         0, FALSE, 1, (1UL << 0),              8, 0UL,      "Mixed Scope a*b Slash Allows Default Only" }, \
            { STR("cxd"),                            0, FALSE, 2, (1UL << 2) | (1UL << 3), 8, MAXULONG, "Mixed Scope c?d Matches Both" }, \
            { STR("c\\d"),                           0, FALSE, 1, (1UL << 2),              8, 2UL,      "Mixed Scope c?d Slash Allows Default Only" }, \
            { STR("p_0123456789\\abcdefghijkl_end"), 0, FALSE, 1, (1UL << 5),              8, 5UL,      "Post-Separator Checkpoint Restart Matches Literal Chain Only" }, \
            { STR("p_0123456789\\abcdefghijkl_enX"), 0, FALSE, 0, 0,                       8, MAXULONG, "Post-Separator Checkpoint Restart Rejects Tail Mismatch" }, \
            { STR("p_0123456789"),                   0, FALSE, 1, (1UL << 4),              8, 4UL,      "PathSeg p* Matches Clean Segment" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kMixedScopeRules, RTL_NUMBER_OF(kMixedScopeRules), kMixedScopeCases, RTL_NUMBER_OF(kMixedScopeCases), TRUE, "Mixed Scope Trie Separation & Post-Slash Restart")); \
        static const PATTERN_RULE<CharType> kMultiDepthSegRules[] = { \
            { STR("?x"), 1, 0 }, { STR("???foo"), 1, 1 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kMultiDepthSegCases[] = { \
            { STR("abcfoo"),  0, FALSE, 1, (1UL << 1), 8, 1UL,      "Multi-Depth PathSeg Clean Match" }, \
            { STR("a\\cfoo"), 0, FALSE, 0, 0,          8, MAXULONG, "Multi-Depth PathSeg Slash At Index 1" }, \
            { STR("ab\\foo"), 0, FALSE, 0, 0,          8, MAXULONG, "Multi-Depth PathSeg Slash At Index 2" }, \
            { STR("\\x"),     0, FALSE, 0, 0,          8, MAXULONG, "Multi-Depth PathSeg Slash At Index 0" }, \
            { STR("ax"),      0, FALSE, 1, (1UL << 0), 8, 0UL,      "Multi-Depth PathSeg Depth-1 Match" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kMultiDepthSegRules, 2, kMultiDepthSegCases, RTL_NUMBER_OF(kMultiDepthSegCases), TRUE, "Multi-Depth Leading-? PathSegment Offset > 0")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kLeadEscPartRules[] = { \
            { STR("|*foo"), 0, 0 }, { STR("|?foo"), 0, 1 }, { STR("||*bar"), 0, 2 }, \
            { STR("*baz"),  0, 3 }, { STR("exact_0123456789"), 0, 4 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kLeadEscPartCases[] = { \
            { STR("*FOO"),             0, FALSE, 1, (1UL << 0), 8, 0UL,      "Escaped Leading |*foo Match" }, \
            { STR("x*foo"),            0, FALSE, 0, 0,          8, MAXULONG, "Escaped Leading |*foo Anchored Reject" }, \
            { STR("foo"),              0, FALSE, 0, 0,          8, MAXULONG, "Escaped Leading |*foo Missing *" }, \
            { STR("?FOO"),             0, FALSE, 1, (1UL << 1), 8, 1UL,      "Escaped Leading |?foo Match" }, \
            { STR("afoo"),             0, FALSE, 0, 0,          8, MAXULONG, "Escaped Leading |?foo Not Stripped As ?" }, \
            { STR("|bar"),             0, FALSE, 1, (1UL << 2), 8, 2UL,      "Escaped Leading ||*bar Empty *" }, \
            { STR("|xyzBAR"),          0, FALSE, 1, (1UL << 2), 8, 2UL,      "Escaped Leading ||*bar Wildcard *" }, \
            { STR("x|bar"),            0, FALSE, 0, 0,          8, MAXULONG, "Escaped Leading ||*bar Anchored Reject" }, \
            { STR("bar"),              0, FALSE, 0, 0,          8, MAXULONG, "Escaped Leading ||*bar Missing |" }, \
            { STR("xxxBAZ"),           0, FALSE, 1, (1UL << 3), 8, 3UL,      "Partitioned *baz Match" }, \
            { STR("EXACT_0123456789"), 0, FALSE, 1, (1UL << 4), 8, 4UL,      "Anchored Exact Match" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kLeadEscPartRules, RTL_NUMBER_OF(kLeadEscPartRules), kLeadEscPartCases, RTL_NUMBER_OF(kLeadEscPartCases), TRUE, "Leading Escaped Wildcards Under Partitioning")); \
        static const PATTERN_RULE<CharType> kOverlapEscRules[] = { \
            { STR("a*b"), 0, 0 }, { STR("a|*b"), 0, 1 }, { STR("a?b"), 0, 2 }, { STR("a|?b"), 0, 3 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kOverlapEscCases[] = { \
            { STR("a*b"),  0, FALSE, 3, (1UL << 0) | (1UL << 1) | (1UL << 2), 8, MAXULONG, "Overlap Escaped a*b" }, \
            { STR("a?b"),  0, FALSE, 3, (1UL << 0) | (1UL << 2) | (1UL << 3), 8, MAXULONG, "Overlap Escaped a?b" }, \
            { STR("axb"),  0, FALSE, 2, (1UL << 0) | (1UL << 2),              8, MAXULONG, "Overlap Escaped axb" }, \
            { STR("axxb"), 0, FALSE, 1, (1UL << 0),                           8, 0UL,      "Overlap Escaped axxb" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kOverlapEscRules, 4, kOverlapEscCases, 4, TRUE, "Overlapping Escaped vs Unescaped Trie Separation")); \
        static const PATTERN_RULE<CharType> kEscPathSegRules[] = { \
            { STR("dir\\|*_*"), 1, 0 }, { STR("a|?b?c"), 1, 1 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kEscPathSegCases[] = { \
            { STR("dir\\*_file.txt"),      0, FALSE, 1, (1UL << 0), 8, 0UL,      "Escaped * + PathSeg Match" }, \
            { STR("dir\\x_file.txt"),      0, FALSE, 0, 0,          8, MAXULONG, "Escaped * Requires Literal *" }, \
            { STR("dir\\*_sub\\file.txt"), 0, FALSE, 0, 0,          8, MAXULONG, "Escaped * + PathSeg Trailing * Blocks Slash" }, \
            { STR("a?bxc"),                0, FALSE, 1, (1UL << 1), 8, 1UL,      "Escaped ? + PathSeg Match" }, \
            { STR("a?b\\c"),               0, FALSE, 0, 0,          8, MAXULONG, "Escaped ? + PathSeg Live ? Blocks Slash" }, \
            { STR("axbxc"),                0, FALSE, 0, 0,          8, MAXULONG, "Escaped ? Requires Literal ?" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kEscPathSegRules, 2, kEscPathSegCases, RTL_NUMBER_OF(kEscPathSegCases), TRUE, "Escaped Wildcards + SCOPE_PATH_SEGMENT")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kEmptyRadixRules[] = { \
            { STR(""), 0, 0 }, { STR("a_radix_0123456789_end"), 0, 1 }, { STR("b_radix_0123456789_end"), 0, 2 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kEmptyRadixCases[] = { \
            { STR(""),                         0, FALSE, 1, (1UL << 0), 8, 0UL,      "Empty Pattern Coexists With Radix" }, \
            { STR("A_RADIX_0123456789_END"),   0, FALSE, 1, (1UL << 1), 8, 1UL,      "Radix Match With Empty Sibling" }, \
            { STR("a"),                        0, FALSE, 0, 0,          8, MAXULONG, "Radix Truncated At Length 1" }, \
            { STR("a_radix_01234567"),         0, FALSE, 0, 0,          8, MAXULONG, "Radix Truncated Mid-Chain" }, \
            { STR("a_radix_0123456789_end_x"), 0, FALSE, 0, 0,          8, MAXULONG, "Radix Extra Trailing Char" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kEmptyRadixRules, 3, kEmptyRadixCases, RTL_NUMBER_OF(kEmptyRadixCases), TRUE, "Empty Pattern + Radix Truncated Inputs")); \
        static const PATTERN_RULE<CharType> kNestedRadixRules[] = { \
            { STR("a_segment_01234567"),                  0, 0 }, \
            { STR("a_segment_01234567X_tail_0123456789"), 0, 1 }, \
            { STR("a_segment_01234567Y_tail_0123456789"), 0, 2 }, \
            { STR("b_star_prefix_0123456789*"),           0, 3 }, \
            { STR("c_star_prefix_0123456789*"),           0, 4 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kNestedRadixCases[] = { \
            { STR("a_segment_01234567"),                      0, FALSE, 1, (1UL << 0), 8, 0UL,      "Nested Radix Outer Exact Match" }, \
            { STR("a_segment_01234567X_tail_0123456789"),     0, FALSE, 1, (1UL << 1), 8, 1UL,      "Nested Radix Inner X Match" }, \
            { STR("a_segment_01234567Y_tail_0123456789"),     0, FALSE, 1, (1UL << 2), 8, 2UL,      "Nested Radix Inner Y Match" }, \
            { STR("a_segment_01234567x"),                     0, FALSE, 0, 0,          8, MAXULONG, "Nested Radix Truncated After Branch Char" }, \
            { STR("a_segment_01234567z"),                     0, FALSE, 0, 0,          8, MAXULONG, "Nested Radix Unmatched Branch Char" }, \
            { STR("b_star_prefix_0123456789"),                0, FALSE, 1, (1UL << 3), 8, 3UL,      "Radix + Trailing * Exact Boundary" }, \
            { STR("b_star_prefix_0123456789_trailing_data"),  0, FALSE, 1, (1UL << 3), 8, 3UL,      "Radix + Trailing * Perm-Accept Early Exit" }, \
            { STR("b_star_prefix_012345678"),                 0, FALSE, 0, 0,          8, MAXULONG, "Radix + Trailing * 1-Char Short Miss" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kNestedRadixRules, RTL_NUMBER_OF(kNestedRadixRules), kNestedRadixCases, RTL_NUMBER_OF(kNestedRadixCases), TRUE, "Nested Radix Chains + Trailing-*")); \
        static const PATTERN_RULE<CharType> kMidSoleAnyRadixRules[] = { \
            { STR("a?radix_chain_0123456789_end"), 0, 0 }, { STR("b?other_chain_0123456789_end"), 0, 1 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kMidSoleAnyRadixCases[] = { \
            { STR("a9RADIX_CHAIN_0123456789_END"), 0, FALSE, 1, (1UL << 0), 8, 0UL,      "Mid-Trie Sole-? Radix Match" }, \
            { STR("aRADIX_CHAIN_0123456789_END"),  0, FALSE, 0, 0,          8, MAXULONG, "Mid-Trie Sole-? Radix Missing Char" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kMidSoleAnyRadixRules, 2, kMidSoleAnyRadixCases, 2, TRUE, "Mid-Trie Sole-? Radix (No Root Prefix)")); \
    } \
    { \
        static const PATTERN_RULE<CharType> kExact8DepthRules[] = { \
            { STR("?tag_1"), 0, 0 }, { STR("??tag_2"), 0, 1 }, { STR("???tag_3"), 0, 2 }, { STR("????tag_4"), 0, 3 }, \
            { STR("?????tag_5"), 0, 4 }, { STR("??????tag_6"), 0, 5 }, { STR("???????tag_7"), 0, 6 }, { STR("????????tag_8"), 0, 7 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kExact8DepthCases[] = { \
            { STR("xtag_1"),         0, FALSE, 1, (1UL << 0), 8, 0UL,      "Exact 8-Depth Cap Depth 1" }, \
            { STR("xxxxxxxxTAG_8"),  0, FALSE, 1, (1UL << 7), 8, 7UL,      "Exact 8-Depth Cap Depth 8" }, \
            { STR("xxxxxxxtag_8"),   0, FALSE, 0, 0,          8, MAXULONG, "Exact 8-Depth Cap Length Mismatch" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kExact8DepthRules, RTL_NUMBER_OF(kExact8DepthRules), kExact8DepthCases, RTL_NUMBER_OF(kExact8DepthCases), TRUE, "Leading-? Stripping At Exact Cap (8 Depths)")); \
        static const PATTERN_RULE<CharType> kPostStripPrefixRules[] = { \
            { STR("?abcdefghij_1"), 0, 0 }, { STR("??abcdefghij_2"), 0, 1 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kPostStripPrefixCases[] = { \
            { STR("Xabcdefghij_1"),  0, FALSE, 1, (1UL << 0), 8, 0UL,      "Post-Strip Shared Root Prefix Depth 1" }, \
            { STR("XYabcdefghij_2"), 0, FALSE, 1, (1UL << 1), 8, 1UL,      "Post-Strip Shared Root Prefix Depth 2" }, \
            { STR("abcdefghij_1"),   0, FALSE, 0, 0,          8, MAXULONG, "Post-Strip Shared Root Prefix Offset 0 Reject" }, \
            { STR("Xabcdefghij_2"),  0, FALSE, 0, 0,          8, MAXULONG, "Post-Strip pMatchStartReqs Cross-Start Reject" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kPostStripPrefixRules, 2, kPostStripPrefixCases, RTL_NUMBER_OF(kPostStripPrefixCases), TRUE, "Post-Strip Shared Root Literal Prefix")); \
        static const PATTERN_RULE<CharType> kTripleMixedRules[] = { \
            { STR(""), 0, 0 }, { STR("abc"), 0, 1 }, { STR("?bc"), 0, 2 }, \
            { STR("??c"), 0, 3 }, { STR("*c"), 0, 4 }, { STR("?perm_star_*"), 0, 5 } \
        }; \
        static const MATCH_EXPECTATION<CharType> kTripleMixedCases[] = { \
            { STR(""),                0, FALSE, 1, (1UL << 0),                                       8, 0UL,      "Triple-Mixed Empty Match" }, \
            { STR("abc"),             0, FALSE, 4, (1UL << 1) | (1UL << 2) | (1UL << 3) | (1UL << 4), 8, MAXULONG, "Triple-Mixed All 4 Match" }, \
            { STR("abc"),             0, FALSE, 4, (1UL << 1) | (1UL << 2) | (1UL << 3) | (1UL << 4), 2, MAXULONG, "Triple-Mixed Truncated MatchAll Cap=2" }, \
            { STR("perm_star_tail"),  0, FALSE, 0, 0,                                                8, MAXULONG, "Triple-Mixed Perm-Accept Cross-Start Isolation" }, \
            { STR("Xperm_star_tail"), 0, FALSE, 1, (1UL << 5),                                       8, 5UL,      "Triple-Mixed Depth-1 Perm-Accept Match" } \
        }; \
        CheckTest(RunRuleSetCorrectnessTest<CharType>(kTripleMixedRules, RTL_NUMBER_OF(kTripleMixedRules), kTripleMixedCases, RTL_NUMBER_OF(kTripleMixedCases), TRUE, "Triple-Mixed Partitioning + Stripping + Truncation")); \
    } \
    CheckTest(RunPathSegmentLongSwarGuardsTest<CharType>()); \
    CheckTest(RunEscapeLongSwarDecoyTest<CharType>()); \
    CheckTest(RunDynamicStarCacheExtendedTest<CharType>()); \
    CheckTest(RunRadixOverflowTargetsTest<CharType>()); \
    CheckTest(RunLeadingAnyCap63And64Test<CharType>()); \
    CheckTest(RunExactTierBoundaryParityTest<CharType>()); \
    CheckTest(RunSwarLengthsAndRedosTest<CharType>()); \
    CheckTest(RunApiContractAndBoundariesTest<CharType>()); \
    CheckTest(RunPathBMultiThreadStressTest<CharType>()); \
    CheckTest(RunDifferentialFuzzOracleTest<CharType>()); \
    CheckTest(RunUnalignedBufferOffsetTest<CharType>()); \
    CheckTest(RunDispatchLevelContractTest<CharType>());

// -------------------------------------------------------------------------------------
// Master macro preventing code duplication for exhaustive correctness validation
// -------------------------------------------------------------------------------------
#define EXECUTE_CORRECTNESS_SUITE(CharType, STR) \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("file.txt"), STR("file.txt"), 0, TRUE, TRUE, "Exact Literal Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("file.txt"), STR("*.txt"), 0, TRUE, TRUE, "Wildcard Prefix Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("prefix_file.txt"), STR("prefix*"), 0, TRUE, TRUE, "Wildcard Suffix Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("my_cool_file.txt"), STR("*cool*"), 0, TRUE, TRUE, "Wildcard Middle Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a"), STR("?"), 0, TRUE, TRUE, "Single Any (?) Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("ab"), STR("?"), 0, FALSE, TRUE, "Single Any (?) Mismatch on Length")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abc"), STR("a?c"), 0, TRUE, TRUE, "Single Any (?) Middle")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("Upper.TXT"), STR("upper.txt"), 0, TRUE, TRUE, "Case Insensitivity Check (Match)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("C:\\Temp\\Sub\\file.txt"), STR("C:\\*\\file.txt"), 0, TRUE, TRUE, "Wildcard Default Scope (Allows Slash)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("C:\\Temp\\Sub\\file.txt"), STR("C:\\*\\file.txt"), 1, FALSE, TRUE, "Wildcard Slash Scope (Blocks Slash)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("Upper.TXT"), STR("upper.txt"), 0, FALSE, FALSE, "Case Sensitivity Check (Mismatch)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("ExactCase.TXT"), STR("ExactCase.TXT"), 0, TRUE, FALSE, "Case Sensitivity Check (Exact Match)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("ExactStringTestMatch"), STR("ExactStringTestMatch"), 0, TRUE, TRUE, "Exact String Check (Match)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("ExactStringTestMatch"), STR("ExactStringMismatch"), 0, FALSE, TRUE, "Exact String Check (Mismatch)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a_z_test"), STR("A_Z_TEST"), 0, TRUE, TRUE, "SWAR Boundary Transformation ('a' and 'z')")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("`a{z`a{z"), STR("`A{Z`A{Z"), 0, TRUE, TRUE, "SWAR Adjacent Exclusion ('`' and '{')")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abcdefgh"), STR("ABCDEFGH"), 0, TRUE, TRUE, "SWAR Full Block Transformation")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("!@#$[]{}"), STR("!@#$[]{}"), 0, TRUE, TRUE, "SWAR Full Block Exclusion")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR(""), STR(""), 0, TRUE, TRUE, "Zero-Length Exact Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR(""), STR("*"), 0, TRUE, TRUE, "Zero-Length Wildcard Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a"), STR(""), 0, FALSE, TRUE, "Zero-Length Pattern Mismatch")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a"), STR("a*"), 0, TRUE, TRUE, "Suffix Wildcard on Single Char")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abcdef"), STR("a*f"), 0, TRUE, TRUE, "Boundary Wildcard Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abcdef"), STR("a*z"), 0, FALSE, TRUE, "Boundary Wildcard Mismatch")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abc"), STR("????"), 0, FALSE, TRUE, "Too Many Wildcards (?)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abc"), STR("??"), 0, FALSE, TRUE, "Too Few Wildcards (?)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a1b2c3d4"), STR("a?b?c?d?"), 0, TRUE, TRUE, "Alternating Wildcards (?)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("hello"), STR("**hello**"), 0, TRUE, TRUE, "Redundant Asterisks (*)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("hello"), STR("*h*e*l*l*o*"), 0, TRUE, TRUE, "Scattered Asterisks (*)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("C:\\Temp\\Sub\\test.txt"), STR("C:\\*\\*.txt"), 1, FALSE, TRUE, "Strict Path Wildcard Multiple Slashes (Slash Scope)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("C:\\Temp\\Sub\\test.txt"), STR("C:\\*\\*.txt"), 0, TRUE, TRUE, "Path Wildcard Multiple Slashes (Default Scope)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a*b"), STR("a|*b"), 0, TRUE, TRUE, "Escape Character (Escaped *)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a?b"), STR("a|?b"), 0, TRUE, TRUE, "Escape Character (Escaped ?)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a|b"), STR("a||b"), 0, TRUE, TRUE, "Escape Character (Escaped |)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a*b"), STR("a|?b"), 0, FALSE, TRUE, "Escape Character (Mismatch on Escaped)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abc"), STR("a|*c"), 0, FALSE, TRUE, "Escape Character (Literal mismatch against wildcard)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abc|"), STR("abc|"), 0, TRUE, TRUE, "Escape Character (Dangling Escape)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a|x"), STR("a|x"), 0, TRUE, TRUE, "Escape Character (Unrecognized Escape acts as literal)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a|*b"), STR("a|||*b"), 0, TRUE, TRUE, "Escape Character (Consecutive Interleaved Escapes)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("A*B"), STR("a|*b"), 0, TRUE, TRUE, "Escape Character (Case-Insensitive Escaped Wildcard)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("axb"), STR("a*?b"), 0, TRUE, TRUE, "Mixed Wildcards (*?) Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("ab"), STR("a*?b"), 0, FALSE, TRUE, "Mixed Wildcards (*?) Length Mismatch")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("axyzb"), STR("a?*b"), 0, TRUE, TRUE, "Mixed Wildcards (?*) Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR(""), STR("?"), 0, FALSE, TRUE, "Single Any (?) against Empty String")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a\\b"), STR("a?b"), 1, FALSE, TRUE, "Scope Slash blocks Single Any (?)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("short"), STR("muchlongerpattern"), 0, FALSE, TRUE, "Length Bounds Fast-Fail")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("123456789"), STR("123456789"), 0, TRUE, FALSE, "SWAR Unaligned Tail Check (Match)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("123456789"), STR("123456780"), 0, FALSE, FALSE, "SWAR Unaligned Tail Check (Mismatch)")); \
    CheckTest(RunEmptyEngineTest<CharType>(STR("FastExitCheck"), TRUE)); \
    CheckTest(RunClearLifecycleTest<CharType>(STR("flush.txt"), STR("flush.txt"), TRUE)); \
    CheckTest(RunMultiPatternCorrectnessTest<CharType>(STR("*.txt"), STR("file.txt"), STR("file.txt"), TRUE)); \
    CheckTest(RunMatchAllSeveralPatternsTest<CharType>(STR("*.txt"), STR("test.*"), STR("*.log"), STR("te*xt"), STR("test.txt"), TRUE)); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a_z_test"), STR("A_Z_TEST"), 0, FALSE, FALSE, "SWAR CS Boundary ('a' and 'z')")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("`a{z`a{z"), STR("`A{Z`A{Z"), 0, FALSE, FALSE, "SWAR CS Adjacent Exclusion ('`' and '{')")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abcdefgh"), STR("ABCDEFGH"), 0, FALSE, FALSE, "SWAR CS Full Block Mismatch")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("A*B"), STR("a|*b"), 0, FALSE, FALSE, "Escape Character CS Mismatch")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a*b"), STR("a|*b"), 0, TRUE, FALSE, "Escape Character CS Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("C:\\Temp\\file.txt"), STR("C:\\*\\file.txt"), 1, TRUE, TRUE, "PathSegment Single Segment Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("C:\\\\file.txt"), STR("C:\\*\\file.txt"), 1, TRUE, TRUE, "PathSegment Empty Segment Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("C:\\Temp\\test.txt"), STR("C:\\*\\*.txt"), 1, TRUE, TRUE, "PathSegment Single Segment With Ext Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("axb"), STR("a?b"), 1, TRUE, TRUE, "PathSegment Single Any (?) Non-Separator Match")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a/b"), STR("a?b"), 1, TRUE, TRUE, "PathSegment Forward Slash Allowed By ?")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a/b"), STR("a*b"), 1, TRUE, TRUE, "PathSegment Forward Slash Allowed By *")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a|b"), STR("a||*b"), 0, TRUE, TRUE, "Escape Grammar (a||*b Empty *)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a|xyzb"), STR("a||*b"), 0, TRUE, TRUE, "Escape Grammar (a||*b Multi *)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a*b"), STR("a||*b"), 0, FALSE, TRUE, "Escape Grammar (a||*b Missing |)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a|xb"), STR("a||?b"), 0, TRUE, TRUE, "Escape Grammar (a||?b Match)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("a|b"), STR("a||?b"), 0, FALSE, TRUE, "Escape Grammar (a||?b Missing Char)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("|"), STR("|"), 0, TRUE, TRUE, "Escape Grammar (Single Dangling | Match)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR(""), STR("|"), 0, FALSE, TRUE, "Escape Grammar (Single Dangling | Empty Miss)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("||"), STR("|||"), 0, TRUE, TRUE, "Escape Grammar (Triple ||| -> ||)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("||"), STR("||||"), 0, TRUE, TRUE, "Escape Grammar (Quad |||| -> ||)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("|||"), STR("||||"), 0, FALSE, TRUE, "Escape Grammar (Quad |||| Rejects |||)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abc*"), STR("*|*"), 0, TRUE, TRUE, "Escape Grammar (*|* Live + Escaped * Match)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abc"), STR("*|*"), 0, FALSE, TRUE, "Escape Grammar (*|* Must Not Collapse)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("*abc"), STR("|**"), 0, TRUE, TRUE, "Escape Grammar (|** Escaped + Live * Match)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abc"), STR("|**"), 0, FALSE, TRUE, "Escape Grammar (|** Requires Leading Literal *)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("**"), STR("|*|*"), 0, TRUE, TRUE, "Escape Grammar (|*|* Literal ** Match)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("*"), STR("|*|*"), 0, FALSE, TRUE, "Escape Grammar (|*|* Rejects Single *)")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abc"), STR("abc*abc"), 0, FALSE, TRUE, "Prefix/Tail Overlap Rejects Short abc")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abcabc"), STR("abc*abc"), 0, TRUE, TRUE, "Prefix/Tail Overlap Matches abcabc")); \
    CheckTest(RunSingleCorrectnessTest<CharType>(STR("abc_middle_abc"), STR("abc*abc"), 0, TRUE, TRUE, "Prefix/Tail Overlap Matches Middle Gap")); \
    EXECUTE_OPTIMIZATION_CORRECTNESS_SUITE(CharType, STR);

// -------------------------------------------------------------------------------------
// Validates truth table against multiple wildcard constraints for both types.
// -------------------------------------------------------------------------------------
VOID RunAllCorrectnessTests()
{
    PAGED_CODE();

    ULONG ulPassed = 0;
    ULONG ulFailed = 0;

    auto CheckTest = [&](BOOLEAN bResult)
    {
        if (bResult) [[likely]]
        {
            ulPassed++;
        }
        else
        {
            ulFailed++;
        }
    };

    LOG_INFO("\n[NFA_TEST] --- Correctness Tests [WCHAR] ---\n");
    EXECUTE_CORRECTNESS_SUITE(WCHAR, WIDEN_STRING);
    CheckTest(RunWcharNonAsciiPrefilterTest());
    CheckTest(RunWcharExtendedCorrectnessTest());

    LOG_INFO("\n[NFA_TEST] --- Correctness Tests [CHAR] ---\n");
    EXECUTE_CORRECTNESS_SUITE(CHAR, NARROW_STRING);
    CheckTest(RunCharHighBitCorrectnessTest());

    if (ulFailed == 0) [[likely]]
    {
        LOG_INFO("\n[NFA_TEST] [+] ALL TESTS SUCCEEDED (%u passed)\n", ulPassed);
    }
    else
    {
        LOG_ERR("\n[NFA_TEST] [!] SOME TESTS FAILED (%u passed, %u failed)\n", ulPassed, ulFailed);
    }
}

// -------------------------------------------------------------------------------------
// Data packet fed into templated threaded performance workers.
// -------------------------------------------------------------------------------------
template <typename TChar>
struct PerfWorkerCtx
{
    KmWildcardNfa<PatternContext, TChar>* pNfa;             // Pointer to the active NFA instance
    const TChar*                          pText;            // Pointer to the target text buffer to search
    size_t                                cchTextLen;       // Length of the text buffer in characters
    volatile LONG64                       llTotalOpsPerSec; // Pre-aggregated rate of operations across all threads
    LARGE_INTEGER                         liFreq;           // High-resolution clock frequency provided by orchestrator
    volatile LONG                         lStartFlag;       // Flag indicating the worker has formally started
    BOOLEAN                               bUseMatchFirst;   // Toggles between MatchFirst and MatchAll modes
    BOOLEAN                               bExpectMatch;     // Indicates whether a match is logically expected
    volatile LONG                         lTestFailed;      // Flag set if a correctness logic violation occurs
    volatile LONG                         lActualResult;    // Captures the erroneous boolean result on failure
};

// -------------------------------------------------------------------------------------
// Iteratively runs search operations in a tight loop to calculate throughput.
// Branches loop internally to prevent branch prediction overhead during measurement.
// Terminates loop and safely notifies orchestrator if an unexpected match logic failure occurs.
// Applies thread affinity directly to the kernel thread scope if executing natively.
// -------------------------------------------------------------------------------------
template <typename TChar>
VOID PerfWorkerT(_Inout_ TEST_WORKER_CONTEXT* __restrict pCtx)
{
    PAGED_CODE();

    if (pCtx->bSetAffinity)
    {
        GROUP_AFFINITY affinity = { 0 };
        affinity.Group = pCtx->AffinityGroup;
        affinity.Mask  = pCtx->AffinityMask;
        KeSetSystemGroupAffinityThread(&affinity, NULL);
    }

    PerfWorkerCtx<TChar>* pWorkerCtx = static_cast<PerfWorkerCtx<TChar>*>(pCtx->pUserContext);
    KeWaitForSingleObject(pCtx->pStartEvent, Executive, KernelMode, FALSE, NULL);

    UINT64  localOps = 0;
    BOOLEAN bAborted = FALSE;

    // Spin with Acquire semantics so ARM64 observes all prior context writes before starting
    while (ReadAcquire(&pWorkerCtx->lStartFlag) == 0)
    {
        if (ReadNoFence(&g_lAbortTests) != 0) [[unlikely]]
        {
            bAborted = TRUE;
            break;
        }

        YieldProcessor(); // Mitigates thread start skew during metrics capture
    }

    if (!bAborted) [[likely]]
    {
        // 1. Capture exact start time immediately before the work loop
        LARGE_INTEGER liStart = KeQueryPerformanceCounter(NULL);

        if (pWorkerCtx->bUseMatchFirst)
        {
            PatternContext Result;

            // Use ReadNoFence inside the hot loop to avoid atomic RMW pipeline stalls on ARM64/x64
            while (ReadNoFence(pCtx->plStopFlag) == 0 &&
                   ReadNoFence(&g_lAbortTests) == 0) [[likely]]
            {
                BOOLEAN bRet = pWorkerCtx->pNfa->MatchFirst(pWorkerCtx->pText, pWorkerCtx->cchTextLen, &Result);

                // Assert throughput correctness - instantly abort thread and flag for shutdown on logic failure
                if (bRet != pWorkerCtx->bExpectMatch) [[unlikely]]
                {
                    WriteNoFence(&pWorkerCtx->lActualResult, bRet ? 1 : 0);
                    WriteRelease(&pWorkerCtx->lTestFailed, 1);
                    break;
                }

                localOps++;
                KmReadWriteBarrier();
            }
        }
        else
        {
            PatternContext Results[10];
            ULONG          ulMatched;

            // Use ReadNoFence inside the hot loop to avoid atomic RMW pipeline stalls on ARM64/x64
            while (ReadNoFence(pCtx->plStopFlag) == 0 &&
                   ReadNoFence(&g_lAbortTests) == 0) [[likely]]
            {
                BOOLEAN bRet = pWorkerCtx->pNfa->MatchAll(pWorkerCtx->pText, pWorkerCtx->cchTextLen, Results, 10, &ulMatched);

                // Assert throughput correctness - instantly abort thread and flag for shutdown on logic failure
                if (bRet != pWorkerCtx->bExpectMatch) [[unlikely]]
                {
                    WriteNoFence(&pWorkerCtx->lActualResult, bRet ? 1 : 0);
                    WriteRelease(&pWorkerCtx->lTestFailed, 1);
                    break;
                }

                localOps++;
                KmReadWriteBarrier();
            }
        }

        // 2. Capture exact end time immediately after the stop flag is detected
        LARGE_INTEGER liEnd = KeQueryPerformanceCounter(NULL);

        // 3. Calculate this thread's exact ops/sec, completely excluding OS teardown overhead
        if (liEnd.QuadPart > liStart.QuadPart && localOps > 0 && pWorkerCtx->liFreq.QuadPart > 0)
        {
            UINT64 localTicks     = static_cast<UINT64>(liEnd.QuadPart - liStart.QuadPart);
            UINT64 freq           = static_cast<UINT64>(pWorkerCtx->liFreq.QuadPart);
            UINT64 localOpsPerSec = (localOps / localTicks) * freq +
                                    (((localOps % localTicks) * freq) + (localTicks / 2)) / localTicks;

            InterlockedExchangeAdd64(&pWorkerCtx->llTotalOpsPerSec, static_cast<LONG64>(localOpsPerSec));
        }
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

// -------------------------------------------------------------------------------------
// Shared Benchmark Runner: ExecutePerformanceBenchmark
// Prints tier metadata, executes MatchAll and MatchFirst workers against a compiled NFA,
// validates correctness, and reports throughput and latency metrics.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN ExecutePerformanceBenchmark(_In_ KmWildcardNfa<PatternContext, TChar>& Nfa,
                                    _In_ const TChar* __restrict               pText,
                                    _In_ size_t                                cchTextLen,
                                    _In_ ULONG                                 ulPatternCount,
                                    _In_ BOOLEAN                               bExpectMatch,
                                    _In_ const char*                           pszTestName,
                                    _In_ const char*                           pszDescription,
                                    _In_ const char*                           pszPatternType,
                                    _In_ const char*                           pszCharType,
                                    _In_ BOOLEAN                               bMatchFirstEarlyExits = FALSE,
                                    _In_ ULONG                                 ulThreadCount         = 1)
{
    PAGED_CODE();

    LOG_INFO("\n[NFA_TEST] --- Perf Test [%s]: %s [%u Patterns | Text: %u Chars ---\n",
             pszCharType, pszTestName, ulPatternCount, static_cast<ULONG>(cchTextLen));
    LOG_INFO("[NFA_TEST]      %s\n", pszDescription);
    LOG_INFO("[NFA_TEST]      Pattern Type: %s\n", pszPatternType);
    LOG_INFO("[NFA_TEST]      ------------------------------------------------------------------------------------\n");
    LOG_INFO("[NFA_TEST]      %-18s | %-15s | %-15s | %-15s\n", "Engine Mode", "Throughput", "Ops/sec", "Latency/Op");
    LOG_INFO("[NFA_TEST]      ------------------------------------------------------------------------------------\n");

    LARGE_INTEGER liFreq;
    KeQueryPerformanceCounter(&liFreq);

    auto RunMode = [&](BOOLEAN bMatchFirst, const char* label) -> BOOLEAN
    {
        if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
        {
            return FALSE;
        }

        PerfWorkerCtx<TChar> Ctx = { 0 };
        Ctx.pNfa                 = &Nfa;
        Ctx.pText                = pText;
        Ctx.cchTextLen           = cchTextLen;
        Ctx.liFreq               = liFreq;
        Ctx.llTotalOpsPerSec     = 0;
        Ctx.bUseMatchFirst       = bMatchFirst;
        Ctx.bExpectMatch         = bExpectMatch;
        Ctx.lTestFailed          = 0;

        TEST_THREAD_MANAGER* pMgr =
            static_cast<TEST_THREAD_MANAGER*>(ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(TEST_THREAD_MANAGER), TEST_POOL__TAG));

        if (pMgr) [[likely]]
        {
            StartThreads(pMgr, ulThreadCount, PerfWorkerT<TChar>, &Ctx);

            LARGE_INTEGER liDelay;
            liDelay.QuadPart = -2000000LL;
            KeDelayExecutionThread(KernelMode, FALSE, &liDelay);

            WriteRelease(&Ctx.lStartFlag, 1);

            // Wait for threads to clean up
            StopAndWaitThreads(pMgr, 2);

            if (ReadAcquire(&Ctx.lTestFailed) != 0) [[unlikely]]
            {
                LOG_ERR("[NFA_TEST]      %-18s | [!] FAILED: Unexpected Result (Expected %d, Actual %ld)\n", label, bExpectMatch, ReadNoFence(&Ctx.lActualResult));
                WriteRelease(&g_lAbortTests, 1);

                ExFreePoolWithTag(pMgr, TEST_POOL__TAG);
                return FALSE;
            }
            else
            {
                UINT64 opsPerSec = static_cast<UINT64>(ReadAcquire64(&Ctx.llTotalOpsPerSec));

                UINT64 totalPs = opsPerSec > 0 ? ((1000000000000ULL * (pMgr->ulThreadCount > 0 ? pMgr->ulThreadCount : 1)) / opsPerSec) : 0;
                UINT64 usWhole = totalPs / 1000000;
                UINT64 usFrac  = (totalPs % 1000000) / 100;

                // Only calculate and display MB/s if the engine was forced to process the entire buffer.
                // When bMatchFirstEarlyExits is TRUE (e.g., prose test where *allocation* matches within the
                // first ~120 characters of a 100KB buffer), MatchFirst legitimately exits early, so
                // calculating MB/s using the full buffer length would artificially inflate throughput.
                if (!bMatchFirstEarlyExits || !bMatchFirst || !bExpectMatch)
                {
                    // Test design ensures the entire string is scanned before the match succeeds or fails.
                    UINT64 bytesPerOp  = static_cast<UINT64>(Ctx.cchTextLen) * sizeof(TChar);
                    UINT64 bytesPerSec = opsPerSec * bytesPerOp;
                    UINT64 mbWhole     = bytesPerSec / (1024ULL * 1024ULL);

                    if (mbWhole < 1)
                    {
                        UINT64 mbFrac = ((bytesPerSec % (1024ULL * 1024ULL)) * 100ULL) / (1024ULL * 1024ULL);
                        LOG_INFO("[NFA_TEST]      %-18s | %7llu.%02llu MB/s | %15llu | %9llu.%04llu us\n", label, mbWhole, mbFrac, opsPerSec, usWhole, usFrac);
                    }
                    else
                    {
                        LOG_INFO("[NFA_TEST]      %-18s | %10llu MB/s | %15llu | %9llu.%04llu us\n", label, mbWhole, opsPerSec, usWhole, usFrac);
                    }
                }
                else
                {
                    LOG_INFO("[NFA_TEST]      %-18s | %15s | %15llu | %9llu.%04llu us\n", label, "N/A (EarlyExit)", opsPerSec, usWhole, usFrac);
                }

                ExFreePoolWithTag(pMgr, TEST_POOL__TAG);
                return TRUE;
            }
        }

        return FALSE;
    };

    if (RunMode(FALSE, "MatchAll")) [[likely]]
    {
        return RunMode(TRUE, "MatchFirst");
    }

    return FALSE;
}

// -------------------------------------------------------------------------------------
// Test Function: RunPerformanceTier
// Orchestrates performance execution, spins up worker threads, and calculates throughput
// and latency metrics against pathological wildcard pattern workloads.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunPerformanceTier(_In_ ULONG       ulPatternCount,
                           _In_ ULONG       ulTextLenChars,
                           _In_ BOOLEAN     bExpectMatch,
                           _In_ BOOLEAN     bCaseInsensitive,
                           _In_ const char* pszTestName,
                           _In_ const char* pszDescription,
                           _In_ const char* pszPatternType,
                           _In_ const char* pszCharType)
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);

    const SIZE_T cbTextMap = static_cast<SIZE_T>(ulTextLenChars) * sizeof(TChar) + sizeof(TChar);
    TChar*       pwszText  = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, cbTextMap, TEST_POOL__TAG));

    if (!pwszText) [[unlikely]]
    {
        return FALSE;
    }

    for (ULONG i = 0; i < ulTextLenChars; i++)
    {
        if (bExpectMatch)
        {
            pwszText[i] = static_cast<TChar>('A' + (i % 26));
        }
        else
        {
            pwszText[i] = static_cast<TChar>('X'); // Forces negative matches
        }
    }

    // Inject a guaranteed match for Pattern 0 near the end of the text
    if (bExpectMatch && ulTextLenChars >= 16)
    {
        pwszText[ulTextLenChars - 4] = static_cast<TChar>('A');
        pwszText[ulTextLenChars - 3] = static_cast<TChar>('0');
        pwszText[ulTextLenChars - 2] = static_cast<TChar>('B');
    }

    pwszText[ulTextLenChars] = static_cast<TChar>('\0');

    TChar* pStrArray =
        static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, static_cast<SIZE_T>(ulPatternCount) * 64 * sizeof(TChar), TEST_POOL__TAG));

    if (!pStrArray) [[unlikely]]
    {
        ExFreePoolWithTag(pwszText, TEST_POOL__TAG);
        return FALSE;
    }

    for (ULONG i = 0; i < ulPatternCount; i++)
    {
        if constexpr (sizeof(TChar) == 1)
        {
            sprintf_s(reinterpret_cast<char*>(&pStrArray[i * 64]), 64, "*A%dB*", static_cast<int>(i));
        }
        else
        {
            swprintf_s(reinterpret_cast<wchar_t*>(&pStrArray[i * 64]), 64, L"*A%dB*", static_cast<int>(i));
        }

        PatternContext ctx = { i };

        if (!NT_SUCCESS(Nfa.AddPattern(&pStrArray[i * 64], KStringLength(&pStrArray[i * 64]), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
        {
            ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
            ExFreePoolWithTag(pwszText, TEST_POOL__TAG);
            return FALSE;
        }
    }

    if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
    {
        ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
        ExFreePoolWithTag(pwszText, TEST_POOL__TAG);
        return FALSE;
    }

    BOOLEAN bTierSuccess = ExecutePerformanceBenchmark<TChar>(Nfa,
                                                              pwszText,
                                                              ulTextLenChars,
                                                              ulPatternCount,
                                                              bExpectMatch,
                                                              pszTestName,
                                                              pszDescription,
                                                              pszPatternType,
                                                              pszCharType);

    ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
    ExFreePoolWithTag(pwszText, TEST_POOL__TAG);

    return bTierSuccess;
}

// -------------------------------------------------------------------------------------
// Realistic path workload variants sharing RunRealisticPathPerformanceTier without
// duplicating pool allocation, compilation, or benchmark harness logic.
// -------------------------------------------------------------------------------------
enum class REALISTIC_PATH_MODE : UINT8
{
    StandardAnchored     = 0, // Anchored \Device\HarddiskVolume2\... rules
    MixedAnchoredStar    = 1, // Anchored paths + 20 leading-'*' rules (anchored hit / negative)
    MixedAnchoredStarHit = 2, // Anchored paths + 20 leading-'*' rules (leading-'*' sub-engine hit)
    UniformLeadingAny    = 3, // (Uniform): ?:\... drive-agnostic paths + shared root prefix
    MixedAnchoredAny     = 4, // (Mixed): Anchored paths + 8 leading-'?' guards (128-bit prefilter)
    VolumeAnyRadix       = 5  // \Device\HarddiskVolume?\... Radix compression under sole '?'
};

// -------------------------------------------------------------------------------------
// Test Function: RunRealisticPathPerformanceTier
// Benchmarks realistic kernel file path matching scenarios across large pattern sets
// and text buffers, parameterized by REALISTIC_PATH_MODE.
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunRealisticPathPerformanceTier(_In_ ULONG               ulPatternCount,
                                        _In_ BOOLEAN             bExpectMatch,
                                        _In_ BOOLEAN             bCaseInsensitive,
                                        _In_ const char*         pszTestName,
                                        _In_ const char*         pszDescription,
                                        _In_ const char*         pszPatternType,
                                        _In_ const char*         pszCharType,
                                        _In_ REALISTIC_PATH_MODE eMode = REALISTIC_PATH_MODE::StandardAnchored)
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);

    static const char* kMixedStarRulesA[20] =
    {
        "*.exe", "*.dll", "*.sys", "*.bat", "*.ps1", "*.vbs", "*.scr", "*.msi", "*.cab", "*.jar",
        "*mimikatz*", "*ransom*", "*keylog*", "*trojan*", "*shellcode*",
        "*cobalt*", "*beacon*", "*lsass*", "*inject*", "*dropper*"
    };
    static const wchar_t* kMixedStarRulesW[20] =
    {
        L"*.exe", L"*.dll", L"*.sys", L"*.bat", L"*.ps1", L"*.vbs", L"*.scr", L"*.msi", L"*.cab", L"*.jar",
        L"*mimikatz*", L"*ransom*", L"*keylog*", L"*trojan*", L"*shellcode*",
        L"*cobalt*", L"*beacon*", L"*lsass*", L"*inject*", L"*dropper*"
    };

    const BOOLEAN bHasMixedStars = (eMode == REALISTIC_PATH_MODE::MixedAnchoredStar ||
                                    eMode == REALISTIC_PATH_MODE::MixedAnchoredStarHit);
    const BOOLEAN bHasMixedAny   = (eMode == REALISTIC_PATH_MODE::MixedAnchoredAny);
    const ULONG   ulExtraCount   = bHasMixedStars ? 20UL : (bHasMixedAny ? 8UL : 0UL);
    const ULONG   ulTotalCount   = ulPatternCount + ulExtraCount;

    TChar* pStrArray =
        static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, static_cast<SIZE_T>(ulTotalCount) * 128 * sizeof(TChar), TEST_POOL__TAG));

    if (!pStrArray) [[unlikely]]
    {
        return FALSE;
    }

    const char*    pszBasePrefixA = "\\Device\\HarddiskVolume2";
    const wchar_t* pszBasePrefixW = L"\\Device\\HarddiskVolume2";
    if (eMode == REALISTIC_PATH_MODE::UniformLeadingAny)
    {
        pszBasePrefixA = "?:";
        pszBasePrefixW = L"?:";
    }
    else if (eMode == REALISTIC_PATH_MODE::VolumeAnyRadix)
    {
        pszBasePrefixA = "\\Device\\HarddiskVolume?";
        pszBasePrefixW = L"\\Device\\HarddiskVolume?";
    }

    for (ULONG i = 0; i < ulPatternCount; i++)
    {
        TChar* pCurPat = &pStrArray[i * 128];
        if (i % 4 == 0)
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(pCurPat), 128, "%s\\Program Files\\App%u\\*\\crypt.exe", pszBasePrefixA, static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(pCurPat), 128, L"%s\\Program Files\\App%u\\*\\crypt.exe", pszBasePrefixW, static_cast<unsigned int>(i));
            }
        }
        else if (i % 4 == 1)
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(pCurPat), 128, "%s\\Windows\\System32\\module_%u.dll", pszBasePrefixA, static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(pCurPat), 128, L"%s\\Windows\\System32\\module_%u.dll", pszBasePrefixW, static_cast<unsigned int>(i));
            }
        }
        else if (i % 4 == 2)
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(pCurPat), 128, "%s\\Users\\*\\AppData\\Roaming\\payload_%u.exe", pszBasePrefixA, static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(pCurPat), 128, L"%s\\Users\\*\\AppData\\Roaming\\payload_%u.exe", pszBasePrefixW, static_cast<unsigned int>(i));
            }
        }
        else
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(pCurPat), 128, "%s\\Temp\\malware_%u.tmp", pszBasePrefixA, static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(pCurPat), 128, L"%s\\Temp\\malware_%u.tmp", pszBasePrefixW, static_cast<unsigned int>(i));
            }
        }

        PatternContext ctx = { i };

        if (!NT_SUCCESS(Nfa.AddPattern(pCurPat, KStringLength(pCurPat), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
        {
            ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
            return FALSE;
        }
    }

    if (bHasMixedStars)
    {
        for (ULONG j = 0; j < 20; j++)
        {
            const TChar* pszStar = nullptr;
            if constexpr (sizeof(TChar) == 1) pszStar = reinterpret_cast<const TChar*>(kMixedStarRulesA[j]);
            else                              pszStar = reinterpret_cast<const TChar*>(kMixedStarRulesW[j]);

            PatternContext ctx = { ulPatternCount + j };
            if (!NT_SUCCESS(Nfa.AddPattern(pszStar, KStringLength(pszStar), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
            {
                ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
                return FALSE;
            }
        }
    }
    else if (bHasMixedAny)
    {
        for (ULONG j = 0; j < 8; j++)
        {
            TChar* pCurPat = &pStrArray[(ulPatternCount + j) * 128];
            if ((j & 1UL) == 0)
            {
                if constexpr (sizeof(TChar) == 1)
                    sprintf_s(reinterpret_cast<char*>(pCurPat), 128, "?:\\Secret\\guard_%u.dat", static_cast<unsigned int>(j));
                else
                    swprintf_s(reinterpret_cast<wchar_t*>(pCurPat), 128, L"?:\\Secret\\guard_%u.dat", static_cast<unsigned int>(j));
            }
            else
            {
                if constexpr (sizeof(TChar) == 1)
                    sprintf_s(reinterpret_cast<char*>(pCurPat), 128, "??\\Quarantine\\trap_%u.bin", static_cast<unsigned int>(j));
                else
                    swprintf_s(reinterpret_cast<wchar_t*>(pCurPat), 128, L"??\\Quarantine\\trap_%u.bin", static_cast<unsigned int>(j));
            }

            PatternContext ctx = { ulPatternCount + j };
            if (!NT_SUCCESS(Nfa.AddPattern(pCurPat, KStringLength(pCurPat), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_PATH_SEGMENT, ctx))) [[unlikely]]
            {
                ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
                return FALSE;
            }
        }
    }

    if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
    {
        ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
        return FALSE;
    }

    // Select mode-appropriate target path (App0 guarantees (0 % 4 == 0) matches an anchored rule)
    const char*    pszTargetA = NULL;
    const wchar_t* pszTargetW = NULL;

    if (eMode == REALISTIC_PATH_MODE::UniformLeadingAny)
    {
        pszTargetA = bExpectMatch ? "C:\\Program Files\\App0\\bin\\crypt.exe" : "C:\\Program Files\\SafeApp\\bin\\clean.exe";
        pszTargetW = bExpectMatch ? L"C:\\Program Files\\App0\\bin\\crypt.exe" : L"C:\\Program Files\\SafeApp\\bin\\clean.exe";
    }
    else if (eMode == REALISTIC_PATH_MODE::MixedAnchoredStarHit)
    {
        pszTargetA = "\\Device\\HarddiskVolume2\\Users\\Public\\tools\\mimikatz_x64.bin";
        pszTargetW = L"\\Device\\HarddiskVolume2\\Users\\Public\\tools\\mimikatz_x64.bin";
    }
    else if (eMode == REALISTIC_PATH_MODE::MixedAnchoredStar)
    {
        pszTargetA = bExpectMatch
            ? "\\Device\\HarddiskVolume2\\Program Files\\App0\\bin\\crypt.exe"
            : "\\Device\\HarddiskVolume2\\Program Files\\SafeApp\\bin\\clean.log";
        pszTargetW = bExpectMatch
            ? L"\\Device\\HarddiskVolume2\\Program Files\\App0\\bin\\crypt.exe"
            : L"\\Device\\HarddiskVolume2\\Program Files\\SafeApp\\bin\\clean.log";
    }
    else
    {
        pszTargetA = bExpectMatch
            ? "\\Device\\HarddiskVolume2\\Program Files\\App0\\bin\\crypt.exe"
            : "\\Device\\HarddiskVolume2\\Program Files\\SafeApp\\bin\\clean.exe";
        pszTargetW = bExpectMatch
            ? L"\\Device\\HarddiskVolume2\\Program Files\\App0\\bin\\crypt.exe"
            : L"\\Device\\HarddiskVolume2\\Program Files\\SafeApp\\bin\\clean.exe";
    }

    const TChar* pwszTargetPath = nullptr;
    if constexpr (sizeof(TChar) == 1) pwszTargetPath = reinterpret_cast<const TChar*>(pszTargetA);
    else                              pwszTargetPath = reinterpret_cast<const TChar*>(pszTargetW);

    size_t cchPathLen = KStringLength(pwszTargetPath);

    BOOLEAN bTierSuccess = ExecutePerformanceBenchmark<TChar>(Nfa,
                                                              pwszTargetPath,
                                                              cchPathLen,
                                                              ulTotalCount,
                                                              bExpectMatch,
                                                              pszTestName,
                                                              pszDescription,
                                                              pszPatternType,
                                                              pszCharType);

    ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);

    return bTierSuccess;
}

// -------------------------------------------------------------------------------------
// Test Function: RunMeaningfulTextPerformanceTier
// Benchmarks meaningful prose context performance with multi-wildcard boundaries.
// When bDiverseKeywords is TRUE, populates 16 distinct first-letter leading-'*' rules
// to benchmark RootSteadyStateKind::SwarFilter (1-branch-per-quad TryProbeQuadsSwar).
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunMeaningfulTextPerformanceTier(_In_ ULONG       ulPatternCount,
                                         _In_ ULONG       ulTextLenChars,
                                         _In_ BOOLEAN     bExpectMatch,
                                         _In_ BOOLEAN     bCaseInsensitive,
                                         _In_ const char* pszTestName,
                                         _In_ const char* pszDescription,
                                         _In_ const char* pszPatternType,
                                         _In_ const char* pszCharType,
                                         _In_ BOOLEAN     bDiverseKeywords = FALSE)
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);

    // Meaningful prose context to exercise realistic string density dynamically selected by char size
    const TChar* pwszMeaningfulText;
    if constexpr (sizeof(TChar) == 1)
    {
        pwszMeaningfulText = reinterpret_cast<const TChar*>("The Windows Kernel memory manager employs aggressive demand paging and lookaside lists to satisfy pool allocations efficiently. ");
    }
    else
    {
        pwszMeaningfulText = reinterpret_cast<const TChar*>(L"The Windows Kernel memory manager employs aggressive demand paging and lookaside lists to satisfy pool allocations efficiently. ");
    }

    size_t cchSnippetLen = KStringLength(pwszMeaningfulText);

    TChar* pwszText = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, (static_cast<SIZE_T>(ulTextLenChars) + 1) * sizeof(TChar), TEST_POOL__TAG));

    if (!pwszText) [[unlikely]]
    {
        return FALSE;
    }

    for (ULONG i = 0; i < ulTextLenChars; i++)
    {
        pwszText[i] = pwszMeaningfulText[i % cchSnippetLen];
    }

    pwszText[ulTextLenChars] = static_cast<TChar>('\0');

    TChar* pStrArray = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, static_cast<SIZE_T>(ulPatternCount) * 128 * sizeof(TChar), TEST_POOL__TAG));

    if (!pStrArray) [[unlikely]]
    {
        ExFreePoolWithTag(pwszText, TEST_POOL__TAG);
        return FALSE;
    }

    // 16 distinct first-letter keywords absent from the prose snippet
    static const char* kDiverseKwA[16] =
    {
        "mimikatz", "powershell", "rundll32", "certutil", "wscript", "bitsadmin", "hijack", "keylogger",
        "exfiltrate", "injector", "dropper", "trojan", "fileless", "quarantine", "vssadmin", "zeroday"
    };
    static const wchar_t* kDiverseKwW[16] =
    {
        L"mimikatz", L"powershell", L"rundll32", L"certutil", L"wscript", L"bitsadmin", L"hijack", L"keylogger",
        L"exfiltrate", L"injector", L"dropper", L"trojan", L"fileless", L"quarantine", L"vssadmin", L"zeroday"
    };

    for (ULONG i = 0; i < ulPatternCount; i++)
    {
        if (bExpectMatch && i == ulPatternCount - 1)
        {
            // Ensure at least one known good pattern matches if we expect a match
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(&pStrArray[i * 128]), 128, "*allocation*");
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(&pStrArray[i * 128]), 128, L"*allocation*");
            }
        }
        else if (bDiverseKeywords)
        {
            if constexpr (sizeof(TChar) == 1)
            {
                if (i < 16)
                    sprintf_s(reinterpret_cast<char*>(&pStrArray[i * 128]), 128, "*%s*", kDiverseKwA[i]);
                else
                    sprintf_s(reinterpret_cast<char*>(&pStrArray[i * 128]), 128, "*%s*%u*", kDiverseKwA[i % 16], static_cast<unsigned int>(i));
            }
            else
            {
                if (i < 16)
                    swprintf_s(reinterpret_cast<wchar_t*>(&pStrArray[i * 128]), 128, L"*%s*", kDiverseKwW[i]);
                else
                    swprintf_s(reinterpret_cast<wchar_t*>(&pStrArray[i * 128]), 128, L"*%s*%u*", kDiverseKwW[i % 16], static_cast<unsigned int>(i));
            }
        }
        else if (bExpectMatch)
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(&pStrArray[i * 128]), 128, "*allocation*%u*", static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(&pStrArray[i * 128]), 128, L"*allocation*%u*", static_cast<unsigned int>(i));
            }
        }
        else
        {
            if constexpr (sizeof(TChar) == 1)
            {
                sprintf_s(reinterpret_cast<char*>(&pStrArray[i * 128]), 128, "*random*notfound*%u*", static_cast<unsigned int>(i));
            }
            else
            {
                swprintf_s(reinterpret_cast<wchar_t*>(&pStrArray[i * 128]), 128, L"*random*notfound*%u*", static_cast<unsigned int>(i));
            }
        }

        PatternContext ctx = { i };

        if (!NT_SUCCESS(Nfa.AddPattern(&pStrArray[i * 128], KStringLength(&pStrArray[i * 128]), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
        {
            ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
            ExFreePoolWithTag(pwszText, TEST_POOL__TAG);
            return FALSE;
        }
    }

    if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
    {
        ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
        ExFreePoolWithTag(pwszText, TEST_POOL__TAG);
        return FALSE;
    }

    BOOLEAN bTierSuccess = ExecutePerformanceBenchmark<TChar>(Nfa,
                                                              pwszText,
                                                              ulTextLenChars,
                                                              ulPatternCount,
                                                              bExpectMatch,
                                                              pszTestName,
                                                              pszDescription,
                                                              pszPatternType,
                                                              pszCharType,
                                                              TRUE);

    ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
    ExFreePoolWithTag(pwszText, TEST_POOL__TAG);

    return bTierSuccess;
}

// -------------------------------------------------------------------------------------
// Test Function: RunExactStringPerformanceTier
// Benchmarks purely exact string matching performance with no wildcards.
// When bDistinctPatterns is TRUE, embeds a unique 8-digit ID at ulTextLenChars / 2 so
// every pattern has a distinct deterministic suffix (stressing Radix Path A retention).
// -------------------------------------------------------------------------------------
template <typename TChar>
BOOLEAN RunExactStringPerformanceTier(_In_ ULONG       ulPatternCount,
                                      _In_ ULONG       ulTextLenChars,
                                      _In_ BOOLEAN     bExpectMatch,
                                      _In_ BOOLEAN     bCaseInsensitive,
                                      _In_ const char* pszTestName,
                                      _In_ const char* pszDescription,
                                      _In_ const char* pszPatternType,
                                      _In_ const char* pszCharType,
                                      _In_ BOOLEAN     bDistinctPatterns = FALSE,
                                      _In_ ULONG       ulThreadCount     = 1)
{
    PAGED_CODE();

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        return FALSE;
    }

    KmWildcardNfa<PatternContext, TChar> Nfa(bCaseInsensitive);

    const SIZE_T cbTextMap = static_cast<SIZE_T>(ulTextLenChars) * sizeof(TChar) + sizeof(TChar);
    TChar*       pwszText  = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, cbTextMap, TEST_POOL__TAG));

    if (!pwszText) [[unlikely]]
    {
        return FALSE;
    }

    for (ULONG i = 0; i < ulTextLenChars; i++)
    {
        pwszText[i] = static_cast<TChar>('A' + (i % 26));
    }

    pwszText[ulTextLenChars] = static_cast<TChar>('\0');

    const SIZE_T cbPatternArray = static_cast<SIZE_T>(ulPatternCount) * cbTextMap;
    TChar*       pStrArray      = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_PAGED, cbPatternArray, TEST_POOL__TAG));

    if (!pStrArray) [[unlikely]]
    {
        ExFreePoolWithTag(pwszText, TEST_POOL__TAG);
        return FALSE;
    }

    for (ULONG i = 0; i < ulPatternCount; i++)
    {
        TChar* pCurPat = &pStrArray[i * (ulTextLenChars + 1)];

        memcpy(pCurPat, pwszText, cbTextMap);

        if (!bExpectMatch || i != (ulPatternCount - 1))
        {
            if (bDistinctPatterns && ulTextLenChars >= 16)
            {
                // Embed unique 8-digit tag (digits never appear in 'A'..'Z' target text)
                ULONG ulMid = ulTextLenChars / 2;
                ULONG ulVal = i;
                for (ULONG d = 0; d < 8; d++)
                {
                    pCurPat[ulMid + (7 - d)] = static_cast<TChar>('0' + (ulVal % 10));
                    ulVal /= 10;
                }
            }
            else if (ulTextLenChars > 0)
            {
                pCurPat[ulTextLenChars / 2] = static_cast<TChar>('X');
            }
        }

        PatternContext ctx = { i };

        if (!NT_SUCCESS(Nfa.AddPattern(pCurPat, KStringLength(pCurPat), KmWildcardNfa<PatternContext, TChar>::WILD_CARD_SCOPE::SCOPE_DEFAULT, ctx))) [[unlikely]]
        {
            ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
            ExFreePoolWithTag(pwszText, TEST_POOL__TAG);
            return FALSE;
        }
    }

    if (!NT_SUCCESS(Nfa.Compile())) [[unlikely]]
    {
        ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
        ExFreePoolWithTag(pwszText, TEST_POOL__TAG);
        return FALSE;
    }

    BOOLEAN bTierSuccess = ExecutePerformanceBenchmark<TChar>(Nfa,
                                                              pwszText,
                                                              ulTextLenChars,
                                                              ulPatternCount,
                                                              bExpectMatch,
                                                              pszTestName,
                                                              pszDescription,
                                                              pszPatternType,
                                                              pszCharType,
                                                              FALSE,
                                                              ulThreadCount);

    ExFreePoolWithTag(pStrArray, TEST_POOL__TAG);
    ExFreePoolWithTag(pwszText, TEST_POOL__TAG);

    return bTierSuccess;
}

// -------------------------------------------------------------------------------------
// Unified helper wrapping boilerplate execution of performance tiers for any text base.
// -------------------------------------------------------------------------------------
template <typename TChar>
VOID ExecutePerformanceTiers(_Inout_ ULONG&      ulPassed,
                             _Inout_ ULONG&      ulFailed,
                             _In_    const char* pszCharType)
{
    auto CheckTest = [&](BOOLEAN bResult)
    {
        // If the global abort flag is set due to a catastrophic perf test logic failure, exit the block.
        if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
        {
            return;
        }

        if (bResult) [[likely]]
        {
            ulPassed++;
        }
        else
        {
            ulFailed++;
        }
    };

    CheckTest(RunPerformanceTier<TChar>(10, 512, TRUE, TRUE, "Small Pathological", "Evaluates throughput against a saturated set of short pathological wildcard rules.", "Pathological (*A%dB*)", pszCharType));

    CheckTest(RunPerformanceTier<TChar>(100, 10240, TRUE, TRUE, "Medium Pathological", "Evaluates throughput against a saturated set of medium pathological wildcard rules.", "Pathological (*A%dB*)", pszCharType));

    CheckTest(RunPerformanceTier<TChar>(1000, 102400, TRUE, TRUE, "Large Pathological", "Evaluates throughput against a saturated set of long pathological wildcard rules.", "Pathological (*A%dB*)", pszCharType));

    CheckTest(RunPerformanceTier<TChar>(100, 10240, FALSE, TRUE, "Negative Mismatch", "Tests engine behavior when no patterns match the target string.", "Pathological (*A%dB*)", pszCharType));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(10, TRUE, TRUE, "Realistic Paths", "Benchmarks against a small set of typical kernel file paths.", "File Paths (\\Device\\...)", pszCharType));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(100, TRUE, TRUE, "Realistic Paths", "Benchmarks against a medium set of typical kernel file paths.", "File Paths (\\Device\\...)", pszCharType));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, TRUE, TRUE, "Realistic Paths", "Benchmarks against a massive set of typical kernel file paths.", "File Paths (\\Device\\...)", pszCharType));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(10000, TRUE, TRUE, "Realistic Paths", "Benchmarks against a massive set of typical kernel file paths.", "File Paths (\\Device\\...)", pszCharType));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, FALSE, TRUE, "Negative Paths", "Tests engine behavior when no paths match the target.", "File Paths (\\Device\\...)", pszCharType));
    
    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, TRUE, TRUE, "Mixed Anchored + *", "Benchmarks anchored path hit with 20 coexisting leading-'*' rules.", "Mixed (\\Device\\... + *.ext / *kw*)", pszCharType, REALISTIC_PATH_MODE::MixedAnchoredStar));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, TRUE, TRUE, "Mixed Anchored + * (Star Hit)", "Benchmarks leading-'*' sub-engine match with 1000 coexisting anchored paths.", "Mixed (\\Device\\... + *.ext / *kw*)", pszCharType, REALISTIC_PATH_MODE::MixedAnchoredStarHit));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, FALSE, TRUE, "Mixed Anchored + * (Negative)", "Benchmarks full negative evaluation across partitioned anchored + leading-'*' engines.", "Mixed (\\Device\\... + *.ext / *kw*)", pszCharType, REALISTIC_PATH_MODE::MixedAnchoredStar));
    
    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, TRUE, TRUE, "Uniform Leading-? Paths", "Benchmarks uniform drive-agnostic ?:\\ paths (stripping + root prefix + Radix).", "Drive-Agnostic (?:\\...)", pszCharType, REALISTIC_PATH_MODE::UniformLeadingAny));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, FALSE, TRUE, "Uniform Leading-? (Negative)", "Benchmarks negative mismatch on uniform drive-agnostic ?:\\ paths.", "Drive-Agnostic (?:\\...)", pszCharType, REALISTIC_PATH_MODE::UniformLeadingAny));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, TRUE, TRUE, "Mixed Anchored + Leading-?", "Benchmarks 1000 anchored paths + 8 leading-'?' guards (128-bit prefilter).", "Mixed (\\Device\\... + ?:\\ / ??\\)", pszCharType, REALISTIC_PATH_MODE::MixedAnchoredAny));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, FALSE, TRUE, "Mixed Anchored + ? (Negative)", "Benchmarks negative mismatch with O(1) 128-bit prefilter rejecting leading-'?' starts.", "Mixed (\\Device\\... + ?:\\ / ??\\)", pszCharType, REALISTIC_PATH_MODE::MixedAnchoredAny));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, TRUE, TRUE, "Volume-? Radix Paths", "Benchmarks deterministic Radix compression beneath sole '?' (1000 rules).", "Volume-? (\\Device\\HarddiskVolume?\\...)", pszCharType, REALISTIC_PATH_MODE::VolumeAnyRadix));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(10000, TRUE, TRUE, "Volume-? Radix Paths", "Benchmarks deterministic Radix compression beneath sole '?' (10000 rules).", "Volume-? (\\Device\\HarddiskVolume?\\...)", pszCharType, REALISTIC_PATH_MODE::VolumeAnyRadix));

    CheckTest(RunRealisticPathPerformanceTier<TChar>(1000, FALSE, TRUE, "Volume-? Radix (Negative)", "Benchmarks negative mismatch on \\Device\\HarddiskVolume?\\... paths.", "Volume-? (\\Device\\HarddiskVolume?\\...)", pszCharType, REALISTIC_PATH_MODE::VolumeAnyRadix));

    CheckTest(RunMeaningfulTextPerformanceTier<TChar>(100, 1024, TRUE, TRUE, "Meaningful Text", "Simulates 1KB real-world prose with multi-wildcard boundaries.", "Prose Boundaries (*xxx*)", pszCharType));

    CheckTest(RunMeaningfulTextPerformanceTier<TChar>(100, 10240, TRUE, TRUE, "Meaningful Text", "Simulates 10KB real-world prose with multi-wildcard boundaries.", "Prose Boundaries (*xxx*)", pszCharType));

    CheckTest(RunMeaningfulTextPerformanceTier<TChar>(100, 102400, TRUE, TRUE, "Meaningful Text", "Simulates 100KB real-world prose with multi-wildcard boundaries.", "Prose Boundaries (*xxx*)", pszCharType));

    CheckTest(RunMeaningfulTextPerformanceTier<TChar>(100, 102400, FALSE, TRUE, "Meaningful Negative", "Tests mismatch behavior on 100KB real-world prose context.", "Prose Boundaries (*xxx*)", pszCharType));

    CheckTest(RunMeaningfulTextPerformanceTier<TChar>(100, 102400, TRUE, FALSE, "Case-Sensitive Prose", "Simulates 100KB prose utilizing raw character evaluations.", "Prose Boundaries (*xxx*)", pszCharType));
    
    CheckTest(RunMeaningfulTextPerformanceTier<TChar>(32, 10240, TRUE, TRUE, "Diverse Multi-Keyword Prose", "Benchmarks 16 distinct first-letter leading-'*' keywords on 10KB prose.", "Diverse Keywords (16 First Letters)", pszCharType, TRUE));

    CheckTest(RunMeaningfulTextPerformanceTier<TChar>(32, 102400, FALSE, TRUE, "Diverse Multi-Keyword Negative", "Benchmarks 16 distinct first-letter leading-'*' mismatch across 100KB prose.", "Diverse Keywords (16 First Letters)", pszCharType, TRUE));

    CheckTest(RunExactStringPerformanceTier<TChar>(10, 128, TRUE, TRUE, "Exact String", "Simulates 128-char text with exact string matching.", "Exact Literal (No Wildcards)", pszCharType));

    CheckTest(RunExactStringPerformanceTier<TChar>(100, 128, TRUE, TRUE, "Exact String", "Simulates 128-char text with exact string matching.", "Exact Literal (No Wildcards)", pszCharType));

    CheckTest(RunExactStringPerformanceTier<TChar>(1000, 128, TRUE, TRUE, "Exact String", "Simulates 128-char text with exact string matching.", "Exact Literal (No Wildcards)", pszCharType));

    CheckTest(RunExactStringPerformanceTier<TChar>(10000, 128, TRUE, TRUE, "Exact String", "Simulates 128-char text with exact string matching.", "Exact Literal (No Wildcards)", pszCharType));

    CheckTest(RunExactStringPerformanceTier<TChar>(100, 128, FALSE, TRUE, "Exact String Negative", "Tests mismatch behavior on 128-char exact string context.", "Exact Literal (No Wildcards)", pszCharType));
    
    CheckTest(RunExactStringPerformanceTier<TChar>(1000, 128, TRUE, TRUE, "Distinct Exact (Radix Path A)", "Benchmarks 1000 unique 128-char literals kept in Path A via Radix compression.", "Distinct Exact Literals (1T)", pszCharType, TRUE, 1));

    CheckTest(RunExactStringPerformanceTier<TChar>(1000, 128, FALSE, TRUE, "Distinct Exact Negative", "Benchmarks negative mismatch on 1000 unique 128-char literals.", "Distinct Exact Literals (1T)", pszCharType, TRUE, 1));

    CheckTest(RunExactStringPerformanceTier<TChar>(1000, 128, TRUE, TRUE, "Distinct Exact (4T Contention)", "Benchmarks 4-thread scaling where Radix avoids Path B scratch latch / ExAllocatePool2.", "Distinct Exact Literals (4T)", pszCharType, TRUE, 4));

    CheckTest(RunExactStringPerformanceTier<TChar>(10, 256, TRUE, TRUE, "Exact String", "Simulates 256-char text with exact string matching.", "Exact Literal (No Wildcards)", pszCharType));

    CheckTest(RunExactStringPerformanceTier<TChar>(100, 256, TRUE, TRUE, "Exact String", "Simulates 256-char text with exact string matching.", "Exact Literal (No Wildcards)", pszCharType));

    CheckTest(RunExactStringPerformanceTier<TChar>(1000, 256, TRUE, TRUE, "Exact String", "Simulates 256-char text with exact string matching.", "Exact Literal (No Wildcards)", pszCharType));

    CheckTest(RunExactStringPerformanceTier<TChar>(10000, 256, TRUE, TRUE, "Exact String", "Simulates 256-char text with exact string matching.", "Exact Literal (No Wildcards)", pszCharType));

    CheckTest(RunExactStringPerformanceTier<TChar>(100, 256, FALSE, TRUE, "Exact String Negative", "Tests mismatch behavior on 256-char exact string context.", "Exact Literal (No Wildcards)", pszCharType));
}

// -------------------------------------------------------------------------------------
// Orchestrates all performance test tiers for both char strings.
// -------------------------------------------------------------------------------------
VOID RunAllPerformanceTests()
{
    PAGED_CODE();

    LOG_INFO("\n[NFA_TEST] =========================================================================================\n");
    LOG_INFO("[NFA_TEST] --- Performance Tests (Throughput) ---\n");
    LOG_INFO("[NFA_TEST] =========================================================================================\n");

    ULONG ulPassed = 0;
    ULONG ulFailed = 0;

    ExecutePerformanceTiers<WCHAR>(ulPassed, ulFailed, "WCHAR");
    ExecutePerformanceTiers<CHAR>(ulPassed, ulFailed, "CHAR");

    if (ReadAcquire(&g_lAbortTests) != 0) [[unlikely]]
    {
        LOG_ERR("\n[NFA_TEST] [!] PERFORMANCE SUITE ABORTED DUE TO CRITICAL THREAD LOGIC FAILURE\n");
    }
    else if (ulFailed == 0) [[likely]]
    {
        LOG_INFO("\n[NFA_TEST] [+] ALL PERFORMANCE TESTS SUCCEEDED (%u passed)\n", ulPassed);
    }
    else
    {
        LOG_ERR("\n[NFA_TEST] [!] SOME PERFORMANCE TESTS FAILED (%u passed, %u failed)\n", ulPassed, ulFailed);
    }
}

// -------------------------------------------------------------------------------------
// Main routine that bootstraps all correctness checks and triggers performance evaluation.
// -------------------------------------------------------------------------------------
VOID RunTests(_In_opt_ PVOID pContext)
{
    PAGED_CODE();

    TEST_SUITE_CONFIG* pConfig = static_cast<TEST_SUITE_CONFIG*>(pContext);

    KeSetPriorityThread(KeGetCurrentThread(), 2);

    LOG_INFO("\n[NFA_TEST] =========================================================================================\n");
    LOG_INFO("[NFA_TEST]          KMWILDCARDNFA UNIFIED TEST SUITE\n");
    LOG_INFO("[NFA_TEST] =========================================================================================\n");

    // Correctness checks are always prioritized before executing expensive bandwidth operations
    if (pConfig && pConfig->bRunCorrectness) [[likely]]
    {
        RunAllCorrectnessTests();
    }

    if (pConfig && pConfig->bRunPerformance) [[likely]]
    {
        RunAllPerformanceTests();
    }

    LOG_INFO("\n[NFA_TEST] --- All Tests Finished ---\n\n");

    FlushLogToFile();
    PsTerminateSystemThread(STATUS_SUCCESS);
}