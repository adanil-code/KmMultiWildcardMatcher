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
            { STR("?|*abc"),           0, 0 }, { STR("?|?abc"), 0, 1 }, { STR("?|abc"), 0, 2 }, \
            { STR("?|"),               0, 3 }, { STR("??"),     0, 4 }, \
            { STR("anchor_long_path"), 0, 5 }, { STR("*.exe"),  0, 6 } \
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
    }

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

    LOG_INFO("\n[NFA_TEST] --- Correctness Tests [CHAR] ---\n");
    EXECUTE_CORRECTNESS_SUITE(CHAR, NARROW_STRING);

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
VOID
RunAllPerformanceTests()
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