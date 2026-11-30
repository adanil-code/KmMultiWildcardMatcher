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

#pragma once

#include <ntddk.h>

#define NFA_POOL_TAG 'WcMp'

// -------------------------------------------------------------------------------------
// Template class implementing a lock-free, bit-parallel Non-Deterministic Finite
// Automaton (NFA) capable of evaluating hundreds of wildcard patterns simultaneously
// across both 16-bit Unicode (WCHAR) and 8-bit ANSI/ASCII (CHAR) strings.
//
// Architectural Highlights:
//   1. Compile-Time Trie Prefix Merging, Anchored / Leading-'*' Partitioning,
//      Leading-'?' Stripping & Deterministic Radix Compression:
//      - Collapses shared literal and wildcard prefixes across patterns into a unified
//        state DAG, drastically reducing active initial states and eliminating redundant
//        transitions on common path prefixes.
//      - Partitions mixed anchored and leading-'*' pattern sets into an inline anchored
//        primary engine (m_PrimaryEngine) and a compact non-paged leading-'*' sub-engine
//        (m_pStarEngine, trivial POD allocated via ExAllocatePool2 with zero new/delete),
//        restoring shared root prefixes, mid-Trie literal runs, Radix compression, and
//        dedicated Word-0 '*' skipping.
//      - Strips leading '?' wildcards at Compile() time (both uniform prefixes such as
//        ?:\Windows\... / ?*keyword* and mixed deterministic sets with <= 8 distinct
//        depths), guarding each stripped start offset with an O(1) 128-bit ASCII
//        first-character prefilter (STRIPPED_START_INFO) and per-match start/scope
//        verification (pMatchStartReqs).
//      - Radix-compresses strictly single-active deterministic literal chains
//        (>= CHARS_PER_QUAD) — including chains beneath sole-child '?' wildcards — into
//        a single NFA state backed by compact 24-byte LITERAL_RUN_DESC entries inlining
//        the chain end state's outgoing NFA_INSTRUCTION.
//      - Uses Chain-Contiguous Sibling BFS to keep sibling branches contiguous while
//        packing single-child chains into the same 64-bit state word.
//   2. Hierarchical Bitset State Tracking:
//      - <= 64 State Words (4,096 states): Uses stack-allocated state buffers (tiered
//        at 16 and 64 words) and a single 64-bit word mask register (ulCurrentWordsMask)
//        for zero-allocation O(1) bit scans.
//      - > 64 State Words: Uses a 3-level hierarchy headed by a single 64-bit register
//        (ulSuperMask) tracking up to 64 mask words (4,096 state words = 262,144 states),
//        eliminating linear mask-word loops per character, backed by a lock-free
//        pre-zeroed interleaved member scratch buffer ([WordsMask | States] x 2) for
//        first-page TLB locality, reduced register pressure, and sparse cleanup.
//   3. Register-Direct Single-Pass 4-WCHAR / 8-CHAR SWAR Scanning:
//      - Eliminates stack buffer store/reload roundtrips by loading 8 bytes (4 WCHARs
//        or 8 CHARs) directly into a 64-bit register via Read64Safe, applying single-op
//        bit-5 ASCII case masking or SwarUpcaseQuad, and jumping cchOffset directly to
//        the exact matching lane via _BitScanForward64(&ulMatchBit, ullZero).
//   4. Pure 64-Bit SWAR (SIMD Within A Register) Acceleration (No SSE/AVX):
//      - 4-Wide WCHAR / 8-Wide CHAR Parallel ASCII Upcasing: Upcases 4 WCHARs or 8 CHARs
//        simultaneously in a single ULONG64 register using branchless SWAR range arithmetic
//        (IsAsciiSwar + ToUpperSwar).
//      - 2-Character SWAR Digraph & 16-Byte Next-Char Nibble LUT Root '*' Skipping:
//        Evaluates single-exit 2-character digraphs (e.g., *system32*) in overlapping
//        64-bit loads and rejects false 1st-character hits on multi-child exits (e.g.,
//        *.exe / *.dll / *.sys) via a 16-byte nibble LUT without waking the scalar VM.
//      - Stack-Cached Dynamic Word-0 Steady-State Skipping, Permanent-Star Exit Pruning
//        (ucDomWord0StarBit), and 1-Branch-Per-Quad Parallel ASCII SWAR Filtering:
//        Caches dynamic Word-0 steady-state classifications on the stack, prunes exits
//        post-dominated by an already-active Word-0 SCOPE_DEFAULT Op::Star, and evaluates
//        multi-exit quads with a single combined bitmask branch on pure-ASCII input.
//      - Early-Exit on Permanent Accepting States (ullWord0PermanentAcceptMask):
//        Precomputes terminal WILD_CARD_SCOPE::SCOPE_DEFAULT Op::Star accepting states
//        so MatchFirst returns TRUE immediately upon activating an un-killable wildcard
//        state (pre-filtered for ulStartReqKey when leading-'?' stripping is active).
//      - 4-Wide / 8-Wide Unbranched Literal-Run & Root Prefix Verification: Compares
//        shared anchored prefixes and unbranched Op::Literal chains anywhere in the Trie
//        8 bytes at a time (using overlapping 64-bit tail loads for unaligned lengths)
//        whenever a single state is active.
//      - 64-Way Bit-Parallel State Filtering: Precomputes per-word 64-bit character
//        compatibility masks (ullAsciiMatchMask[128]) with pre-folded lowercase ASCII
//        slots ('a'..'z') to evaluate all 64 states in a word with a single bitwise AND
//        and zero per-character ASCII upcasing overhead before bit-scanning.
//
// Concurrency & IRQL Contract:
//   - MatchFirst() and MatchAll() are lock-free and safe for concurrent execution across
//     multiple threads after Compile() succeeds.
//   - Mutating methods (AddPattern, Compile, Clear) are not thread-safe with respect to
//     each other or concurrent readers; callers must synchronize mutations externally
//     (e.g., via EX_PUSH_LOCK or rundown protection) if hot-reloading patterns.
//   - Compile() allocates temporary build structures from Paged Pool and requires
//     IRQL <= APC_LEVEL.
//   - MatchFirst() and MatchAll() support IRQL <= DISPATCH_LEVEL for 8-bit CHAR, exact
//     16-bit WCHAR, and pure-ASCII 16-bit WCHAR inputs. Case-insensitive 16-bit WCHAR
//     matching on non-ASCII code points (>= 0x80) requires IRQL < DISPATCH_LEVEL to
//     access paged NLS uppercase tables (if invoked at >= DISPATCH_LEVEL in release
//     builds, non-ASCII input code points are not case-folded and are compared directly
//     against the pre-upcased pattern characters).
//   - Note on MatchFirst() / MatchAll() ordering when mixed anchored + leading-'*'
//     partitioning is active: anchored patterns are evaluated before leading-'*'
//     patterns; FIFO registration order among identical patterns is preserved.
//
// Template Parameters:
//   TContext - Caller-supplied context type associated with each pattern.
//   TChar    - Character type (WCHAR for 16-bit Unicode, CHAR for 8-bit ANSI/ASCII).
// -------------------------------------------------------------------------------------
template <typename TContext, typename TChar = WCHAR>
class KmWildcardNfa
{
    static_assert(sizeof(TChar) == 1 || sizeof(TChar) == 2,
                  "KmWildcardNfa only supports 8-bit CHAR and 16-bit WCHAR character types.");

    static_assert(__is_trivially_copyable(TContext),
                  "KmWildcardNfa requires TContext to be trivially copyable.");

    static_assert(alignof(TContext) <= MEMORY_ALLOCATION_ALIGNMENT,
                  "KmWildcardNfa requires TContext alignment <= MEMORY_ALLOCATION_ALIGNMENT.");

public:

    // ---------------------------------------------------------------------------------
    // Defines boundary constraints for wildcard operators ('*' and '?').
    // ---------------------------------------------------------------------------------
    enum WILD_CARD_SCOPE : UINT8
    {
        SCOPE_DEFAULT      = 0, // Wildcards can freely cross path separator boundaries
        SCOPE_PATH_SEGMENT = 1  // Wildcards halt expansion upon encountering a path separator
    };

private:

    // ---------------------------------------------------------------------------------
    // Internal VM opcodes representing compiled NFA state transitions.
    // ---------------------------------------------------------------------------------
    enum class Op : UINT8
    {
        Literal = 0, // Matches an exact TChar literal
        Any     = 1, // '?' - Matches any single character within Scope constraints
        Star    = 2, // '*' - Self-looping zero-or-more wildcard within Scope constraints
        Accept  = 3  // Terminal accepting state for patterns not ending in '*'
    };

    // ---------------------------------------------------------------------------------
    // Precomputed root '*' steady-state 64-bit SWAR skipping strategy.
    // ---------------------------------------------------------------------------------
    enum class RootSteadyStateKind : UINT8
    {
        None                   = 0, // Disabled; falls back to stack-cached dynamic Word-0 analysis
        SingleExitWithNextChar = 1, // 1 literal exit + 1 literal child (e.g., *system32*) via 2-char SWAR digraph
        SingleExitWithNextLut  = 2, // 1 literal exit + N literal children (e.g., *.exe/*.dll) via 16-byte nibble LUT
        DualBroadcast          = 3, // 1 or 2 literal exits via dual-broadcast SWAR
        SwarFilter             = 4  // 3+ literal exits via 1-branch-per-quad parallel Word-0 ASCII SWAR filter
    };

    // ---------------------------------------------------------------------------------
    // Stack-cached dynamic Word-0 steady-state classification.
    // ---------------------------------------------------------------------------------
    enum class DynamicSkipKind : UINT8
    {
        None          = 0, // Cache slot empty
        Absorbing     = 1, // Self-sustained with zero unpruned exits outside ullStates0 (fast-forward to cchLen)
        DualBroadcast = 2, // 1 or 2 distinct literal exits via dual-broadcast SWAR
        SwarFilter    = 3  // 3+ literal exits or Op::Any exits via 1-branch-per-quad parallel SWAR filter
    };

    // ---------------------------------------------------------------------------------
    // Broadcast SWAR scan mode for SkipBroadcastSwar().
    // ---------------------------------------------------------------------------------
    enum class SwarScanMode : UINT8
    {
        DualOr   = 0, // Match either chExit1 or chExit2 in a single 64-bit quad
        NextChar = 1, // Match 2-char digraph (chExit1, chExit2) across two overlapping 64-bit loads
        NextLut  = 2  // Match chExit1 followed by a 2nd character accepted by a 16-byte ASCII nibble LUT
    };

    // Architectural capacity and stack fast-path constants
    static constexpr ULONG STACK_SMALL_FAST_PATH_WORDS = 16;                       // Small stack fast-path tier (1,024 states, 256-byte buffers) minimizing kernel stack use
    static constexpr ULONG STACK_FAST_PATH_WORDS       = 64;                       // Max 64-bit state words (4,096 states) handled on the kernel stack in Path A
    static constexpr ULONG MAX_SUPERMASK_WORDS         = 64;                       // Max 2nd-level mask words tracked by the 64-bit ulSuperMask register
    static constexpr ULONG MAX_STATE_WORDS             = MAX_SUPERMASK_WORDS * 64; // Max 64-bit state words (4,096 words) supported by the 3-level hierarchy
    static constexpr ULONG MAX_INSTRUCTIONS            = MAX_STATE_WORDS * 64;     // Max total NFA states/instructions (262,144 states) supported by the engine

    static_assert(STACK_FAST_PATH_WORDS <= 64,
                  "STACK_FAST_PATH_WORDS must fit within a single 64-bit ulCurrentWordsMask register.");

    // Compile-time leading-'?' stripping limits and per-match requirement / VM flag bit encoding:
    //   bits 0..5 : required stripped leading-'?' character offset (0..63)
    //   bit  6    : 1 iff pattern requires WILD_CARD_SCOPE::SCOPE_PATH_SEGMENT (no '\\' before start)
    //   bit  31   : 1 iff MatchFirst mode (packed into ulStartReqKey to save a parameter & register in Path A/B)
    static constexpr ULONG MAX_STRIPPED_LEADING_ANY    = 63UL;
    static constexpr ULONG MAX_STRIPPED_STARTS         = 8UL;
    static constexpr UINT8 MATCH_REQ_START_MASK        = 0x3FU;
    static constexpr UINT8 MATCH_REQ_PATH_SEG_BIT      = 0x40U;
    static constexpr ULONG VM_FLAG_MATCH_FIRST         = 0x80000000UL;

    // High-bit flag stored in NFA_INSTRUCTION::ulExtraOffset when a state dispatches into
    // pLiteralRunDescs (lower 31 bits hold the descriptor index). Safe without masking
    // in the common transition path because literal-run states always have usExtraCount == 0
    // (their end state's full outgoing instruction is inlined in LITERAL_RUN_DESC::EndInst).
    static constexpr ULONG NFA_INST_LITERAL_RUN_FLAG   = 0x80000000UL;

    // Transient compile-time flags stored in TRIE_NODE::ucFlags during Compile()
    static constexpr UINT8 TRIE_FLAG_LITERAL_VISITED   = 0x01U;
    static constexpr UINT8 TRIE_FLAG_LITERAL_RUN_HEAD  = 0x02U;

    // Character width & 64-bit SWAR lane geometry constants:
    //   - CHAR  (1 byte) : 8 lanes per 64-bit quad, bit-index >> 3 yields lane index 0..7
    //   - WCHAR (2 bytes): 4 lanes per 64-bit quad, bit-index >> 4 yields lane index 0..3
    static constexpr ULONG CHARS_PER_QUAD      = static_cast<ULONG>(sizeof(ULONG64) / sizeof(TChar)); // Number of TChar lanes packed per 64-bit register (8 or 4)
    static constexpr ULONG CHARS_PER_QUAD_MASK = CHARS_PER_QUAD - 1;                                  // Bitmask (7 or 3) for modulo-CHARS_PER_QUAD tail checks
    static constexpr ULONG LANE_BITS_SHIFT     = (sizeof(TChar) == 1) ? 3 : 4;                        // Log2 of bits per lane (3 for 8-bit CHAR, 4 for 16-bit WCHAR)

    // 64-bit SWAR masks parameterized at compile time for 8x8-bit CHAR or 4x16-bit WCHAR
    static constexpr ULONG64 SWAR_ASCII_HIGH_MASK = (sizeof(TChar) == 1) // Masks all non-ASCII bits (>= 0x80) across all lanes in a 64-bit register
        ? 0x8080808080808080ULL
        : 0xFF80FF80FF80FF80ULL;

    static constexpr ULONG64 SWAR_LANE_ONES       = (sizeof(TChar) == 1) // Multiplier containing 1 in the LSB of each lane for broadcasting a TChar
        ? 0x0101010101010101ULL
        : 0x0001000100010001ULL;

    static constexpr ULONG64 SWAR_LANE_MSB_MASK   = (sizeof(TChar) == 1) // Masks the most significant bit (MSB) of each lane for zero-lane detection
        ? 0x8080808080808080ULL
        : 0x8000800080008000ULL;

    // Pattern syntax & path separator character constants for TChar
    static constexpr TChar kStar      = static_cast<TChar>('*');  // Zero-or-more wildcard operator character
    static constexpr TChar kQuestion  = static_cast<TChar>('?');  // Single-character wildcard operator character
    static constexpr TChar kEscape    = static_cast<TChar>('|');  // Escape prefix character for literal '*', '?', and '|'
    static constexpr TChar kBackslash = static_cast<TChar>('\\'); // Path segment separator boundary for SCOPE_PATH_SEGMENT

    // ---------------------------------------------------------------------------------
    // Stores uncompiled pattern metadata added via AddPattern().
    // ---------------------------------------------------------------------------------
    struct PATTERN_ENTRY
    {
        TChar*          pszPattern; // Non-paged pool buffer holding the (optionally case-folded) pattern string
        ULONG           ulLength;   // Length of pszPattern in TChar elements (excluding any null terminator)
        WILD_CARD_SCOPE eScope;     // Boundary behavior for '*' and '?' wildcards within this pattern
        TContext        Context;    // Caller-supplied payload returned when this pattern matches
    };

    // ---------------------------------------------------------------------------------
    // Compile-time Trie node used to deduplicate shared pattern prefixes.
    // ---------------------------------------------------------------------------------
    struct TRIE_NODE
    {
        Op              eOp;                 // State transition opcode (Literal, Any, Star, or Accept)
        WILD_CARD_SCOPE eScope;              // Wildcard boundary scope (used for Op::Any and Op::Star)
        UINT8           ucFlags;             // Transient compile-time flags (TRIE_FLAG_*)
        TChar           chLiteral;           // Target character code point (used when eOp == Op::Literal)
        ULONG           ulFirstChild;        // Index of first child node in pTrieNodes, or MAXULONG if leaf
        ULONG           ulNextSibling;       // Index of next sibling node under the same parent, or MAXULONG
        ULONG           ulFirstMatchIdx;     // Head index in pMatchLinks if accepting state, or MAXULONG
        ULONG           ulStateIdx;          // Assigned NFA state index (0..MAX_INSTRUCTIONS-1), or MAXULONG if omitted; transiently stores match list tail during BuildPrefixTrie
        ULONG           ulCompressedEndNode; // Final Trie node of a Radix-compressed deterministic chain, or MAXULONG if uncompressed
    };

    // ---------------------------------------------------------------------------------
    // Singly-linked list node mapping an accepting NFA state directly to one or more
    // caller-supplied pattern contexts (supports identical patterns with distinct IDs).
    // Inlines TContext to eliminate secondary pointer chases into m_pPatterns.
    // ---------------------------------------------------------------------------------
    struct MATCH_LINK_NODE
    {
        TContext Context;        // Inlined caller context for a pattern terminating at this accepting state
        ULONG    ulNextMatchIdx; // Next index in pMatchLinks sharing the same accepting state, or MAXULONG
    };

    // ---------------------------------------------------------------------------------
    // Compact 16-byte overflow transition descriptor used when a branching Trie state's
    // epsilon-closure spans across multiple 64-bit state words (4 entries per cache line).
    // ---------------------------------------------------------------------------------
    struct EXTRA_TARGET_WORD
    {
        ULONG64 ullTargetBits; // 64-bit mask of target states to activate within ulTargetWord
        ULONG   ulTargetWord;  // Destination 64-bit state word index (0..ulStateWords64-1)
    };

    static_assert(sizeof(EXTRA_TARGET_WORD) == 16,
                  "EXTRA_TARGET_WORD must pack to 16 bytes.");

    // ---------------------------------------------------------------------------------
    // Hot 16-byte compiled NFA instruction describing a single state's outgoing
    // epsilon-closed transition bitmask (packs 4 instructions per 64-byte cache line).
    // ---------------------------------------------------------------------------------
    struct NFA_INSTRUCTION
    {
        ULONG64 ullTargetBits; // Primary 64-bit transition bitmask applied to state word usTargetWord
        ULONG   ulExtraOffset; // Base index into pExtraTargets; bit 31 stores NFA_INST_LITERAL_RUN_FLAG (low 31 bits index pLiteralRunDescs)
        USHORT  usTargetWord;  // Primary destination 64-bit state word index, or MAXUSHORT if dead-end/terminal/Radix-head
        USHORT  usExtraCount;  // Number of additional overflow target words in pExtraTargets
    };

    static_assert(sizeof(NFA_INSTRUCTION) == 16,
                  "NFA_INSTRUCTION must pack to 16 bytes.");

    // ---------------------------------------------------------------------------------
    // Compact 24-byte literal-run descriptor indexed by the lower 31 bits of
    // NFA_INSTRUCTION::ulExtraOffset whenever NFA_INST_LITERAL_RUN_FLAG is set.
    // Inlines the chain end state's outgoing NFA_INSTRUCTION so literal-run dispatch
    // resolves both the run slice and post-run transition from a single entry without
    // touching pStateMetadata or pInstructions[endState].
    // ---------------------------------------------------------------------------------
    struct LITERAL_RUN_DESC
    {
        NFA_INSTRUCTION EndInst;     // Outgoing transition of the chain's final state (16 bytes)
        ULONG           ulRunOffset; // Starting character offset of the unbranched literal chain in pszLiteralRuns
        ULONG           ulRunLength; // Remaining length in TChars of the unbranched literal run
    };

    static_assert(sizeof(LITERAL_RUN_DESC) == 24,
                  "LITERAL_RUN_DESC must pack to 24 bytes.");

    // ---------------------------------------------------------------------------------
    // Compact 8-byte cold per-state metadata accessed only during non-ASCII literal
    // filtering, dynamic Word-0 steady-state analysis, or match harvest.
    // ---------------------------------------------------------------------------------
    struct NFA_STATE_METADATA
    {
        ULONG ulFirstMatchIdx;   // Head index into pMatchLinks if this state is accepting, else MAXULONG
        TChar chLiteral;         // Expected literal character (when eOp == Op::Literal)
        Op    eOp;               // State operation type (Literal, Any, Star, or Accept)
        UINT8 ucDomWord0StarBit; // Nearest post-dominating Word-0 SCOPE_DEFAULT Op::Star bit (< 64), or 0xFF if none
    };

    static_assert(sizeof(NFA_STATE_METADATA) == 8,
                  "NFA_STATE_METADATA must pack to 8 bytes.");

    // ---------------------------------------------------------------------------------
    // Per-64-state-word SWAR filter table allowing all 64 states in a word to be
    // evaluated for character compatibility in a single 64-bit bitwise AND.
    // ---------------------------------------------------------------------------------
    struct WORD_SWAR_FILTER
    {
        ULONG64 ullAsciiMatchMask[128];   // Exact matching state bits for ASCII 0x00..0x7F
        ULONG64 ullNonAsciiWildcardMask;  // Op::Star / Op::Any states with valid targets
        ULONG64 ullNonAsciiLiteralMask;   // Op::Literal states with chLiteral >= 0x80
    };

    // ---------------------------------------------------------------------------------
    // Per-start-offset descriptor for compile-time stripped leading-'?' patterns.
    // Provides an O(1) 128-bit pre-folded ASCII first-character reject mask so
    // non-matching start offsets reject in ~1-2 cycles without entering the VM or
    // acquiring Path B's scratch latch.
    // ---------------------------------------------------------------------------------
    struct STRIPPED_START_INFO
    {
        ULONG64 ullFirstAsciiMaskLo; // Pre-folded ASCII 0..63 first-character mask for patterns at ucStartChars
        ULONG64 ullFirstAsciiMaskHi; // Pre-folded ASCII 64..127 first-character mask for patterns at ucStartChars
        UINT8   ucStartChars;        // Number of leading '?' characters stripped (1..63)
        BOOLEAN bHasDefaultPattern;  // TRUE if any stripped pattern at this start uses SCOPE_DEFAULT
        BOOLEAN bHasPathSegPattern;  // TRUE if any stripped pattern at this start uses SCOPE_PATH_SEGMENT
        BOOLEAN bCanAcceptAtStart;   // TRUE if a pure "??..." or "?*..." pattern at this start can accept at cchPos == cchLen
        BOOLEAN bHasNonAsciiStart;   // TRUE if any stripped pattern at this start can match a character >= 0x80 at ucStartChars
    };

    // ---------------------------------------------------------------------------------
    // Compact per-call stack cache eliminating repeated Word-0 dynamic steady-state
    // analysis when the VM repeatedly re-enters the same steady state.
    // Keeps ullLastNotSteadyWord0 separate so transient post-hit states never evict
    // the pinned steady-state classification. Only the two sentinel keys (16 bytes)
    // are zeroed on VM entry; remaining fields are populated on cache miss by
    // ClassifyWord0DynamicSteadyState before use (ullStates0 is strictly non-zero).
    // ---------------------------------------------------------------------------------
    struct WORD0_DYNAMIC_SKIP_CACHE
    {
        ULONG64         ullCachedSteadyWord0;  // Last classified self-sustained Word-0 bitmask (0 = empty sentinel)
        ULONG64         ullLastNotSteadyWord0; // Last non-steady Word-0 bitmask for O(1) transient fast-reject
        ULONG64         ullExitStateMask;      // Unpruned Word-0 non-star states transitioning outside ullCachedSteadyWord0
        ULONG64         ullExitBroadcast1;     // Broadcast 1st literal exit (valid strictly when eKind == DualBroadcast)
        ULONG64         ullExitBroadcast2;     // Broadcast 2nd literal exit (valid strictly when eKind == DualBroadcast)
        DynamicSkipKind eKind;                 // Active skip strategy for ullCachedSteadyWord0

        __forceinline WORD0_DYNAMIC_SKIP_CACHE() noexcept
            : ullCachedSteadyWord0(0),
              ullLastNotSteadyWord0(0)
        {
        }
    };

    // ---------------------------------------------------------------------------------
    // Trivial, implicit-lifetime compiled NFA runtime state block.
    // Embedded inline for m_PrimaryEngine and allocated via ExAllocatePool2 (zero
    // new/delete) for m_pStarEngine when mixed anchored + leading-'*' sets are split.
    // Fields are ordered strictly by access heat so Path A and Path B hot pointers
    // (including pulScratchStateBuffer and ulInitialSuperMask) pack into the first
    // 64 bytes while cold root-'*' LUT fields sit behind them before the latch pad.
    // ---------------------------------------------------------------------------------
    struct NFA_ENGINE_DATA
    {
        // Engine Cache Line 0 (64 bytes): Hottest Path A & Path B VM execution fields
        ULONG               ulStateWords64;              // Number of 64-bit state words required for all compiled states
        ULONG               ulPrefixLength;              // Length in TChars of shared anchored root literal prefix (if >= CHARS_PER_QUAD)
        NFA_INSTRUCTION*    pInstructions;               // Non-paged array of hot 16-byte compiled state instructions
        WORD_SWAR_FILTER*   pWordFilters;                // Non-paged array of per-word 64-bit SWAR character compatibility filters
        EXTRA_TARGET_WORD*  pExtraTargets;               // Non-paged array of overflow transition descriptors for multi-word closures
        ULONG64*            pulInitialStates;            // Consolidated non-paged buffer: InitialStates[W] + AcceptStates[W] + InitialWordsMask[M]
        ULONG64*            pulScratchStateBuffer;       // Pre-zeroed non-paged interleaved scratch buffer ([WordsMask | States] x 2) for Path B (> 64 words)
        ULONG64             ulInitialSuperMask;          // Initial 3rd-level supermask indicating non-zero words in InitialWordsMask
        TChar*              pszLiteralRuns;              // Non-paged contiguous character buffer storing root prefix and mid-Trie literal runs

        // Engine Cache Line 1 (64 bytes): Literal-run descriptors, harvest metadata & Word-0 SWAR masks
        LITERAL_RUN_DESC*   pLiteralRunDescs;            // Non-paged front-loaded 24-byte literal-run descriptors (chain heads + sparse checkpoints)
        NFA_STATE_METADATA* pStateMetadata;              // Non-paged array of cold 8-byte per-state metadata
        MATCH_LINK_NODE*    pMatchLinks;                 // Non-paged linked-list array mapping accepting states to pattern contexts
        UINT8*              pMatchStartReqs;             // Non-paged per-match start offset (bits 0..5) + PathSegment flag (bit 6); NULL if no leading '?' stripped
        ULONG64             ullSteadyStateWord0;         // Precomputed Word-0 state bitmask for root '*' steady-state skipping (0 if disabled)
        ULONG64             ullWord0DefaultStarMask;     // Bitmask of Word-0 SCOPE_DEFAULT Op::Star states whose closure stays entirely in Word 0
        ULONG64             ullWord0PermanentAcceptMask; // Bitmask of un-killable Word-0 SCOPE_DEFAULT Op::Star accepting states for MatchFirst early-exit
        ULONG64             ullStarExitBroadcast1;       // First literal exit character broadcast across all lanes of a 64-bit register

        // Engine Cache Line 2 (cold): Secondary root '*' digraph / 16-byte next-char LUT fields
        ULONG64             ullStarExitBroadcast2;       // Second literal exit character (DualBroadcast) or 2nd digraph char (SingleExitWithNextChar)
        UCHAR               ucRootStarNextLut[16];       // 16-byte ASCII nibble LUT for 2nd-character prefiltering in SingleExitWithNextLut mode
        RootSteadyStateKind eRootSteadyStateKind;        // Active precomputed root '*' steady-state skipping strategy
        BOOLEAN             bRootStarNextStopOnNonAscii; // TRUE if SingleExitWithNextLut must stop on non-ASCII 2nd characters (>= 0x80)

        // Padding separating lScratchBufferInUse from all hot read-only fields above by
        // at least one full SYSTEM_CACHE_ALIGNMENT_SIZE (64 B on x64, 128 B on ARM64)
        // without raising alignof(KmWildcardNfa) above 16-byte ExAllocatePool2 guarantees.
        UCHAR               ucScratchLatchPad[SYSTEM_CACHE_ALIGNMENT_SIZE];
        LONG                lScratchBufferInUse;         // Atomic latch (0 = free, 1 = acquired) accessed strictly via InterlockedCompareExchangeAcquire / WriteRelease
    };

    static_assert(__is_trivially_constructible(NFA_ENGINE_DATA) &&
                  __is_trivially_copyable(NFA_ENGINE_DATA) &&
                  __is_trivially_destructible(NFA_ENGINE_DATA),
                  "NFA_ENGINE_DATA must remain trivial so ExAllocatePool2/ExFreePoolWithTag require no new/delete.");

private:

    // Cache Line 0: Hot read-only VM dispatch flags, partitioned engine & stripped-start pointers
    BOOLEAN                  m_bCaseInsensitive;     // TRUE if pattern and input matching are case-insensitive
    BOOLEAN                  m_bCompiled;            // Acquire/Release flag indicating runtime NFA tables are valid
    BOOLEAN                  m_bUseExtendedDispatch; // TRUE iff m_pStarEngine != NULL or m_ucStrippedStartCount > 0 (avoids indirect kCFG calls)
    BOOLEAN                  m_bHasStart0Patterns;   // TRUE if any pattern in m_PrimaryEngine starts at offset 0 (used when m_ucStrippedStartCount > 0)
    UINT8                    m_ucStrippedStartCount; // Number of distinct stripped leading-'?' start offsets (0..MAX_STRIPPED_STARTS)
    mutable NFA_ENGINE_DATA* m_pStarEngine;          // Non-paged partitioned sub-engine for leading-'*' patterns in mixed sets (NULL if inactive)
    STRIPPED_START_INFO*     m_pStrippedStarts;      // Non-paged ascending-sorted descriptors for stripped leading-'?' patterns (NULL if inactive)

    // Primary compiled NFA engine embedded inline (hot read-only tables followed by cache-line-isolated Path B scratch latch)
    mutable NFA_ENGINE_DATA  m_PrimaryEngine;

    // Cold pattern-staging metadata (never accessed during MatchFirst / MatchAll)
    PATTERN_ENTRY*           m_pPatterns;            // Dynamically resized non-paged array of staged pattern entries
    ULONG                    m_ulPatternCount;       // Current number of patterns registered via AddPattern()
    ULONG                    m_ulPatternCapacity;    // Allocated capacity (in entries) of m_pPatterns

private:

    // ---------------------------------------------------------------------------------
    // Returns the number of 64-bit hierarchy mask words required to track ulStateWords64.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG GetActiveMaskWords64(_In_ const NFA_ENGINE_DATA* __restrict pEngine) noexcept
    {
        // Divide by 64 rounding up: each 2nd-level mask word tracks 64 state words
        return (pEngine->ulStateWords64 + 63UL) >> 6;
    }

    // ---------------------------------------------------------------------------------
    // Returns a pointer to the accepting-state bitvector stored immediately after
    // the initial-state bitvector in the consolidated pulInitialStates allocation.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG64* GetAcceptStates(_In_ const NFA_ENGINE_DATA* __restrict pEngine) noexcept
    {
        // AcceptStates occupies words [ulStateWords64 .. 2*ulStateWords64 - 1]
        return pEngine->pulInitialStates + pEngine->ulStateWords64;
    }

    // ---------------------------------------------------------------------------------
    // Returns a pointer to the 2-level initial active word mask array stored after
    // the accepting-state bitvector in the consolidated pulInitialStates allocation.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG64* GetInitialWordsMask(_In_ const NFA_ENGINE_DATA* __restrict pEngine) noexcept
    {
        // InitialWordsMask immediately follows InitialStates[W] and AcceptStates[W]
        return pEngine->pulInitialStates + (static_cast<SIZE_T>(pEngine->ulStateWords64) * 2);
    }

    // ---------------------------------------------------------------------------------
    // Returns TRUE if Word 0 is the sole initially active state word across all levels.
    // ---------------------------------------------------------------------------------
    static __forceinline BOOLEAN HasOnlyWord0InitialStates(_In_ const NFA_ENGINE_DATA* __restrict pEngine) noexcept
    {
        return (pEngine->ulInitialSuperMask == 1ULL && GetInitialWordsMask(pEngine)[0] == 1ULL);
    }

    // ---------------------------------------------------------------------------------
    // Zero-extends a TChar to ULONG (and ULONG64) without sign-extension.
    // Prevents signed 8-bit CHAR values >= 0x80 from sign-extending into negative
    // numbers during ASCII table bounds checks or 64-bit SWAR lane shifts/broadcasts.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG CharToUlong(_In_ TChar ch) noexcept
    {
        if constexpr (sizeof(TChar) == 1)
        {
            // Cast via unsigned 8-bit UCHAR first to suppress sign-extension of high ASCII/ANSI bytes
            return static_cast<ULONG>(static_cast<UCHAR>(ch));
        }
        else
        {
            // Cast via unsigned 16-bit USHORT to guarantee zero-extension
            return static_cast<ULONG>(static_cast<USHORT>(ch));
        }
    }

    static __forceinline ULONG64 CharToUint64(_In_ TChar ch) noexcept
    {
        return static_cast<ULONG64>(CharToUlong(ch));
    }

    // ---------------------------------------------------------------------------------
    // Performs an unaligned-safe 64-bit (4-WCHAR or 8-CHAR) load directly into a
    // register. Compiles down to a single 64-bit MOV instruction on x64/ARM64.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG64 Read64Safe(_In_reads_(CHARS_PER_QUAD) const TChar* psz) noexcept
    {
        ULONG64 ullQuad = 0;
        // RtlCopyMemory avoids undefined behavior from unaligned pointer dereferences
        RtlCopyMemory(&ullQuad, psz, sizeof(ULONG64));
        return ullQuad;
    }

    // ---------------------------------------------------------------------------------
    // Fast inline character uppercase helper modeled after KmStringPatternMatchDetail.
    // Differentiates at compile-time between 8-bit CHAR and 16-bit WCHAR:
    //   - 8-bit CHAR : Pure branchless ASCII evaluation, safe at DISPATCH_LEVEL.
    //   - 16-bit WCHAR: Branchless ASCII fast-path for <= 127; falls back to
    //                   RtlUpcaseUnicodeChar for >= 0x80 (requires < DISPATCH_LEVEL).
    // ---------------------------------------------------------------------------------
    static __forceinline TChar UpcaseChar(_In_ TChar ch) noexcept
    {
        if constexpr (sizeof(TChar) == 1)
        {
            // Pure inline branchless evaluation for 8-bit characters; bypasses
            // RtlUpperChar entirely to guarantee safe execution at DISPATCH_LEVEL.
            UCHAR uc = static_cast<UCHAR>(ch);
            return static_cast<TChar>(uc - ((uc >= 'a' && uc <= 'z') << 5));
        }
        else
        {
            // Fast-path branchless ASCII check for 16-bit WCHAR
            USHORT us = static_cast<USHORT>(ch);
            if (us <= 127)
            {
                return static_cast<TChar>(us - ((us >= L'a' && us <= L'z') << 5));
            }

#if DBG
            // Case-insensitive Unicode translation requires NLS tables mapped at < DISPATCH_LEVEL
            ASSERTMSG("Case-insensitive Unicode Match called at DISPATCH_LEVEL or above",
                      KeGetCurrentIrql() < DISPATCH_LEVEL);
#endif
            // Guard against paging faults in release builds if invoked at >= DISPATCH_LEVEL
            if (KeGetCurrentIrql() >= DISPATCH_LEVEL)
            {
                return ch;
            }

            return static_cast<TChar>(RtlUpcaseUnicodeChar(static_cast<WCHAR>(ch)));
        }
    }

    // ---------------------------------------------------------------------------------
    // Checks if an entire 64-bit SWAR block (8 CHARs or 4 WCHARs) is purely ASCII.
    // Enables bypassing per-lane RtlUpcaseUnicodeChar evaluation for pure ASCII text.
    // ---------------------------------------------------------------------------------
    static __forceinline BOOLEAN IsAsciiSwar(_In_ ULONG64 ullQuad) noexcept
    {
        // Any code point >= 0x80 sets at least one bit covered by SWAR_ASCII_HIGH_MASK
        return (ullQuad & SWAR_ASCII_HIGH_MASK) == 0;
    }

    // ---------------------------------------------------------------------------------
    // Case-folds a purely ASCII 64-bit SWAR block (8 CHARs or 4 WCHARs) inline via
    // universal branchless bitwise range arithmetic.
    //
    // By strictly targeting the lower byte of every lane, this routine completely
    // bypasses 16-bit WCHAR carry dependencies. Because the text is guaranteed to be
    // pure ASCII (IsAsciiSwar == TRUE), the upper byte of a WCHAR is ALWAYS 0x00 and
    // immune to 0x1F additions breaching the 0x80 bit barrier.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG64 ToUpperSwar(_In_ ULONG64 ullQuad) noexcept
    {
        ULONG64 ullGeA     = ullQuad + 0x1F1F1F1F1F1F1F1FULL; // 0x80 - 'a'
        ULONG64 ullGtZ     = ullQuad + 0x0505050505050505ULL; // 0x80 - '{'
        // Bit 7 of each byte is set iff the byte is >= 'a' (0x61) and <= 'z' (0x7A)
        ULONG64 ullIsLower = (ullGeA & ~ullGtZ) & 0x8080808080808080ULL;

        // Shift the 0x80 bit right by 2 to get 0x20 ('a' - 'A') and XOR to case-fold
        return ullQuad ^ (ullIsLower >> 2);
    }

    // ---------------------------------------------------------------------------------
    // Unrolled slow-path evaluation fallback for SWAR blocks containing non-ASCII code
    // points. Excluded from inline to preserve L1 cache density in the critical path.
    // ---------------------------------------------------------------------------------
    static __declspec(noinline) ULONG64 SwarUpcaseQuadFallback(_In_ ULONG64 ullQuad) noexcept
    {
        ULONG64 ullFolded = 0;

        if constexpr (sizeof(TChar) == 1)
        {
            // Extract, upcase, and repack each of the 8 byte lanes individually
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>(ullQuad & 0xFF))) << 0);
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>((ullQuad >> 8) & 0xFF))) << 8);
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>((ullQuad >> 16) & 0xFF))) << 16);
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>((ullQuad >> 24) & 0xFF))) << 24);
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>((ullQuad >> 32) & 0xFF))) << 32);
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>((ullQuad >> 40) & 0xFF))) << 40);
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>((ullQuad >> 48) & 0xFF))) << 48);
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>((ullQuad >> 56) & 0xFF))) << 56);
        }
        else
        {
            // Extract, upcase (via NLS table for >= 0x80), and repack each of the 4 WCHAR lanes
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>(ullQuad & 0xFFFF))) << 0);
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>((ullQuad >> 16) & 0xFFFF))) << 16);
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>((ullQuad >> 32) & 0xFFFF))) << 32);
            ullFolded |= (CharToUint64(UpcaseChar(static_cast<TChar>((ullQuad >> 48) & 0xFFFF))) << 48);
        }

        return ullFolded;
    }

    // ---------------------------------------------------------------------------------
    // SWAR Optimization 1: Upcases a 64-bit block of CHARS_PER_QUAD characters (8 CHARs
    // or 4 WCHARs) simultaneously in-register when all lanes are ASCII.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG64 SwarUpcaseQuad(_In_ ULONG64 ullQuad) noexcept
    {
        // Fast path: branchless in-register case-folding when all lanes are standard ASCII
        if (IsAsciiSwar(ullQuad)) [[likely]]
        {
            return ToUpperSwar(ullQuad);
        }

        // Slow path: per-lane evaluation for blocks containing code points >= 0x80
        return SwarUpcaseQuadFallback(ullQuad);
    }

    // ---------------------------------------------------------------------------------
    // Loads CHARS_PER_QUAD characters (64 bits) from psz and applies SWAR case-folding
    // at compile time when bCaseInsensitive is TRUE.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    static __forceinline ULONG64 ReadNormalizedQuad(_In_reads_(CHARS_PER_QUAD) const TChar* psz) noexcept
    {
        ULONG64 ullQuad = Read64Safe(psz);
        if constexpr (bCaseInsensitive)
        {
            return SwarUpcaseQuad(ullQuad);
        }
        else
        {
            return ullQuad;
        }
    }

    // ---------------------------------------------------------------------------------
    // SWAR Optimization 1B: Upcases an arbitrary-length TChar buffer into a destination
    // buffer CHARS_PER_QUAD characters (64 bits) at a time during pattern staging.
    // ---------------------------------------------------------------------------------
    static __forceinline VOID SwarUpcaseBuffer(_Out_writes_(cchCount) TChar* __restrict       pDst,
                                               _In_reads_(cchCount)   const TChar* __restrict pSrc,
                                               _In_                   size_t                  cchCount) noexcept
    {
        size_t i = 0;

        // Bulk 64-bit SWAR loop processing CHARS_PER_QUAD characters per iteration
        for (; i + CHARS_PER_QUAD <= cchCount; i += CHARS_PER_QUAD)
        {
            ULONG64 ullQuad = SwarUpcaseQuad(Read64Safe(pSrc + i));
            RtlCopyMemory(pDst + i, &ullQuad, sizeof(ULONG64));
        }

        // Scalar tail loop for remaining (cchCount % CHARS_PER_QUAD) characters
        for (; i < cchCount; i++)
        {
            pDst[i] = UpcaseChar(pSrc[i]);
        }
    }

    // ---------------------------------------------------------------------------------
    // Computes single-op bit-5 ASCII case-folding mask and lowercase target for an
    // uppercased character. For ASCII 'A'..'Z', ((x | 0x20) == (chUpper | 0x20))
    // matches strictly chUpper and its lowercase counterpart with zero false positives
    // across all 256 CHAR and 65,536 WCHAR code values.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    static __forceinline VOID ComputeAsciiCaseMaskAndTarget(_In_  TChar  chUpper,
                                                            _Out_ TChar& rchMask,
                                                            _Out_ TChar& rchTarget) noexcept
    {
        if constexpr (bCaseInsensitive)
        {
            ULONG ulCode = CharToUlong(chUpper);
            if (ulCode >= 'A' && ulCode <= 'Z')
            {
                rchMask   = static_cast<TChar>(0x20);
                rchTarget = static_cast<TChar>(ulCode | 0x20);
                return;
            }
        }

        rchMask   = 0;
        rchTarget = chUpper;
    }

    // ---------------------------------------------------------------------------------
    // Mycroft zero-lane detector: sets the MSB of the lowest zero lane in ullVal
    // (0 if no lane is zero; _BitScanForward64 shifted right by LANE_BITS_SHIFT yields
    // the exact 0..(CHARS_PER_QUAD-1) lane index).
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG64 SwarHasZeroLane64(_In_ ULONG64 ullVal) noexcept
    {
        return ((ullVal - SWAR_LANE_ONES) & ~ullVal & SWAR_LANE_MSB_MASK);
    }

    // ---------------------------------------------------------------------------------
    // SWAR Optimization 2: Tests whether any of the CHARS_PER_QUAD lanes (8 CHARs or
    // 4 WCHARs) in ullQuad matches the broadcast character in ullBroadcastChar
    // (CharToUint64(ch) * SWAR_LANE_ONES).
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG64 SwarHasChar64(_In_ ULONG64 ullQuad,
                                               _In_ ULONG64 ullBroadcastChar) noexcept
    {
        // XOR produces 0 in any lane matching ullBroadcastChar.
        // Mycroft zero-byte/zero-short detection sets the MSB of the first zero lane.
        return SwarHasZeroLane64(ullQuad ^ ullBroadcastChar);
    }

    // ---------------------------------------------------------------------------------
    // Sets the exact bit(s) in a 16-byte ASCII nibble LUT (16 bytes x 8 bits = 128 bits)
    // for an ASCII code point (< 0x80), mirroring 'A'..'Z' to 'a'..'z' when
    // bCaseInsensitive is TRUE.
    // ---------------------------------------------------------------------------------
    static __forceinline VOID AddAsciiCodeToNibbleLut16(_Inout_updates_(16) UCHAR* __restrict pucLut16,
                                                        _In_                ULONG             ulCode,
                                                        _In_                BOOLEAN           bCaseInsensitive) noexcept
    {
        pucLut16[ulCode & 0x0FUL] |= static_cast<UCHAR>(1U << (ulCode >> 4));

        if (bCaseInsensitive && ulCode >= 'A' && ulCode <= 'Z')
        {
            ULONG ulLower = ulCode + ('a' - 'A');
            pucLut16[ulLower & 0x0FUL] |= static_cast<UCHAR>(1U << (ulLower >> 4));
        }
    }

    // ---------------------------------------------------------------------------------
    // Tests a 2nd character against a 16-byte ASCII nibble LUT in SingleExitWithNextLut
    // mode, returning bStopOnNonAscii if chNext is >= 0x80.
    // ---------------------------------------------------------------------------------
    static __forceinline BOOLEAN MatchesNextLut16(_In_           TChar        chNext,
                                                  _In_reads_(16) const UCHAR* pucLut16,
                                                  _In_           BOOLEAN      bStopOnNonAscii) noexcept
    {
        ULONG ulCode = CharToUlong(chNext);
        if (ulCode < 0x80UL)
        {
            return ((pucLut16[ulCode & 0x0FUL] >> (ulCode >> 4)) & 1U) != 0;
        }

        return bStopOnNonAscii;
    }

    // ---------------------------------------------------------------------------------
    // Unified pure 64-bit SWAR scanning loop handling DualOr (1 or 2 literal exits),
    // NextChar (exact 2-char digraph across two overlapping 64-bit loads), and NextLut
    // (1st-char scan + 16-byte 2nd-char nibble LUT prefilter). Returns the updated
    // offset by value so callers never spill cchOffset to the stack.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive, SwarScanMode Mode>
    static __forceinline size_t SkipBroadcastSwar(_In_reads_(cchLen) const TChar* __restrict pszText,
                                                  _In_               size_t                  cchLen,
                                                  _In_               size_t                  cchOffset,
                                                  _In_               ULONG64                 ullExit1,
                                                  _In_               ULONG64                 ullExit2,
                                                  _In_reads_opt_(16) const UCHAR* __restrict pucNextLut16,
                                                  _In_               BOOLEAN                 bStopOnNonAscii2) noexcept
    {
        UNREFERENCED_PARAMETER(pucNextLut16);
        UNREFERENCED_PARAMETER(bStopOnNonAscii2);

        constexpr BOOLEAN bIsNextChar = (Mode == SwarScanMode::NextChar);
        constexpr BOOLEAN bIsDualOr   = (Mode == SwarScanMode::DualOr);
        constexpr size_t  cchGuard    = CHARS_PER_QUAD + ((Mode != SwarScanMode::DualOr) ? 1U : 0U);

        TChar chMask1   = 0;
        TChar chTarget1 = 0;
        TChar chMask2   = 0;
        TChar chTarget2 = 0;
        ComputeAsciiCaseMaskAndTarget<bCaseInsensitive>(static_cast<TChar>(ullExit1), chMask1, chTarget1);
        ComputeAsciiCaseMaskAndTarget<bCaseInsensitive>(static_cast<TChar>(ullExit2), chMask2, chTarget2);

        [[maybe_unused]] const ULONG64 ullMask1   = CharToUint64(chMask1)   * SWAR_LANE_ONES;
        [[maybe_unused]] const ULONG64 ullTarget1 = CharToUint64(chTarget1) * SWAR_LANE_ONES;
        [[maybe_unused]] const ULONG64 ullMask2   = CharToUint64(chMask2)   * SWAR_LANE_ONES;
        [[maybe_unused]] const ULONG64 ullTarget2 = CharToUint64(chTarget2) * SWAR_LANE_ONES;
        [[maybe_unused]] const BOOLEAN bHasTwo    = bIsDualOr && (ullExit1 != ullExit2);

        while (cchLen - cchOffset >= cchGuard)
        {
            ULONG64                  ullQ0   = Read64Safe(pszText + cchOffset);
            [[maybe_unused]] ULONG64 ullQ1   = 0ULL;
            ULONG64                  ullZero = 0ULL;

            if constexpr (bIsNextChar)
            {
                ullQ1 = Read64Safe(pszText + cchOffset + 1);
            }

            if constexpr (!bCaseInsensitive)
            {
                if constexpr (bIsNextChar)
                {
                    ullZero = SwarHasZeroLane64((ullQ0 ^ ullExit1) | (ullQ1 ^ ullExit2));
                }
                else
                {
                    ullZero = SwarHasChar64(ullQ0, ullExit1);
                    if constexpr (bIsDualOr)
                    {
                        if (bHasTwo)
                        {
                            ullZero |= SwarHasChar64(ullQ0, ullExit2);
                        }
                    }
                }
            }
            else if constexpr (sizeof(TChar) == 1)
            {
                // 8-bit CHAR folds strictly ASCII 'a'..'z' -> 100% branchless across all 256 byte values
                if constexpr (bIsNextChar)
                {
                    ullZero = SwarHasZeroLane64(((ullQ0 | ullMask1) ^ ullTarget1) | ((ullQ1 | ullMask2) ^ ullTarget2));
                }
                else
                {
                    ullZero = SwarHasZeroLane64((ullQ0 | ullMask1) ^ ullTarget1);
                    if constexpr (bIsDualOr)
                    {
                        if (bHasTwo)
                        {
                            ullZero |= SwarHasZeroLane64((ullQ0 | ullMask2) ^ ullTarget2);
                        }
                    }
                }
            }
            else if (IsAsciiSwar(bIsNextChar ? (ullQ0 | ullQ1) : ullQ0)) [[likely]]
            {
                if constexpr (bIsNextChar)
                {
                    ullZero = SwarHasZeroLane64(((ullQ0 | ullMask1) ^ ullTarget1) | ((ullQ1 | ullMask2) ^ ullTarget2));
                }
                else
                {
                    ullZero = SwarHasZeroLane64((ullQ0 | ullMask1) ^ ullTarget1);
                    if constexpr (bIsDualOr)
                    {
                        if (bHasTwo)
                        {
                            ullZero |= SwarHasZeroLane64((ullQ0 | ullMask2) ^ ullTarget2);
                        }
                    }
                }
            }
            else [[unlikely]]
            {
                ullQ0 = SwarUpcaseQuadFallback(ullQ0);
                if constexpr (bIsNextChar)
                {
                    ullQ1   = SwarUpcaseQuadFallback(ullQ1);
                    ullZero = SwarHasZeroLane64((ullQ0 ^ ullExit1) | (ullQ1 ^ ullExit2));
                }
                else
                {
                    ullZero = SwarHasChar64(ullQ0, ullExit1);
                    if constexpr (bIsDualOr)
                    {
                        if (bHasTwo)
                        {
                            ullZero |= SwarHasChar64(ullQ0, ullExit2);
                        }
                    }
                }
            }

            // No lane matched; advance by a full 64-bit quad
            if (ullZero == 0)
            {
                cchOffset += CHARS_PER_QUAD;
                continue;
            }

            // Shifting the matching MSB bit position right by LANE_BITS_SHIFT
            // (>> 3 for 8-bit CHAR, >> 4 for 16-bit WCHAR) yields the exact lane offset.
            ULONG ulMatchBit = 0;
            _BitScanForward64(&ulMatchBit, ullZero);
            size_t cchLane = static_cast<size_t>(ulMatchBit >> LANE_BITS_SHIFT);

            if constexpr (Mode == SwarScanMode::NextLut)
            {
                if (MatchesNextLut16(pszText[cchOffset + cchLane + 1], pucNextLut16, bStopOnNonAscii2))
                {
                    return cchOffset + cchLane;
                }

                // Non-matching 2nd character: reject in-loop without waking the scalar VM
                cchOffset += cchLane + 1;
            }
            else
            {
                return cchOffset + cchLane;
            }
        }

        return cchOffset;
    }

    // ---------------------------------------------------------------------------------
    // SWAR Optimization 4: Filters a 64-bit active state word in O(1) time so that only
    // states matching ch and possessing valid outgoing transitions remain set.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG64 FilterActiveStatesSwar(_In_ const NFA_ENGINE_DATA* __restrict pEngine,
                                                        _In_ ULONG                             ulWordIdx,
                                                        _In_ ULONG64                           ulActiveStates,
                                                        _In_ TChar                             ch) noexcept
    {
        const WORD_SWAR_FILTER& __restrict rFilter = pEngine->pWordFilters[ulWordIdx];
        ULONG                              ulCode  = CharToUlong(ch);

        // O(1) bitmask lookup for all standard ASCII characters (0x00..0x7F)
        if (ulCode < 0x80UL)
        {
            return ulActiveStates & rFilter.ullAsciiMatchMask[ulCode];
        }

        // For non-ASCII characters (>= 0x80), all active wildcards automatically match
        // (since '\\' is not >= 0x80), and only non-ASCII literals need checking.
        ULONG64 ullResult      = ulActiveStates & rFilter.ullNonAsciiWildcardMask;
        ULONG64 ullLiteralCand = ulActiveStates & rFilter.ullNonAsciiLiteralMask;

        if (ullLiteralCand != 0)
        {
            const NFA_STATE_METADATA* __restrict pStateMetadata = pEngine->pStateMetadata;
            ULONG                                ulBaseStateIdx = ulWordIdx << 6;

            // Iterate over active non-ASCII literal states using Kernighan bit-clearing
            while (ullLiteralCand != 0)
            {
                ULONG ulBit = 0;
                _BitScanForward64(&ulBit, ullLiteralCand);
                ullLiteralCand &= (ullLiteralCand - 1);

                if (pStateMetadata[ulBaseStateIdx + ulBit].chLiteral == ch)
                {
                    ullResult |= (1ULL << ulBit);
                }
            }
        }

        return ullResult;
    }

    // ---------------------------------------------------------------------------------
    // Cold non-ASCII fallback for TryProbeQuadsSwar (precondition: !IsAsciiSwar(ullQuad)).
    // Outlined to keep L1 density high in the hot ASCII quad loop and lazily upcases
    // only WCHAR lanes >= 0x80 so an earlier ASCII hit never touches NLS tables.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    static __declspec(noinline) BOOLEAN FindFirstMatchingNonAsciiQuad(_In_  const NFA_ENGINE_DATA* __restrict pEngine,
                                                                      _In_  ULONG64                           ullQuad,
                                                                      _In_  ULONG64                           ullExitStateMask,
                                                                      _Out_ size_t* __restrict                pcchMatchedLane) noexcept
    {
        *pcchMatchedLane = 0;

        for (ULONG ulLane = 0; ulLane < CHARS_PER_QUAD; ulLane++)
        {
            TChar ch = 0;

            if constexpr (sizeof(TChar) == 1)
            {
                ch = static_cast<TChar>((ullQuad >> (ulLane << 3)) & 0xFFULL);
            }
            else
            {
                ch = static_cast<TChar>((ullQuad >> (ulLane << 4)) & 0xFFFFULL);
                if constexpr (bCaseInsensitive)
                {
                    if (static_cast<USHORT>(ch) >= 0x80U)
                    {
                        ch = UpcaseChar(ch);
                    }
                }
            }

            if (FilterActiveStatesSwar(pEngine, 0, ullExitStateMask, ch) != 0)
            {
                *pcchMatchedLane = ulLane;
                return TRUE;
            }
        }

        return FALSE;
    }

    // ---------------------------------------------------------------------------------
    // 1-branch-per-quad parallel ASCII SWAR filter for 3+ literal exits or Op::Any exits.
    // Loads all CHARS_PER_QUAD entries from ullAsciiMatchMask[128] in parallel and tests
    // their bitwise OR with a single branch on pure-ASCII quads.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    static __forceinline size_t TryProbeQuadsSwar(_In_               const NFA_ENGINE_DATA* __restrict pEngine,
                                                  _In_               ULONG64                           ullExitStateMask,
                                                  _In_reads_(cchLen) const TChar* __restrict           pszText,
                                                  _In_               size_t                            cchLen,
                                                  _In_               size_t                            cchOffset) noexcept
    {
        const ULONG64* __restrict pAsciiMasks = pEngine->pWordFilters[0].ullAsciiMatchMask;

        while (cchLen - cchOffset >= CHARS_PER_QUAD)
        {
            ULONG64 ullQuad = Read64Safe(pszText + cchOffset);

            if (IsAsciiSwar(ullQuad)) [[likely]]
            {
                // ASCII lanes (0x00..0x7F) are already case-folded inside ullAsciiMatchMask[128],
                // so ToUpperSwar is bypassed and all lanes evaluate with a single miss branch.
                // Masking with & 0x7FULL is identical under IsAsciiSwar and proves < 128 to PREfast.
                if constexpr (sizeof(TChar) == 2)
                {
                    ULONG64 ullM0 = pAsciiMasks[ ullQuad        & 0x7FULL];
                    ULONG64 ullM1 = pAsciiMasks[(ullQuad >> 16) & 0x7FULL];
                    ULONG64 ullM2 = pAsciiMasks[(ullQuad >> 32) & 0x7FULL];
                    ULONG64 ullM3 = pAsciiMasks[(ullQuad >> 48) & 0x7FULL];

                    if ((((ullM0 | ullM1) | (ullM2 | ullM3)) & ullExitStateMask) == 0)
                    {
                        cchOffset += 4;
                        continue;
                    }

                    if ((ullM0 & ullExitStateMask) != 0) return cchOffset;
                    if ((ullM1 & ullExitStateMask) != 0) return cchOffset + 1;
                    if ((ullM2 & ullExitStateMask) != 0) return cchOffset + 2;
                    return cchOffset + 3;
                }
                else
                {
                    ULONG64 ullCombined =
                        pAsciiMasks[ ullQuad        & 0x7FULL] | pAsciiMasks[(ullQuad >> 8)  & 0x7FULL] |
                        pAsciiMasks[(ullQuad >> 16) & 0x7FULL] | pAsciiMasks[(ullQuad >> 24) & 0x7FULL] |
                        pAsciiMasks[(ullQuad >> 32) & 0x7FULL] | pAsciiMasks[(ullQuad >> 40) & 0x7FULL] |
                        pAsciiMasks[(ullQuad >> 48) & 0x7FULL] | pAsciiMasks[(ullQuad >> 56) & 0x7FULL];

                    if ((ullCombined & ullExitStateMask) == 0)
                    {
                        cchOffset += 8;
                        continue;
                    }

                    for (ULONG ulLane = 0; ulLane < 7; ulLane++)
                    {
                        if ((pAsciiMasks[(ullQuad >> (ulLane << 3)) & 0x7FULL] & ullExitStateMask) != 0)
                        {
                            return cchOffset + ulLane;
                        }
                    }

                    return cchOffset + 7;
                }
            }
            else [[unlikely]]
            {
                size_t cchHitLane = 0;
                if (FindFirstMatchingNonAsciiQuad<bCaseInsensitive>(pEngine, ullQuad, ullExitStateMask, &cchHitLane))
                {
                    return cchOffset + cchHitLane;
                }

                cchOffset += CHARS_PER_QUAD;
            }
        }

        return cchOffset;
    }

    // ---------------------------------------------------------------------------------
    // Cold dynamic Word-0 steady-state classifier populating WORD0_DYNAMIC_SKIP_CACHE
    // on cache miss. Keeps the hot TrySkipWord0SteadyStateSwar path compact and L1-dense.
    // Returns TRUE if ullStates0 is self-sustained; FALSE otherwise.
    // ---------------------------------------------------------------------------------
    static __declspec(noinline) BOOLEAN ClassifyWord0DynamicSteadyState(_In_    const NFA_ENGINE_DATA* __restrict pEngine,
                                                                        _In_    ULONG64                           ullStates0,
                                                                        _Inout_ WORD0_DYNAMIC_SKIP_CACHE&         rCache) noexcept
    {
        // Dynamic path: verify if ullStates0 is self-sustained by Word-0 Default '*' states.
        // A state word is self-sustained if the union of outgoing transitions from its
        // active WILD_CARD_SCOPE::SCOPE_DEFAULT Op::Star states equals ullStates0 itself.
        ULONG64 ullActiveStars = ullStates0 & pEngine->ullWord0DefaultStarMask;
        if (ullActiveStars == 0)
        {
            rCache.ullLastNotSteadyWord0 = ullStates0;
            return FALSE;
        }

        const NFA_INSTRUCTION* __restrict    pInstructions  = pEngine->pInstructions;
        const NFA_STATE_METADATA* __restrict pStateMetadata = pEngine->pStateMetadata;
        ULONG64                              ullSustained   = 0;
        ULONG64                              ullTempStars   = ullActiveStars;

        // Accumulate the union of all target states self-sustained by active Word-0 '*' states
        while (ullTempStars != 0)
        {
            ULONG ulStarBit = 0;
            _BitScanForward64(&ulStarBit, ullTempStars);
            ullTempStars &= (ullTempStars - 1);

            ullSustained |= pInstructions[ulStarBit].ullTargetBits;
        }

        // If any currently active state in Word 0 is not regenerated by the '*' loop, abort skip
        if (ullSustained != ullStates0)
        {
            rCache.ullLastNotSteadyWord0 = ullStates0;
            return FALSE;
        }

        // Identify non-star active states capable of transitioning outside ullStates0
        ULONG64 ullExitCandidates  = ullStates0 & ~ullActiveStars;
        ULONG64 ullExitStateMask   = 0;
        TChar   chExit1            = 0;
        TChar   chExit2            = 0;
        ULONG   ulDistinctLitExits = 0;
        BOOLEAN bAllExitLiterals   = TRUE;

        while (ullExitCandidates != 0)
        {
            ULONG ulBit = 0;
            _BitScanForward64(&ulBit, ullExitCandidates);
            ullExitCandidates &= (ullExitCandidates - 1);

            const NFA_INSTRUCTION& rInst = pInstructions[ulBit];
            if (rInst.usTargetWord == MAXUSHORT)
            {
                continue;
            }

            // Ignore states whose transitions remain completely inside ullStates0
            if (rInst.usExtraCount == 0 &&
                rInst.usTargetWord == 0 &&
                (rInst.ullTargetBits & ~ullStates0) == 0)
            {
                continue;
            }

            const NFA_STATE_METADATA& rMeta = pStateMetadata[ulBit];

            // Prune exits whose entire unbranched non-accepting subtree exclusively
            // leads to a Word-0 SCOPE_DEFAULT Op::Star state already permanently active.
            if (rMeta.ucDomWord0StarBit < 64 &&
                ((ullActiveStars & (1ULL << rMeta.ucDomWord0StarBit)) != 0))
            {
                continue;
            }

            ullExitStateMask |= (1ULL << ulBit);

            if (rMeta.eOp == Op::Literal)
            {
                // Deduplicate identical literal exit characters across multiple active '*' branches
                TChar ch = rMeta.chLiteral;
                if (ulDistinctLitExits == 0)
                {
                    chExit1            = ch;
                    ulDistinctLitExits = 1;
                }
                else if (ch != chExit1)
                {
                    if (ulDistinctLitExits == 1)
                    {
                        chExit2            = ch;
                        ulDistinctLitExits = 2;
                    }
                    else if (ch != chExit2)
                    {
                        ulDistinctLitExits = 3;
                    }
                }
            }
            else
            {
                bAllExitLiterals = FALSE;
            }
        }

        rCache.ullCachedSteadyWord0 = ullStates0;
        rCache.ullExitStateMask     = ullExitStateMask;

        // If no unpruned state can transition outside ullStates0, fast-forward to end of buffer
        if (ullExitStateMask == 0)
        {
            rCache.eKind = DynamicSkipKind::Absorbing;
            return TRUE;
        }

        // 1 or 2 distinct literal exit characters: use 64-bit SWAR broadcast lane detection
        if (bAllExitLiterals && (ulDistinctLitExits == 1 || ulDistinctLitExits == 2))
        {
            rCache.ullExitBroadcast1 = CharToUint64(chExit1) * SWAR_LANE_ONES;
            rCache.ullExitBroadcast2 = (ulDistinctLitExits == 2)
                ? (CharToUint64(chExit2) * SWAR_LANE_ONES)
                : rCache.ullExitBroadcast1;
            rCache.eKind             = DynamicSkipKind::DualBroadcast;
            return TRUE;
        }

        rCache.eKind = DynamicSkipKind::SwarFilter;
        return TRUE;
    }

    // ---------------------------------------------------------------------------------
    // Fast inline guard avoiding entering outlined TrySkipWord0SteadyStateSwar when no
    // Word-0 '*' is active, fewer than CHARS_PER_QUAD chars remain, or ullStates0 is a
    // known transient state. Computes ullDynamicStarMask lazily inside the Word-0-only
    // branch so Path A/B loops do not pin an extra callee-saved register for it.
    // Uncached dynamic classification requires >= 64 remaining chars to amortize.
    // ---------------------------------------------------------------------------------
    static __forceinline BOOLEAN CanTryWord0SteadySkip(_In_ const NFA_ENGINE_DATA* __restrict pEngine,
                                                       _In_ ULONG64                           ullStates0,
                                                       _In_ size_t                            cchOffset,
                                                       _In_ size_t                            cchLen,
                                                       _In_ const WORD0_DYNAMIC_SKIP_CACHE&   rCache) noexcept
    {
        constexpr size_t DYNAMIC_SKIP_MIN_CHARS = 64;

        // Mask out root steady-state '*' so transient post-hit states never enter dynamic classification
        ULONG64 ullSteadyWord0     = pEngine->ullSteadyStateWord0;
        ULONG64 ullDynamicStarMask = pEngine->ullWord0DefaultStarMask & ~ullSteadyWord0;

        return (cchLen - cchOffset >= CHARS_PER_QUAD) &&
               (ullStates0 != rCache.ullLastNotSteadyWord0) &&
               (ullStates0 == ullSteadyWord0 ||
                ((ullStates0 & ullDynamicStarMask) != 0 &&
                 (ullStates0 == rCache.ullCachedSteadyWord0 ||
                  (cchLen - cchOffset) >= DYNAMIC_SKIP_MIN_CHARS)));
    }

    // ---------------------------------------------------------------------------------
    // SWAR Optimization 2B: Performs register-direct 64-bit SWAR steady-state skipping
    // when only Word 0 is active. Supports both precomputed root '*' steady states
    // (2-char digraph, 16-byte next-LUT, dual-broadcast, parallel SWAR filter) and
    // stack-cached dynamic Word-0 steady states sustained by ullWord0DefaultStarMask.
    // Returns updated cchOffset by value so caller VM loops never take &cchOffset.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    static __declspec(noinline) size_t TrySkipWord0SteadyStateSwar(_In_               const NFA_ENGINE_DATA* __restrict pEngine,
                                                                   _In_               ULONG64                           ullStates0,
                                                                   _In_reads_(cchLen) const TChar* __restrict           pszText,
                                                                   _In_               size_t                            cchLen,
                                                                   _In_               size_t                            cchOffset,
                                                                   _Inout_            WORD0_DYNAMIC_SKIP_CACHE&         rCache) noexcept
    {
        DynamicSkipKind eActiveKind      = DynamicSkipKind::None;
        ULONG64         ullExitStateMask = 0;
        ULONG64         ullBroadcast1    = 0;
        ULONG64         ullBroadcast2    = 0;

        // Fast path 1: precomputed root '*' steady state.
        // Note: ullStates0 is guaranteed non-zero when Word 0 is active, and
        // ullSteadyStateWord0 is 0 unless root steady-state skipping is enabled.
        if (ullStates0 == pEngine->ullSteadyStateWord0)
        {
            if (pEngine->eRootSteadyStateKind == RootSteadyStateKind::SingleExitWithNextChar)
            {
                return SkipBroadcastSwar<bCaseInsensitive, SwarScanMode::NextChar>(pszText,
                                                                                   cchLen,
                                                                                   cchOffset,
                                                                                   pEngine->ullStarExitBroadcast1,
                                                                                   pEngine->ullStarExitBroadcast2,
                                                                                   NULL,
                                                                                   FALSE);
            }

            if (pEngine->eRootSteadyStateKind == RootSteadyStateKind::SingleExitWithNextLut)
            {
                return SkipBroadcastSwar<bCaseInsensitive, SwarScanMode::NextLut>(pszText,
                                                                                  cchLen,
                                                                                  cchOffset,
                                                                                  pEngine->ullStarExitBroadcast1,
                                                                                  pEngine->ullStarExitBroadcast1,
                                                                                  pEngine->ucRootStarNextLut,
                                                                                  pEngine->bRootStarNextStopOnNonAscii);
            }

            if (pEngine->eRootSteadyStateKind == RootSteadyStateKind::DualBroadcast)
            {
                eActiveKind   = DynamicSkipKind::DualBroadcast;
                ullBroadcast1 = pEngine->ullStarExitBroadcast1;
                ullBroadcast2 = pEngine->ullStarExitBroadcast2;
            }
            else if (pEngine->eRootSteadyStateKind == RootSteadyStateKind::SwarFilter)
            {
                eActiveKind      = DynamicSkipKind::SwarFilter;
                ullExitStateMask = pEngine->ullSteadyStateWord0 & ~pEngine->ullWord0DefaultStarMask;
            }
        }

        // Fast path 2: stack-cached dynamic Word-0 steady state; classify once on miss.
        // Only read mode-specific cache fields under their matching eActiveKind so
        // uninitialized slots in WORD0_DYNAMIC_SKIP_CACHE are never touched.
        if (eActiveKind == DynamicSkipKind::None)
        {
            if (ullStates0 != rCache.ullCachedSteadyWord0 &&
                !ClassifyWord0DynamicSteadyState(pEngine, ullStates0, rCache))
            {
                return cchOffset;
            }

            eActiveKind      = rCache.eKind;
            ullExitStateMask = rCache.ullExitStateMask;

            if (eActiveKind == DynamicSkipKind::DualBroadcast)
            {
                ullBroadcast1 = rCache.ullExitBroadcast1;
                ullBroadcast2 = rCache.ullExitBroadcast2;
            }
        }

        switch (eActiveKind)
        {
            case DynamicSkipKind::Absorbing:
                return cchLen;

            case DynamicSkipKind::DualBroadcast:
                return SkipBroadcastSwar<bCaseInsensitive, SwarScanMode::DualOr>(pszText,
                                                                                 cchLen,
                                                                                 cchOffset,
                                                                                 ullBroadcast1,
                                                                                 ullBroadcast2,
                                                                                 NULL,
                                                                                 FALSE);

            case DynamicSkipKind::SwarFilter:
                return TryProbeQuadsSwar<bCaseInsensitive>(pEngine,
                                                           ullExitStateMask,
                                                           pszText,
                                                           cchLen,
                                                           cchOffset);

            case DynamicSkipKind::None:
            default:
                return cchOffset;
        }
    }

    // ---------------------------------------------------------------------------------
    // Releases all non-paged runtime buffers owned by a single NFA_ENGINE_DATA block
    // and zeroes the entire struct cleanly.
    // ---------------------------------------------------------------------------------
    static VOID FreeEngineBuffers(_Inout_ NFA_ENGINE_DATA* __restrict pEngine) noexcept
    {
        if (pEngine->pInstructions != NULL)
        {
            ExFreePoolWithTag(pEngine->pInstructions, NFA_POOL_TAG);
        }

        if (pEngine->pStateMetadata != NULL)
        {
            ExFreePoolWithTag(pEngine->pStateMetadata, NFA_POOL_TAG);
        }

        if (pEngine->pWordFilters != NULL)
        {
            ExFreePoolWithTag(pEngine->pWordFilters, NFA_POOL_TAG);
        }

        if (pEngine->pExtraTargets != NULL)
        {
            ExFreePoolWithTag(pEngine->pExtraTargets, NFA_POOL_TAG);
        }

        if (pEngine->pMatchLinks != NULL)
        {
            ExFreePoolWithTag(pEngine->pMatchLinks, NFA_POOL_TAG);
        }

        if (pEngine->pMatchStartReqs != NULL)
        {
            ExFreePoolWithTag(pEngine->pMatchStartReqs, NFA_POOL_TAG);
        }

        if (pEngine->pulInitialStates != NULL)
        {
            ExFreePoolWithTag(pEngine->pulInitialStates, NFA_POOL_TAG);
        }

        if (pEngine->pszLiteralRuns != NULL)
        {
            ExFreePoolWithTag(pEngine->pszLiteralRuns, NFA_POOL_TAG);
        }

        if (pEngine->pLiteralRunDescs != NULL)
        {
            ExFreePoolWithTag(pEngine->pLiteralRunDescs, NFA_POOL_TAG);
        }

        if (pEngine->pulScratchStateBuffer != NULL)
        {
            ExFreePoolWithTag(pEngine->pulScratchStateBuffer, NFA_POOL_TAG);
        }

        // Reset all pointers, compiled execution scalars, SWAR masks, LUTs, and atomic latch
        RtlZeroMemory(pEngine, sizeof(NFA_ENGINE_DATA));
    }

    // ---------------------------------------------------------------------------------
    // Releases all buffers allocated during Compile() while preserving raw patterns.
    // ---------------------------------------------------------------------------------
    VOID FreeCompiledBuffers() noexcept
    {
        // Mark uncompiled with Release semantics before freeing underlying runtime tables
        WriteBooleanRelease(&m_bCompiled, FALSE);

        FreeEngineBuffers(&m_PrimaryEngine);

        if (m_pStarEngine != NULL)
        {
            FreeEngineBuffers(m_pStarEngine);
            ExFreePoolWithTag(m_pStarEngine, NFA_POOL_TAG);
            m_pStarEngine = NULL;
        }

        if (m_pStrippedStarts != NULL)
        {
            ExFreePoolWithTag(m_pStrippedStarts, NFA_POOL_TAG);
            m_pStrippedStarts = NULL;
        }

        m_bUseExtendedDispatch = FALSE;
        m_bHasStart0Patterns   = FALSE;
        m_ucStrippedStartCount = 0;
    }

    // ---------------------------------------------------------------------------------
    // Helper returning TRUE if a normalized pattern begins with an unescaped Op::Star.
    // Note: Escaped literal '*' starts with kEscape ('|') at index 0, never kStar.
    // ---------------------------------------------------------------------------------
    static __forceinline BOOLEAN IsPatternLeadingStar(_In_ const PATTERN_ENTRY& rEntry) noexcept
    {
        return (rEntry.ulLength > 0 && rEntry.pszPattern[0] == kStar);
    }

    // ---------------------------------------------------------------------------------
    // Counts consecutive leading unescaped '?' (Op::Any) tokens in a normalized pattern.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG CountPatternLeadingAny(_In_ const PATTERN_ENTRY& rEntry) noexcept
    {
        ULONG ulK = 0;
        while (ulK < rEntry.ulLength && rEntry.pszPattern[ulK] == kQuestion)
        {
            ulK++;
        }

        return ulK;
    }

    // ---------------------------------------------------------------------------------
    // Sets bit ulCode in the 128-bit ASCII first-character mask inside STRIPPED_START_INFO.
    // ---------------------------------------------------------------------------------
    static __forceinline VOID SetStrippedStartAsciiBit(_Inout_ STRIPPED_START_INFO& rInfo,
                                                       _In_    ULONG                ulCode) noexcept
    {
        if (ulCode < 64UL)
        {
            rInfo.ullFirstAsciiMaskLo |= (1ULL << ulCode);
        }
        else if (ulCode < 128UL)
        {
            rInfo.ullFirstAsciiMaskHi |= (1ULL << (ulCode - 64UL));
        }
    }

    // ---------------------------------------------------------------------------------
    // O(1) first-character prefilter for stripped leading-'?' start offsets.
    // Rejects non-matching start offsets in ~1-2 cycles without touching the NFA VM.
    // ---------------------------------------------------------------------------------
    static __forceinline BOOLEAN MatchesStrippedStartFirstChar(_In_ const STRIPPED_START_INFO& rInfo,
                                                               _In_ TChar                      ch) noexcept
    {
        ULONG ulCode = CharToUlong(ch);
        if (ulCode < 64UL)
        {
            return ((rInfo.ullFirstAsciiMaskLo >> ulCode) & 1ULL) != 0;
        }

        if (ulCode < 128UL)
        {
            return ((rInfo.ullFirstAsciiMaskHi >> (ulCode - 64UL)) & 1ULL) != 0;
        }

        return rInfo.bHasNonAsciiStart;
    }

    // ---------------------------------------------------------------------------------
    // Tests whether a stripped leading-'?' pattern requirement byte matches ulStartReqKey
    // (ignores VM_FLAG_MATCH_FIRST in bit 31 by masking bits 0..5 and bit 6 strictly).
    // ---------------------------------------------------------------------------------
    static __forceinline BOOLEAN MatchesStartRequirement(_In_ UINT8 ucReq,
                                                         _In_ ULONG ulStartReqKey) noexcept
    {
        return (static_cast<ULONG>(ucReq & MATCH_REQ_START_MASK) == (ulStartReqKey & MATCH_REQ_START_MASK)) &&
               ((static_cast<ULONG>(ucReq) & (ulStartReqKey & MATCH_REQ_PATH_SEG_BIT)) == 0);
    }

    // ---------------------------------------------------------------------------------
    // Analyzes a pattern subset at Compile() time to decide whether leading '?' tokens
    // should be stripped so remaining suffixes merge into one Radix-compressed Trie:
    //   - Uniform shared leading '?': all patterns share one k in [1..63] (even if the
    //     suffix starts with '*', unlocking root '*' SWAR skipping and Radix).
    //   - Mixed deterministic leading '?': no k == 0 pattern starts with '*', no
    //     stripped k > 0 suffix starts with '*', all leading-'?' patterns have k <= 63,
    //     and distinct k > 0 counts <= MAX_STRIPPED_STARTS.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(APC_LEVEL)
    NTSTATUS AnalyzeAndConfigureLeadingAnyStripping(_Inout_                       NFA_ENGINE_DATA* __restrict pEngine,
                                                    _In_reads_opt_(ulSubsetCount) const ULONG* __restrict     pulSubsetIndices,
                                                    _In_                          ULONG                       ulSubsetCount) noexcept
    {
        const PATTERN_ENTRY* __restrict pPatterns               = m_pPatterns;
        ULONG64                         ullStrippedMask         = 0;
        BOOLEAN                         bHasStart0              = FALSE;
        BOOLEAN                         bHasRootStar            = FALSE;
        BOOLEAN                         bStrippedStartsWithStar = FALSE;
        BOOLEAN                         bAnyUnstrippable        = FALSE;

        for (ULONG i = 0; i < ulSubsetCount; i++)
        {
            const PATTERN_ENTRY& rEntry  = (pulSubsetIndices != NULL) ? pPatterns[pulSubsetIndices[i]] : pPatterns[i];
            ULONG                ulLeadQ = CountPatternLeadingAny(rEntry);

            if (ulLeadQ == 0)
            {
                bHasStart0 = TRUE;
                if (IsPatternLeadingStar(rEntry))
                {
                    bHasRootStar = TRUE;
                }

                continue;
            }

            if (ulLeadQ > MAX_STRIPPED_LEADING_ANY)
            {
                bAnyUnstrippable = TRUE;
                break;
            }

            // Note: Escaped literal '*' starts with kEscape ('|'), never kStar ('*')
            if (ulLeadQ < rEntry.ulLength && rEntry.pszPattern[ulLeadQ] == kStar)
            {
                bStrippedStartsWithStar = TRUE;
            }

            ullStrippedMask |= (1ULL << ulLeadQ);
        }

        if (ullStrippedMask == 0 || bAnyUnstrippable)
        {
            return STATUS_SUCCESS;
        }

        // Portable Kernighan popcount (zero ISA dependency across x64 and ARM64)
        ULONG   ulDistinctStarts = 0;
        ULONG64 ullPopWalk       = ullStrippedMask;
        while (ullPopWalk != 0)
        {
            ullPopWalk &= (ullPopWalk - 1);
            ulDistinctStarts++;
        }

        BOOLEAN bUniformShared = (!bHasStart0 && ulDistinctStarts == 1UL);
        BOOLEAN bMixedDeterm   = (!bHasRootStar && !bStrippedStartsWithStar && ulDistinctStarts <= MAX_STRIPPED_STARTS);

        if (!bUniformShared && !bMixedDeterm)
        {
            return STATUS_SUCCESS;
        }

        UINT8* __restrict pMatchStartReqs = static_cast<UINT8*>(
            ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED,
                            static_cast<SIZE_T>(ulSubsetCount) * sizeof(UINT8),
                            NFA_POOL_TAG));

        STRIPPED_START_INFO* __restrict pStrippedStarts = static_cast<STRIPPED_START_INFO*>(
            ExAllocatePool2(POOL_FLAG_NON_PAGED,
                            static_cast<SIZE_T>(ulDistinctStarts) * sizeof(STRIPPED_START_INFO),
                            NFA_POOL_TAG));

        if (pMatchStartReqs == NULL || pStrippedStarts == NULL)
        {
            if (pMatchStartReqs != NULL) ExFreePoolWithTag(pMatchStartReqs, NFA_POOL_TAG);
            if (pStrippedStarts != NULL) ExFreePoolWithTag(pStrippedStarts, NFA_POOL_TAG);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        // Map each k in 1..63 to its compact ascending slot in pStrippedStarts[0..ulDistinctStarts-1]
        UINT8 ucKToSlot[64];
        RtlFillMemory(ucKToSlot, sizeof(ucKToSlot), 0xFF);

        ULONG64 ullMaskWalk = ullStrippedMask;
        ULONG   ulSlotIdx   = 0;
        while (ullMaskWalk != 0)
        {
            ULONG ulK = 0;
            _BitScanForward64(&ulK, ullMaskWalk);
            ullMaskWalk &= (ullMaskWalk - 1);

            pStrippedStarts[ulSlotIdx].ucStartChars = static_cast<UINT8>(ulK);
            ucKToSlot[ulK]                          = static_cast<UINT8>(ulSlotIdx);
            ulSlotIdx++;
        }

        for (ULONG i = 0; i < ulSubsetCount; i++)
        {
            const PATTERN_ENTRY& rEntry  = (pulSubsetIndices != NULL) ? pPatterns[pulSubsetIndices[i]] : pPatterns[i];
            ULONG                ulLeadQ = CountPatternLeadingAny(rEntry);

            if (ulLeadQ == 0)
            {
                pMatchStartReqs[i] = 0U;
                continue;
            }

            UINT8 ucReq = static_cast<UINT8>(ulLeadQ & MATCH_REQ_START_MASK);
            if (rEntry.eScope == WILD_CARD_SCOPE::SCOPE_PATH_SEGMENT)
            {
                ucReq |= MATCH_REQ_PATH_SEG_BIT;
            }

            pMatchStartReqs[i] = ucReq;

            STRIPPED_START_INFO& rInfo = pStrippedStarts[ucKToSlot[ulLeadQ]];
            if (rEntry.eScope == WILD_CARD_SCOPE::SCOPE_PATH_SEGMENT)
            {
                rInfo.bHasPathSegPattern = TRUE;
            }
            else
            {
                rInfo.bHasDefaultPattern = TRUE;
            }

            if (ulLeadQ == rEntry.ulLength)
            {
                // Pure "??..." pattern accepts immediately when cchPos == cchLen
                rInfo.bCanAcceptAtStart = TRUE;
                continue;
            }

            TChar   chFirstTok        = rEntry.pszPattern[ulLeadQ];
            BOOLEAN bIsEscapedLiteral = FALSE;

            if (chFirstTok == kEscape && (ulLeadQ + 1UL) < rEntry.ulLength)
            {
                TChar chNext = rEntry.pszPattern[ulLeadQ + 1UL];
                if (chNext == kStar || chNext == kQuestion || chNext == kEscape)
                {
                    chFirstTok        = chNext;
                    bIsEscapedLiteral = TRUE;
                }
            }

            if (!bIsEscapedLiteral && chFirstTok == kStar)
            {
                // Suffix starts with '*': can match any leading character or zero remaining chars
                rInfo.ullFirstAsciiMaskLo = ~0ULL;
                rInfo.ullFirstAsciiMaskHi = ~0ULL;
                rInfo.bHasNonAsciiStart   = TRUE;
                rInfo.bCanAcceptAtStart   = TRUE;
            }
            else
            {
                ULONG ulCode = CharToUlong(chFirstTok);
                if (ulCode < 0x80UL)
                {
                    SetStrippedStartAsciiBit(rInfo, ulCode);
                    if (m_bCaseInsensitive)
                    {
                        if (ulCode >= 'A' && ulCode <= 'Z')
                        {
                            SetStrippedStartAsciiBit(rInfo, ulCode + ('a' - 'A'));
                        }

                        if constexpr (sizeof(TChar) == 2)
                        {
                            // Non-ASCII WCHARs (e.g., U+017F 'ſ' -> 'S', U+212A 'K' -> 'K') may fold
                            // to ASCII via RtlUpcaseUnicodeChar; keep non-ASCII sound at zero ASCII cost.
                            rInfo.bHasNonAsciiStart = TRUE;
                        }
                    }
                }
                else
                {
                    rInfo.bHasNonAsciiStart = TRUE;
                }
            }
        }

        pEngine->pMatchStartReqs = pMatchStartReqs;
        m_pStrippedStarts        = pStrippedStarts;
        m_ucStrippedStartCount   = static_cast<UINT8>(ulDistinctStarts);
        m_bHasStart0Patterns     = bHasStart0;
        return STATUS_SUCCESS;
    }

    // ---------------------------------------------------------------------------------
    // Recursively computes the epsilon-closure of a Trie node's outgoing transitions.
    // Whenever a child state is Op::Star, it can match zero characters, so its own
    // children are immediately added to the target bitvector as well.
    // When pulTouchedWords and pulTouchedCount are provided, records each newly
    // non-zero state word index once for O(touched) sparse scanning and cleanup.
    // ---------------------------------------------------------------------------------
    static VOID ComputeChildrenEpsilonClosure(_In_        const TRIE_NODE* __restrict pTrieNodes,
                                              _In_        ULONG                       ulParentNodeIdx,
                                              _Inout_     ULONG64* __restrict         pulTargetBits,
                                              _Out_opt_   ULONG* __restrict           pulTouchedWords = NULL,
                                              _Inout_opt_ ULONG* __restrict           pulTouchedCount = NULL) noexcept
    {
        ULONG ulChildIdx = pTrieNodes[ulParentNodeIdx].ulFirstChild;

        while (ulChildIdx != MAXULONG)
        {
            // Map linear state index to its 64-bit word index (>> 6) and bit position (& 63)
            ULONG   ulStateIdx = pTrieNodes[ulChildIdx].ulStateIdx;
            ULONG   ulWordIdx  = ulStateIdx >> 6;
            ULONG64 ullBitMask = 1ULL << (ulStateIdx & 63);

            // Guard against cycles and redundant traversal if already visited
            if ((pulTargetBits[ulWordIdx] & ullBitMask) == 0)
            {
                if (pulTouchedWords != NULL && pulTouchedCount != NULL && pulTargetBits[ulWordIdx] == 0)
                {
                    pulTouchedWords[(*pulTouchedCount)++] = ulWordIdx;
                }

                pulTargetBits[ulWordIdx] |= ullBitMask;

                // Op::Star matches zero or more characters, so propagate epsilon transition to its children
                if (pTrieNodes[ulChildIdx].eOp == Op::Star)
                {
                    ComputeChildrenEpsilonClosure(pTrieNodes,
                                                  ulChildIdx,
                                                  pulTargetBits,
                                                  pulTouchedWords,
                                                  pulTouchedCount);
                }
            }

            ulChildIdx = pTrieNodes[ulChildIdx].ulNextSibling;
        }
    }

    // ---------------------------------------------------------------------------------
    // Computes the full outgoing transition bitvector for a single Trie node, including
    // its self-loop bit when the node is Op::Star, plus its children's epsilon-closure.
    // Expects pulTargetBits to be pre-zeroed and records all touched word indices in
    // pulTouchedWords[0..*pulTouchedCount-1] for O(touched) sparse scanning and cleanup.
    // ---------------------------------------------------------------------------------
    static VOID ComputeNodeTransitionClosure(_In_                                              const TRIE_NODE* __restrict pTrieNodes,
                                             _In_                                              ULONG                       ulNodeIdx,
                                             _In_                                              ULONG                       ulStateWords64,
                                             _Inout_updates_(ulStateWords64)                   ULONG64* __restrict         pulTargetBits,
                                             _Out_writes_to_(ulStateWords64, *pulTouchedCount) ULONG* __restrict           pulTouchedWords,
                                             _Out_                                             ULONG* __restrict           pulTouchedCount) noexcept
    {
        UNREFERENCED_PARAMETER(ulStateWords64);

        ULONG ulTouchedCount = 0;

        // Op::Star states re-activate themselves upon consuming a valid character
        if (pTrieNodes[ulNodeIdx].eOp == Op::Star)
        {
            ULONG ulSelfState = pTrieNodes[ulNodeIdx].ulStateIdx;
            ULONG ulSelfWord  = ulSelfState >> 6;

            pulTouchedWords[ulTouchedCount++] = ulSelfWord;
            pulTargetBits[ulSelfWord]        |= (1ULL << (ulSelfState & 63));
        }

        ComputeChildrenEpsilonClosure(pTrieNodes,
                                      ulNodeIdx,
                                      pulTargetBits,
                                      pulTouchedWords,
                                      &ulTouchedCount);

        *pulTouchedCount = ulTouchedCount;
    }

    // ---------------------------------------------------------------------------------
    // Computes the epsilon-closure of a starting Trie node (such as virtual root 0 or
    // the end of a shared root prefix) and populates its 2-level and 3-level hierarchy
    // masks (pulWordsMask and *pulSuperMask).
    // ---------------------------------------------------------------------------------
    static VOID ComputeClosureAndHierarchyMasks(_In_                                     const NFA_ENGINE_DATA* __restrict pEngine,
                                                _In_                                     const TRIE_NODE* __restrict       pTrieNodes,
                                                _In_                                     ULONG                             ulStartNodeIdx,
                                                _Inout_updates_(pEngine->ulStateWords64) ULONG64* __restrict               pulStates,
                                                _Inout_                                  ULONG64* __restrict               pulWordsMask,
                                                _Out_                                    ULONG64* __restrict               pulSuperMask) noexcept
    {
        ComputeChildrenEpsilonClosure(pTrieNodes,
                                      ulStartNodeIdx,
                                      pulStates);

        ULONG64 ullSuper = 0;

        // Roll up non-zero 64-bit state words into 2nd-level (pulWordsMask) and 3rd-level (ullSuper) masks
        for (ULONG w = 0; w < pEngine->ulStateWords64; w++)
        {
            if (pulStates[w] != 0)
            {
                ULONG ulM = w >> 6;
                pulWordsMask[ulM] |= (1ULL << (w & 63));
                ullSuper          |= (1ULL << ulM);
            }
        }

        *pulSuperMask = ullSuper;
    }

    // ---------------------------------------------------------------------------------
    // Walks a maximal unbranched chain of Op::Literal Trie nodes starting at
    // ulStartNodeIdx, stopping before any branching node, non-literal node, already
    // Radix-compressed chain head, or intermediate accepting node.
    // Returns the chain length and sets *pulEndNodeIdx.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG WalkUnbranchedLiteralChain(_In_  const TRIE_NODE* __restrict pTrieNodes,
                                                          _In_  ULONG                       ulStartNodeIdx,
                                                          _Out_ ULONG* __restrict           pulEndNodeIdx) noexcept
    {
        ULONG ulRunLen     = 1;
        ULONG ulCurRunNode = ulStartNodeIdx;

        // Do not fast-forward past intermediate accepting nodes or into Radix-compressed heads
        while (pTrieNodes[ulCurRunNode].ulFirstMatchIdx == MAXULONG)
        {
            ULONG ulChild = pTrieNodes[ulCurRunNode].ulFirstChild;
            // Halt if leaf reached, node branches into multiple siblings, child is Radix-compressed, or not literal
            if (ulChild == MAXULONG ||
                pTrieNodes[ulChild].ulNextSibling != MAXULONG ||
                pTrieNodes[ulChild].ulCompressedEndNode != MAXULONG ||
                pTrieNodes[ulChild].eOp != Op::Literal)
            {
                break;
            }

            ulRunLen++;
            ulCurRunNode = ulChild;
        }

        *pulEndNodeIdx = ulCurRunNode;
        return ulRunLen;
    }

    // ---------------------------------------------------------------------------------
    // Detects a shared anchored root Op::Literal chain of length >= CHARS_PER_QUAD.
    // Returns the prefix length (0 if none qualifies) and sets *pulLastPrefNode to the
    // final Trie node of the prefix (or 0 if no qualifying prefix exists).
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG FindSharedRootLiteralPrefix(_In_  const TRIE_NODE* __restrict pTrieNodes,
                                                           _Out_ ULONG* __restrict           pulLastPrefNode) noexcept
    {
        *pulLastPrefNode = 0;

        ULONG ulRootChild = pTrieNodes[0].ulFirstChild;
        if (pTrieNodes[0].ulFirstMatchIdx == MAXULONG &&
            ulRootChild != MAXULONG &&
            pTrieNodes[ulRootChild].ulNextSibling == MAXULONG &&
            pTrieNodes[ulRootChild].eOp == Op::Literal)
        {
            ULONG ulLastNode  = 0;
            ULONG ulPrefixLen = WalkUnbranchedLiteralChain(pTrieNodes,
                                                           ulRootChild,
                                                           &ulLastNode);
            if (ulPrefixLen >= CHARS_PER_QUAD)
            {
                *pulLastPrefNode = ulLastNode;
                return ulPrefixLen;
            }
        }

        return 0;
    }

    // ---------------------------------------------------------------------------------
    // Searches for an existing Trie child matching (eOp, eScope, chLiteral) under
    // ulParentIdx, or initializes and links a new Trie node if none exists.
    // Returns MAXULONG if allocating a new node would exceed MAX_INSTRUCTIONS states.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG FindOrInsertTrieChild(_Inout_ TRIE_NODE* __restrict pTrieNodes,
                                                     _Inout_ ULONG& __restrict     rulTrieNodeCount,
                                                     _In_    ULONG                 ulParentIdx,
                                                     _In_    Op                    eOp,
                                                     _In_    WILD_CARD_SCOPE       eScope,
                                                     _In_    TChar                 chLiteral) noexcept
    {
        ULONG ulCur  = pTrieNodes[ulParentIdx].ulFirstChild;
        ULONG ulLast = MAXULONG;

        // Scan sibling list under ulParentIdx to reuse an identical existing prefix transition
        while (ulCur != MAXULONG)
        {
            if (pTrieNodes[ulCur].eOp == eOp &&
                pTrieNodes[ulCur].eScope == eScope &&
                pTrieNodes[ulCur].chLiteral == chLiteral)
            {
                return ulCur;
            }

            ulLast = ulCur;
            ulCur  = pTrieNodes[ulCur].ulNextSibling;
        }

        // Node 0 is the virtual root, so rulTrieNodeCount > MAX_INSTRUCTIONS means all
        // MAX_INSTRUCTIONS state slots (nodes 1..MAX_INSTRUCTIONS) are already in use.
        if (rulTrieNodeCount > MAX_INSTRUCTIONS)
        {
            return MAXULONG;
        }

        ULONG ulNewIdx = rulTrieNodeCount++;

        pTrieNodes[ulNewIdx].eOp                 = eOp;
        pTrieNodes[ulNewIdx].eScope              = eScope;
        pTrieNodes[ulNewIdx].ucFlags             = 0;
        pTrieNodes[ulNewIdx].chLiteral           = chLiteral;
        pTrieNodes[ulNewIdx].ulFirstChild        = MAXULONG;
        pTrieNodes[ulNewIdx].ulNextSibling       = MAXULONG;
        pTrieNodes[ulNewIdx].ulFirstMatchIdx     = MAXULONG;
        pTrieNodes[ulNewIdx].ulStateIdx          = MAXULONG;
        pTrieNodes[ulNewIdx].ulCompressedEndNode = MAXULONG;

        // Link the newly allocated node at the end of the parent's child list
        if (ulLast == MAXULONG)
        {
            pTrieNodes[ulParentIdx].ulFirstChild = ulNewIdx;
        }
        else
        {
            pTrieNodes[ulLast].ulNextSibling = ulNewIdx;
        }

        return ulNewIdx;
    }

    // ---------------------------------------------------------------------------------
    // Allocates the transient prefix Trie and runtime match-link table, inserts all
    // normalized patterns (skipping stripped leading '?' counts recorded in
    // pEngine->pMatchStartReqs when active), and validates the total state count limit.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(APC_LEVEL)
    NTSTATUS BuildPrefixTrie(_Inout_                       NFA_ENGINE_DATA* __restrict pEngine,
                             _In_reads_opt_(ulSubsetCount) const ULONG* __restrict     pulSubsetIndices,
                             _In_                          ULONG                       ulSubsetCount,
                             _Outptr_                      TRIE_NODE** __restrict      ppTrieNodes,
                             _Out_                         ULONG* __restrict           pulTrieNodeCount) noexcept
    {
        *ppTrieNodes      = NULL;
        *pulTrieNodeCount = 0;

        const PATTERN_ENTRY* __restrict pPatterns       = m_pPatterns;
        const UINT8* __restrict         pMatchStartReqs = pEngine->pMatchStartReqs;

        // Calculate upper bound on Trie nodes: 1 root + sum(pattern length + 1)
        // Promoted to SIZE_T to prevent integer overflow on immense pathological workloads,
        // and capped at (MAX_INSTRUCTIONS + 1) since FindOrInsertTrieChild enforces the
        // MAX_INSTRUCTIONS state limit online during prefix-merging.
        SIZE_T cbMaxTrieNodes = 1;
        for (ULONG i = 0; i < ulSubsetCount; i++)
        {
            const PATTERN_ENTRY& rEntry  = (pulSubsetIndices != NULL) ? pPatterns[pulSubsetIndices[i]] : pPatterns[i];
            ULONG                ulStrip = (pMatchStartReqs != NULL) ? static_cast<ULONG>(pMatchStartReqs[i] & MATCH_REQ_START_MASK) : 0UL;
            cbMaxTrieNodes += static_cast<SIZE_T>(rEntry.ulLength - ulStrip) + 1;
            if (cbMaxTrieNodes > static_cast<SIZE_T>(MAX_INSTRUCTIONS) + 1)
            {
                cbMaxTrieNodes = static_cast<SIZE_T>(MAX_INSTRUCTIONS) + 1;
                break;
            }
        }

        // Allocate the transient Trie on the PAGED pool.
        // We no longer block compilation if cbMaxTrieNodes exceeds MAX_INSTRUCTIONS here,
        // because Trie prefix-merging will collapse thousands of identical paths down to
        // a footprint that safely fits inside the engine limits.
        TRIE_NODE* __restrict pTrieNodes = static_cast<TRIE_NODE*>(
            ExAllocatePool2(POOL_FLAG_PAGED | POOL_FLAG_UNINITIALIZED,
                            cbMaxTrieNodes * sizeof(TRIE_NODE),
                            NFA_POOL_TAG));

        MATCH_LINK_NODE* __restrict pMatchLinks = static_cast<MATCH_LINK_NODE*>(
            ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED, // Runtime structure accessed in MatchAll; MUST stay NON_PAGED
                            static_cast<SIZE_T>(ulSubsetCount) * sizeof(MATCH_LINK_NODE),
                            NFA_POOL_TAG));

        pEngine->pMatchLinks = pMatchLinks;

        if (pTrieNodes == NULL || pMatchLinks == NULL)
        {
            if (pTrieNodes != NULL)
            {
                ExFreePoolWithTag(pTrieNodes, NFA_POOL_TAG);
            }

            return STATUS_INSUFFICIENT_RESOURCES;
        }

        // Initialize virtual Trie root at node 0
        ULONG ulTrieNodeCount             = 1;
        pTrieNodes[0].eOp                 = Op::Accept;
        pTrieNodes[0].eScope              = WILD_CARD_SCOPE::SCOPE_DEFAULT;
        pTrieNodes[0].ucFlags             = 0;
        pTrieNodes[0].chLiteral           = 0;
        pTrieNodes[0].ulFirstChild        = MAXULONG;
        pTrieNodes[0].ulNextSibling       = MAXULONG;
        pTrieNodes[0].ulFirstMatchIdx     = MAXULONG;
        pTrieNodes[0].ulStateIdx          = MAXULONG;
        pTrieNodes[0].ulCompressedEndNode = MAXULONG;

        // Step 1: Insert all normalized patterns (starting past any stripped leading '?') into the prefix Trie
        for (ULONG ulPatIdx = 0; ulPatIdx < ulSubsetCount; ulPatIdx++)
        {
            const PATTERN_ENTRY& rEntry    = (pulSubsetIndices != NULL) ? pPatterns[pulSubsetIndices[ulPatIdx]] : pPatterns[ulPatIdx];
            ULONG                ulStripK  = (pMatchStartReqs != NULL) ? static_cast<ULONG>(pMatchStartReqs[ulPatIdx] & MATCH_REQ_START_MASK) : 0UL;
            ULONG                ulCurNode = 0;
            BOOLEAN              bPrevStar = FALSE;

            for (ULONG c = ulStripK; c < rEntry.ulLength; c++)
            {
                TChar ch = rEntry.pszPattern[c];

                // Support '|' as an escape character for literal '*', '?', and '|'
                if (ch == kEscape && c + 1 < rEntry.ulLength)
                {
                    TChar chNext = rEntry.pszPattern[c + 1];

                    if (chNext == kStar || chNext == kQuestion || chNext == kEscape)
                    {
                        c++;
                        ulCurNode = FindOrInsertTrieChild(pTrieNodes,
                                                          ulTrieNodeCount,
                                                          ulCurNode,
                                                          Op::Literal,
                                                          WILD_CARD_SCOPE::SCOPE_DEFAULT,
                                                          chNext);
                        if (ulCurNode == MAXULONG)
                        {
                            ExFreePoolWithTag(pTrieNodes, NFA_POOL_TAG);
                            return STATUS_INSUFFICIENT_RESOURCES;
                        }

                        bPrevStar = FALSE;
                        continue;
                    }
                }

                if (ch == kStar)
                {
                    // Collapse adjacent '*' wildcards into a single self-looping Op::Star state
                    if (!bPrevStar)
                    {
                        ulCurNode = FindOrInsertTrieChild(pTrieNodes,
                                                          ulTrieNodeCount,
                                                          ulCurNode,
                                                          Op::Star,
                                                          rEntry.eScope,
                                                          0);
                        bPrevStar = TRUE;
                    }
                }
                else if (ch == kQuestion)
                {
                    ulCurNode = FindOrInsertTrieChild(pTrieNodes,
                                                      ulTrieNodeCount,
                                                      ulCurNode,
                                                      Op::Any,
                                                      rEntry.eScope,
                                                      0);
                    bPrevStar = FALSE;
                }
                else
                {
                    ulCurNode = FindOrInsertTrieChild(pTrieNodes,
                                                      ulTrieNodeCount,
                                                      ulCurNode,
                                                      Op::Literal,
                                                      WILD_CARD_SCOPE::SCOPE_DEFAULT,
                                                      ch);
                    bPrevStar = FALSE;
                }

                if (ulCurNode == MAXULONG)
                {
                    ExFreePoolWithTag(pTrieNodes, NFA_POOL_TAG);
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
            }

            // Patterns not ending in '*' require a terminal Op::Accept state so they only
            // match when the end of the input string is reached.
            if (!bPrevStar)
            {
                ulCurNode = FindOrInsertTrieChild(pTrieNodes,
                                                  ulTrieNodeCount,
                                                  ulCurNode,
                                                  Op::Accept,
                                                  WILD_CARD_SCOPE::SCOPE_DEFAULT,
                                                  0);
                if (ulCurNode == MAXULONG)
                {
                    ExFreePoolWithTag(pTrieNodes, NFA_POOL_TAG);
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
            }

            // Each pattern index maps 1:1 to its own MATCH_LINK_NODE entry with inlined Context.
            // Append in FIFO registration order in O(1) using ulStateIdx as a transient tail
            // cursor (restored to MAXULONG below before AssignStateIndicesBfs).
            pMatchLinks[ulPatIdx].Context        = rEntry.Context;
            pMatchLinks[ulPatIdx].ulNextMatchIdx = MAXULONG;

            if (pTrieNodes[ulCurNode].ulFirstMatchIdx == MAXULONG)
            {
                pTrieNodes[ulCurNode].ulFirstMatchIdx = ulPatIdx;
            }
            else
            {
                ULONG ulTailIdx = pTrieNodes[ulCurNode].ulStateIdx;
                pMatchLinks[ulTailIdx].ulNextMatchIdx = ulPatIdx;
            }

            pTrieNodes[ulCurNode].ulStateIdx = ulPatIdx;
        }

        // Restore ulStateIdx sentinel before returning the Trie to AssignStateIndicesBfs
        for (ULONG i = 0; i < ulTrieNodeCount; i++)
        {
            pTrieNodes[i].ulStateIdx = MAXULONG;
        }

        // Enforce the strict runtime limit AFTER Trie deduplication has occurred.
        ULONG ulTotalStates = ulTrieNodeCount - 1;
        if (ulTotalStates > MAX_INSTRUCTIONS)
        {
            ExFreePoolWithTag(pTrieNodes, NFA_POOL_TAG);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        *ppTrieNodes      = pTrieNodes;
        *pulTrieNodeCount = ulTrieNodeCount;
        return STATUS_SUCCESS;
    }

    // ---------------------------------------------------------------------------------
    // Walks top-down from ulAnchorNode across strictly deterministic Trie subtrees
    // (parents with NO Op::Star and NO co-active Op::Any sibling, or a sole Op::Any
    // child with zero siblings). Because pre-upcased Op::Literal siblings under any
    // parent are pairwise distinct and a sole Op::Any has no co-active siblings, at
    // most one child survives any input character, guaranteeing its sole Op::Literal
    // chain enters the VM as the sole active state. Marks qualifying unbranched literal
    // chains (>= CHARS_PER_QUAD) with ulCompressedEndNode for 1-state Radix compression.
    // ---------------------------------------------------------------------------------
    static VOID CompressDeterministicLiteralChains(_Inout_updates_(ulTrieNodeCount)     TRIE_NODE* __restrict pTrieNodes,
                                                   _In_                                 ULONG                 ulTrieNodeCount,
                                                   _Out_writes_to_(ulTrieNodeCount, 0)  ULONG* __restrict     pulWorkQueue,
                                                   _In_                                 ULONG                 ulAnchorNode) noexcept
    {
        UNREFERENCED_PARAMETER(ulTrieNodeCount);

        ULONG ulQueueHead           = 0;
        ULONG ulQueueTail           = 0;
        pulWorkQueue[ulQueueTail++] = ulAnchorNode;

        auto EnqueueWithOptionalCompression = [&](ULONG ulNodeIdx) noexcept
        {
            ULONG ulHead = pTrieNodes[ulNodeIdx].ulFirstChild;
            if (ulHead != MAXULONG &&
                pTrieNodes[ulHead].ulNextSibling == MAXULONG &&
                pTrieNodes[ulHead].eOp == Op::Literal)
            {
                ULONG ulEndNode = ulHead;
                ULONG ulRunLen  = WalkUnbranchedLiteralChain(pTrieNodes, ulHead, &ulEndNode);

                if (ulRunLen >= CHARS_PER_QUAD)
                {
                    pTrieNodes[ulHead].ulCompressedEndNode = ulEndNode;
                    // Continue deterministic inspection from ulEndNode's outgoing children
                    pulWorkQueue[ulQueueTail++]            = ulEndNode;
                    return;
                }
            }

            pulWorkQueue[ulQueueTail++] = ulNodeIdx;
        };

        while (ulQueueHead < ulQueueTail)
        {
            ULONG ulParentIdx  = pulWorkQueue[ulQueueHead++];
            ULONG ulFirstChild = pTrieNodes[ulParentIdx].ulFirstChild;

            // A sole Op::Any child under a deterministic parent transitions strictly
            // into its own subtree on match (zero co-active siblings), so deterministic
            // Radix compression can safely continue below it (e.g., \Device\HarddiskVolume?\...).
            if (ulFirstChild != MAXULONG &&
                pTrieNodes[ulFirstChild].ulNextSibling == MAXULONG &&
                pTrieNodes[ulFirstChild].eOp == Op::Any)
            {
                EnqueueWithOptionalCompression(ulFirstChild);
                continue;
            }

            BOOLEAN bHasWildcardChild = FALSE;
            ULONG   ulChildIdx        = ulFirstChild;

            while (ulChildIdx != MAXULONG)
            {
                Op eChildOp = pTrieNodes[ulChildIdx].eOp;
                if (eChildOp == Op::Star || eChildOp == Op::Any)
                {
                    bHasWildcardChild = TRUE;
                    break;
                }

                ulChildIdx = pTrieNodes[ulChildIdx].ulNextSibling;
            }

            if (bHasWildcardChild)
            {
                continue;
            }

            // Every Op::Literal child transitions exclusively into its own subtree on match
            ulChildIdx = ulFirstChild;
            while (ulChildIdx != MAXULONG)
            {
                if (pTrieNodes[ulChildIdx].eOp == Op::Literal)
                {
                    EnqueueWithOptionalCompression(ulChildIdx);
                }

                ulChildIdx = pTrieNodes[ulChildIdx].ulNextSibling;
            }
        }
    }

    // ---------------------------------------------------------------------------------
    // Runs deterministic Radix compression followed by Chain-Contiguous Sibling BFS so
    // sibling branches remain contiguous while single-child chains pack into the same
    // 64-bit state word. When a shared root literal prefix (>= CHARS_PER_QUAD) exists,
    // starts BFS from ulAnchorNode (ulLastPrefNode) so live post-prefix states occupy
    // Word 0 (preserving Word-0 SWAR optimizations). Skipped root-prefix and Radix-
    // collapsed interior/end nodes retain ulStateIdx == MAXULONG.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(APC_LEVEL)
    static NTSTATUS AssignStateIndicesBfs(_Inout_updates_(ulTrieNodeCount) TRIE_NODE* __restrict pTrieNodes,
                                          _In_                             ULONG                 ulTrieNodeCount,
                                          _In_                             ULONG                 ulAnchorNode,
                                          _Out_                            ULONG* __restrict     pulStateCount) noexcept
    {
        *pulStateCount = 0;

        // Step 2: Assign state indices using Chain-Contiguous Sibling BFS so sibling
        // branches remain contiguous while single-child chains pack into the same word.
        ULONG* __restrict pulBfsQueue = static_cast<ULONG*>(
            ExAllocatePool2(POOL_FLAG_PAGED | POOL_FLAG_UNINITIALIZED, // PAGED for temporary queue allocation
                            static_cast<SIZE_T>(ulTrieNodeCount) * sizeof(ULONG),
                            NFA_POOL_TAG));

        if (pulBfsQueue == NULL)
        {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        // Collapse strictly single-active deterministic literal chains into 1 NFA state each
        CompressDeterministicLiteralChains(pTrieNodes, ulTrieNodeCount, pulBfsQueue, ulAnchorNode);

        ULONG ulQueueHead = 0;
        ULONG ulQueueTail = 0;
        ULONG ulNextState = 0;

        // Seed the BFS queue with ulAnchorNode (ulLastPrefNode when skipping a shared root
        // prefix, or virtual root node 0) so active post-prefix states start at state 0 (Word 0).
        pulBfsQueue[ulQueueTail++] = ulAnchorNode;

        while (ulQueueHead < ulQueueTail)
        {
            ULONG ulNodeIdx = pulBfsQueue[ulQueueHead++];

            // Pack single-child chains contiguously into the same 64-bit state word
            while (pTrieNodes[ulNodeIdx].ulFirstChild != MAXULONG &&
                   pTrieNodes[pTrieNodes[ulNodeIdx].ulFirstChild].ulNextSibling == MAXULONG)
            {
                ULONG ulSingleChild = pTrieNodes[ulNodeIdx].ulFirstChild;

                // Radix-compressed deterministic chain: assign ulStateIdx only to the head
                // and jump straight to ulCompressedEndNode so its children pack beside it.
                if (pTrieNodes[ulSingleChild].ulCompressedEndNode != MAXULONG)
                {
                    pTrieNodes[ulSingleChild].ulStateIdx = ulNextState++;
                    ulNodeIdx                            = pTrieNodes[ulSingleChild].ulCompressedEndNode;
                    continue;
                }

                pTrieNodes[ulSingleChild].ulStateIdx = ulNextState++;
                ulNodeIdx                            = ulSingleChild;
            }

            // Assign remaining sibling branches contiguously before queueing
            ULONG ulChildIdx = pTrieNodes[ulNodeIdx].ulFirstChild;
            while (ulChildIdx != MAXULONG)
            {
                pTrieNodes[ulChildIdx].ulStateIdx = ulNextState++;

                ULONG ulNextExpandNode = (pTrieNodes[ulChildIdx].ulCompressedEndNode != MAXULONG)
                    ? pTrieNodes[ulChildIdx].ulCompressedEndNode
                    : ulChildIdx;

                pulBfsQueue[ulQueueTail++] = ulNextExpandNode;
                ulChildIdx                 = pTrieNodes[ulChildIdx].ulNextSibling;
            }
        }

        ExFreePoolWithTag(pulBfsQueue, NFA_POOL_TAG);

        if (ulNextState == 0 || ulNextState > MAX_INSTRUCTIONS)
        {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        *pulStateCount = ulNextState;
        return STATUS_SUCCESS;
    }

    // ---------------------------------------------------------------------------------
    // Allocates runtime NFA instruction, state metadata, SWAR filter, consolidated
    // bitvectors, scratch, and overflow target tables sized to the deduplicated and
    // Radix-compressed Trie.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(APC_LEVEL)
    static NTSTATUS AllocateRuntimeTables(_Inout_                     NFA_ENGINE_DATA* __restrict pEngine,
                                          _In_reads_(ulTrieNodeCount) const TRIE_NODE* __restrict pTrieNodes,
                                          _In_                        ULONG                       ulTrieNodeCount,
                                          _In_                        ULONG                       ulStateCount,
                                          _Outptr_                    ULONG64** __restrict        ppulScratchTargetBits,
                                          _Outptr_                    ULONG** __restrict          ppulTouchedWords) noexcept
    {
        *ppulScratchTargetBits = NULL;
        *ppulTouchedWords      = NULL;

        // Step 3: Allocate runtime NFA instruction, cold state metadata, and SWAR filter tables
        pEngine->ulStateWords64    = (ulStateCount + 63UL) / 64UL;
        ULONG  ulActiveMaskWords64 = GetActiveMaskWords64(pEngine);
        SIZE_T cbBitvectorWords    = (static_cast<SIZE_T>(pEngine->ulStateWords64) * 2) + ulActiveMaskWords64;

        pEngine->pInstructions = static_cast<NFA_INSTRUCTION*>(
            ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED,
                            static_cast<SIZE_T>(ulStateCount) * sizeof(NFA_INSTRUCTION),
                            NFA_POOL_TAG));

        pEngine->pStateMetadata = static_cast<NFA_STATE_METADATA*>(
            ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED,
                            static_cast<SIZE_T>(ulStateCount) * sizeof(NFA_STATE_METADATA),
                            NFA_POOL_TAG));

        pEngine->pWordFilters = static_cast<WORD_SWAR_FILTER*>(
            ExAllocatePool2(POOL_FLAG_NON_PAGED,
                            static_cast<SIZE_T>(pEngine->ulStateWords64) * sizeof(WORD_SWAR_FILTER),
                            NFA_POOL_TAG));

        // Consolidate InitialStates (W words), AcceptStates (W words), and InitialWordsMask (M words)
        // into a single contiguous zero-initialized Non-Paged Pool allocation.
        pEngine->pulInitialStates = static_cast<ULONG64*>(
            ExAllocatePool2(POOL_FLAG_NON_PAGED,
                            cbBitvectorWords * sizeof(ULONG64),
                            NFA_POOL_TAG));

        // Zero-initialized once and maintained pre-zeroed via O(touched) sparse cleanup
        ULONG64* __restrict pulScratchTargetBits = static_cast<ULONG64*>(
            ExAllocatePool2(POOL_FLAG_PAGED, // PAGED for temporary bitvector allocation
                            static_cast<SIZE_T>(pEngine->ulStateWords64) * sizeof(ULONG64),
                            NFA_POOL_TAG));

        ULONG* __restrict pulTouchedWords = static_cast<ULONG*>(
            ExAllocatePool2(POOL_FLAG_PAGED | POOL_FLAG_UNINITIALIZED, // PAGED for temporary touched-word index list
                            static_cast<SIZE_T>(pEngine->ulStateWords64) * sizeof(ULONG),
                            NFA_POOL_TAG));

        if (pEngine->pInstructions == NULL ||
            pEngine->pStateMetadata == NULL ||
            pEngine->pWordFilters == NULL ||
            pEngine->pulInitialStates == NULL ||
            pulScratchTargetBits == NULL ||
            pulTouchedWords == NULL)
        {
            if (pulTouchedWords != NULL)      ExFreePoolWithTag(pulTouchedWords, NFA_POOL_TAG);
            if (pulScratchTargetBits != NULL) ExFreePoolWithTag(pulScratchTargetBits, NFA_POOL_TAG);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        // Pre-allocate zeroed member scratch buffer for > 64 state word path (Path B)
        if (pEngine->ulStateWords64 > STACK_FAST_PATH_WORDS)
        {
            // Interleaved double-buffered layout: [WordsMask0[M] | States0[W]] + [WordsMask1[M] | States1[W]]
            // Keeps L2 masks and low L1 state words on the same page and reduces VM register pressure.
            SIZE_T cbScratchWords          = static_cast<SIZE_T>(ulActiveMaskWords64 + pEngine->ulStateWords64) * 2;
            pEngine->pulScratchStateBuffer = static_cast<ULONG64*>(
                ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                cbScratchWords * sizeof(ULONG64),
                                NFA_POOL_TAG));
            if (pEngine->pulScratchStateBuffer == NULL)
            {
                ExFreePoolWithTag(pulTouchedWords, NFA_POOL_TAG);
                ExFreePoolWithTag(pulScratchTargetBits, NFA_POOL_TAG);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
        }

        // Count overflow target words for states whose target closure spans > 1 state word.
        // Accumulated in ULONG64 to enforce bit-31 safety on NFA_INSTRUCTION::ulExtraOffset.
        ULONG64 ullTotalExtraWords = 0;

        for (ULONG ulNodeIdx = 1; ulNodeIdx < ulTrieNodeCount; ulNodeIdx++)
        {
            if (pTrieNodes[ulNodeIdx].ulStateIdx == MAXULONG)
            {
                continue;
            }

            // Radix-compressed heads carry their ulCompressedEndNode's outgoing closure
            ULONG ulClosureNode = (pTrieNodes[ulNodeIdx].ulCompressedEndNode != MAXULONG)
                ? pTrieNodes[ulNodeIdx].ulCompressedEndNode
                : ulNodeIdx;

            ULONG ulWordsUsed = 0;
            ComputeNodeTransitionClosure(pTrieNodes,
                                         ulClosureNode,
                                         pEngine->ulStateWords64,
                                         pulScratchTargetBits,
                                         pulTouchedWords,
                                         &ulWordsUsed);

            // First non-zero target word fits inline in NFA_INSTRUCTION; remaining words spill into pExtraTargets
            if (ulWordsUsed > 1)
            {
                ullTotalExtraWords += static_cast<ULONG64>(ulWordsUsed - 1UL);
            }

            // Sparse-zero only touched words so pulScratchTargetBits remains pre-zeroed in O(touched)
            for (ULONG t = 0; t < ulWordsUsed; t++)
            {
                pulScratchTargetBits[pulTouchedWords[t]] = 0;
            }
        }

        // Bit 31 of NFA_INSTRUCTION::ulExtraOffset is reserved for NFA_INST_LITERAL_RUN_FLAG
        if (ullTotalExtraWords > static_cast<ULONG64>(NFA_INST_LITERAL_RUN_FLAG - 1UL))
        {
            ExFreePoolWithTag(pulTouchedWords, NFA_POOL_TAG);
            ExFreePoolWithTag(pulScratchTargetBits, NFA_POOL_TAG);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        if (ullTotalExtraWords > 0)
        {
            pEngine->pExtraTargets = static_cast<EXTRA_TARGET_WORD*>(
                ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED,
                                static_cast<SIZE_T>(ullTotalExtraWords) * sizeof(EXTRA_TARGET_WORD),
                                NFA_POOL_TAG));
            if (pEngine->pExtraTargets == NULL)
            {
                ExFreePoolWithTag(pulTouchedWords, NFA_POOL_TAG);
                ExFreePoolWithTag(pulScratchTargetBits, NFA_POOL_TAG);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
        }

        *ppulScratchTargetBits = pulScratchTargetBits;
        *ppulTouchedWords      = pulTouchedWords;
        return STATUS_SUCCESS;
    }

    // ---------------------------------------------------------------------------------
    // Populates compiled instructions, cold state metadata, overflow transition targets,
    // per-word SWAR character filter masks, and post-dominating Word-0 '*' metadata.
    // ---------------------------------------------------------------------------------
    VOID PopulateInstructionsAndFilters(_Inout_                                    NFA_ENGINE_DATA* __restrict pEngine,
                                        _In_reads_(ulTrieNodeCount)                const TRIE_NODE* __restrict pTrieNodes,
                                        _In_                                       ULONG                       ulTrieNodeCount,
                                        _Inout_updates_(pEngine->ulStateWords64)   ULONG64* __restrict         pulScratchTargetBits,
                                        _Out_writes_to_(pEngine->ulStateWords64, 0) ULONG* __restrict          pulTouchedWords) const noexcept
    {
        // Populate hot 16-byte instructions, cold state metadata, and per-word SWAR filter masks
        ULONG                          ulExtraCursor   = 0;
        ULONG64* __restrict            pulAcceptStates = GetAcceptStates(pEngine);
        NFA_INSTRUCTION* __restrict    pInstructions   = pEngine->pInstructions;
        NFA_STATE_METADATA* __restrict pStateMetadata  = pEngine->pStateMetadata;
        WORD_SWAR_FILTER* __restrict   pWordFilters    = pEngine->pWordFilters;
        EXTRA_TARGET_WORD* __restrict  pExtraTargets   = pEngine->pExtraTargets;

        for (ULONG ulNodeIdx = 1; ulNodeIdx < ulTrieNodeCount; ulNodeIdx++)
        {
            const TRIE_NODE& rNode      = pTrieNodes[ulNodeIdx];
            ULONG            ulStateIdx = rNode.ulStateIdx;
            if (ulStateIdx == MAXULONG)
            {
                continue;
            }

            NFA_INSTRUCTION&    rInst      = pInstructions[ulStateIdx];
            NFA_STATE_METADATA& rMeta      = pStateMetadata[ulStateIdx];
            Op                  eNodeOp    = rNode.eOp;
            WILD_CARD_SCOPE     eNodeScope = rNode.eScope;
            TChar               chLiteral  = rNode.chLiteral;
            BOOLEAN             bIsRadix   = (rNode.ulCompressedEndNode != MAXULONG);

            rInst.ullTargetBits     = 0;
            rInst.ulExtraOffset     = ulExtraCursor;
            rInst.usTargetWord      = MAXUSHORT;
            rInst.usExtraCount      = 0;

            rMeta.ulFirstMatchIdx   = rNode.ulFirstMatchIdx;
            rMeta.chLiteral         = chLiteral;
            rMeta.eOp               = eNodeOp;
            rMeta.ucDomWord0StarBit = 0xFFU;

            // Mark accepting state bitvector and check if it qualifies as a permanent Word-0 accepting '*' state
            if (rMeta.ulFirstMatchIdx != MAXULONG)
            {
                pulAcceptStates[ulStateIdx >> 6] |= (1ULL << (ulStateIdx & 63));

                // A SCOPE_DEFAULT Op::Star state that is also accepting can never be killed by subsequent input
                if ((ulStateIdx >> 6) == 0 &&
                    eNodeOp == Op::Star &&
                    eNodeScope == WILD_CARD_SCOPE::SCOPE_DEFAULT)
                {
                    pEngine->ullWord0PermanentAcceptMask |= (1ULL << (ulStateIdx & 63));
                }
            }

            ULONG ulClosureNode = bIsRadix ? rNode.ulCompressedEndNode : ulNodeIdx;
            ULONG ulWordsUsed   = 0;
            ComputeNodeTransitionClosure(pTrieNodes,
                                         ulClosureNode,
                                         pEngine->ulStateWords64,
                                         pulScratchTargetBits,
                                         pulTouchedWords,
                                         &ulWordsUsed);

            // Store the first non-zero target state word inline in rInst and spill any additional words to pExtraTargets
            for (ULONG t = 0; t < ulWordsUsed; t++)
            {
                ULONG   w               = pulTouchedWords[t];
                ULONG64 ullBits         = pulScratchTargetBits[w];
                pulScratchTargetBits[w] = 0;

                if (t == 0)
                {
                    rInst.usTargetWord  = static_cast<USHORT>(w);
                    rInst.ullTargetBits = ullBits;
                }
                else
                {
                    EXTRA_TARGET_WORD& rExtra = pExtraTargets[ulExtraCursor++];
                    rExtra.ullTargetBits      = ullBits;
                    rExtra.ulTargetWord       = w;
                    rInst.usExtraCount++;
                }
            }

            // Record Word-0 WILD_CARD_SCOPE::SCOPE_DEFAULT Op::Star states whose closure stays in Word 0
            if ((ulStateIdx >> 6) == 0 &&
                eNodeOp == Op::Star &&
                eNodeScope == WILD_CARD_SCOPE::SCOPE_DEFAULT &&
                rInst.usTargetWord == 0 &&
                rInst.usExtraCount == 0)
            {
                pEngine->ullWord0DefaultStarMask |= (1ULL << (ulStateIdx & 63));
            }

            // Populate SWAR 64-state word compatibility masks for non-Radix states with valid targets.
            // Radix-compressed states are strictly single-active and intercepted by
            // TryAdvanceLiteralRunSwar before FilterActiveStatesSwar.
            if (rInst.usTargetWord != MAXUSHORT && !bIsRadix)
            {
                ULONG             ulWordIdx   = ulStateIdx >> 6;
                ULONG64           ullStateBit = 1ULL << (ulStateIdx & 63);
                WORD_SWAR_FILTER& rFilter     = pWordFilters[ulWordIdx];

                if (eNodeOp == Op::Literal)
                {
                    ULONG ulCode = CharToUlong(chLiteral);
                    if (ulCode < 0x80UL)
                    {
                        rFilter.ullAsciiMatchMask[ulCode] |= ullStateBit;

                        // Pre-populate lowercase ASCII slot ('a'..'z') so FilterActiveStatesSwar is natively
                        // case-insensitive for 0x00..0x7F without calling UpcaseChar() per character.
                        if (m_bCaseInsensitive && ulCode >= 'A' && ulCode <= 'Z')
                        {
                            rFilter.ullAsciiMatchMask[ulCode + ('a' - 'A')] |= ullStateBit;
                        }
                    }
                    else
                    {
                        rFilter.ullNonAsciiLiteralMask |= ullStateBit;
                    }
                }
                else if (eNodeOp == Op::Any || eNodeOp == Op::Star)
                {
                    rFilter.ullNonAsciiWildcardMask |= ullStateBit;

                    for (ULONG ch = 0; ch < 128; ch++)
                    {
                        // SCOPE_PATH_SEGMENT wildcards cannot match or cross backslash separators
                        if (eNodeScope == WILD_CARD_SCOPE::SCOPE_PATH_SEGMENT &&
                            ch == static_cast<ULONG>(kBackslash))
                        {
                            continue;
                        }

                        rFilter.ullAsciiMatchMask[ch] |= ullStateBit;
                    }
                }
            }
        }

        // Compute nearest post-dominating Word-0 SCOPE_DEFAULT Op::Star bit in reverse
        // topological order (BuildPrefixTrie guarantees childIdx > parentIdx). Used by
        // ClassifyWord0DynamicSteadyState to prune exits whose entire unbranched
        // non-accepting subtree exclusively leads to a Word-0 Default Op::Star already
        // permanently active.
        for (ULONG ulNodeIdx = ulTrieNodeCount - 1; ulNodeIdx >= 1; ulNodeIdx--)
        {
            const TRIE_NODE& rNode      = pTrieNodes[ulNodeIdx];
            ULONG            ulStateIdx = rNode.ulStateIdx;
            if (ulStateIdx == MAXULONG || rNode.ulCompressedEndNode != MAXULONG)
            {
                continue;
            }

            NFA_STATE_METADATA& rMeta = pStateMetadata[ulStateIdx];

            if (ulStateIdx < 64 && ((pEngine->ullWord0DefaultStarMask & (1ULL << ulStateIdx)) != 0))
            {
                rMeta.ucDomWord0StarBit = static_cast<UINT8>(ulStateIdx);
            }
            else if (rNode.ulFirstMatchIdx == MAXULONG &&
                     rNode.ulFirstChild != MAXULONG &&
                     pTrieNodes[rNode.ulFirstChild].ulNextSibling == MAXULONG)
            {
                ULONG ulChildState = pTrieNodes[rNode.ulFirstChild].ulStateIdx;
                if (ulChildState != MAXULONG)
                {
                    rMeta.ucDomWord0StarBit = pStateMetadata[ulChildState].ucDomWord0StarBit;
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------
    // Allocates exact-sized pszLiteralRuns and pLiteralRunDescs tables, populates any
    // shared anchored root literal prefix (SWAR Optimization 3), and builds compact
    // 24-byte LITERAL_RUN_DESC entries (inlining endState's NFA_INSTRUCTION) for both
    // Radix-compressed deterministic chains and non-compressed unbranched chains.
    // Packs chain-head (k == 0) descriptors contiguously at the front of
    // pLiteralRunDescs, placing sparse mid-chain restart checkpoints at the tail.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(APC_LEVEL)
    static NTSTATUS BuildLiteralRunsAndDescriptors(_Inout_                          NFA_ENGINE_DATA* __restrict pEngine,
                                                   _Inout_updates_(ulTrieNodeCount) TRIE_NODE* __restrict       pTrieNodes,
                                                   _In_                             ULONG                       ulTrieNodeCount,
                                                   _In_                             ULONG                       ulRootPrefixLen) noexcept
    {
        auto IsRestartCheckpoint = [](TChar chPrev, ULONG ulK) noexcept -> BOOLEAN
        {
            return (chPrev == kBackslash) || ((ulK & 63UL) == 0);
        };

        // Mark root prefix nodes visited so mid-Trie literal-run scans ignore them
        if (ulRootPrefixLen > 0)
        {
            ULONG ulWalk = 0;
            for (ULONG idx = 0; idx < ulRootPrefixLen; idx++)
            {
                ulWalk                      = pTrieNodes[ulWalk].ulFirstChild;
                pTrieNodes[ulWalk].ucFlags |= TRIE_FLAG_LITERAL_VISITED;
            }
        }

        // Pass 1: Count exact literal-run character storage, front-loaded chain-head
        // descriptors, and sparse mid-chain restart checkpoints (non-compressed chains).
        ULONG64 ullTotalChars     = static_cast<ULONG64>(ulRootPrefixLen);
        ULONG   ulHeadDescCount   = 0;
        ULONG   ulCheckpointCount = 0;

        for (ULONG ulNodeIdx = 1; ulNodeIdx < ulTrieNodeCount; ulNodeIdx++)
        {
            TRIE_NODE& rNode = pTrieNodes[ulNodeIdx];
            if (rNode.ulStateIdx == MAXULONG || (rNode.ucFlags & TRIE_FLAG_LITERAL_VISITED) != 0)
            {
                continue;
            }

            if (rNode.ulCompressedEndNode != MAXULONG)
            {
                ULONG ulRunLen = 1;
                ULONG ulWalk   = ulNodeIdx;
                while (ulWalk != rNode.ulCompressedEndNode)
                {
                    ulWalk = pTrieNodes[ulWalk].ulFirstChild;
                    ulRunLen++;
                }

                ullTotalChars   += ulRunLen;
                ulHeadDescCount += 1;
                rNode.ucFlags   |= TRIE_FLAG_LITERAL_RUN_HEAD;
                continue;
            }

            if (rNode.eOp != Op::Literal)
            {
                continue;
            }

            ULONG ulEndNode = ulNodeIdx;
            ULONG ulRunLen  = WalkUnbranchedLiteralChain(pTrieNodes, ulNodeIdx, &ulEndNode);

            // Mark all nodes in this chain visited so sub-chains are not rescanned
            ULONG ulWalk = ulNodeIdx;
            for (ULONG k = 0; k < ulRunLen; k++)
            {
                pTrieNodes[ulWalk].ucFlags |= TRIE_FLAG_LITERAL_VISITED;
                ulWalk                      = pTrieNodes[ulWalk].ulFirstChild;
            }

            if (ulRunLen >= CHARS_PER_QUAD)
            {
                ullTotalChars   += ulRunLen;
                ulHeadDescCount += 1;
                rNode.ucFlags   |= TRIE_FLAG_LITERAL_RUN_HEAD;

                TChar chPrev = rNode.chLiteral;
                ulWalk       = rNode.ulFirstChild;
                for (ULONG k = 1; k + CHARS_PER_QUAD <= ulRunLen; k++)
                {
                    if (IsRestartCheckpoint(chPrev, k))
                    {
                        ulCheckpointCount++;
                    }

                    chPrev = pTrieNodes[ulWalk].chLiteral;
                    ulWalk = pTrieNodes[ulWalk].ulFirstChild;
                }
            }
        }

        ULONG64 ullTotalDescs = static_cast<ULONG64>(ulHeadDescCount) + static_cast<ULONG64>(ulCheckpointCount);
        if (ullTotalChars > static_cast<ULONG64>(MAXULONG) ||
            ullTotalDescs > static_cast<ULONG64>(NFA_INST_LITERAL_RUN_FLAG - 1UL))
        {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        if (ullTotalChars == 0)
        {
            pEngine->ulPrefixLength = 0;
            return STATUS_SUCCESS;
        }

        TChar* __restrict pszLiteralRuns = static_cast<TChar*>(
            ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED,
                            static_cast<SIZE_T>(ullTotalChars) * sizeof(TChar),
                            NFA_POOL_TAG));
        if (pszLiteralRuns == NULL)
        {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        pEngine->pszLiteralRuns = pszLiteralRuns;

        LITERAL_RUN_DESC* __restrict pRunDescs = NULL;
        if (ullTotalDescs > 0)
        {
            pRunDescs = static_cast<LITERAL_RUN_DESC*>(
                ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED,
                                static_cast<SIZE_T>(ullTotalDescs) * sizeof(LITERAL_RUN_DESC),
                                NFA_POOL_TAG));
            if (pRunDescs == NULL)
            {
                return STATUS_INSUFFICIENT_RESOURCES;
            }

            pEngine->pLiteralRunDescs = pRunDescs;
        }

        // Populate shared anchored root literal prefix at pszLiteralRuns[0 .. ulRootPrefixLen - 1]
        ULONG ulRunCharCursor = 0;
        if (ulRootPrefixLen > 0)
        {
            ULONG ulWalk = 0;
            for (ULONG idx = 0; idx < ulRootPrefixLen; idx++)
            {
                ulWalk                            = pTrieNodes[ulWalk].ulFirstChild;
                pszLiteralRuns[ulRunCharCursor++] = pTrieNodes[ulWalk].chLiteral;
            }

            pEngine->ulPrefixLength = ulRootPrefixLen;
        }

        if (ullTotalDescs == 0)
        {
            return STATUS_SUCCESS;
        }

        // Pass 2: Populate pszLiteralRuns and front-loaded pLiteralRunDescs.
        // Chain heads pack contiguously in pRunDescs[0 .. ulHeadDescCount - 1];
        // sparse mid-chain checkpoints pack in pRunDescs[ulHeadDescCount .. ullTotalDescs - 1].
        NFA_INSTRUCTION* __restrict pInstructions      = pEngine->pInstructions;
        ULONG                       ulHeadCursor       = 0;
        ULONG                       ulCheckpointCursor = ulHeadDescCount;

        auto EmitRunDesc = [&](ULONG                  ulStateIdx,
                               ULONG                  ulDescIdx,
                               const NFA_INSTRUCTION& rEndInst,
                               ULONG                  ulRunOffset,
                               ULONG                  ulRunLength) noexcept
        {
            LITERAL_RUN_DESC& rDesc                 = pRunDescs[ulDescIdx];
            rDesc.EndInst                           = rEndInst;
            rDesc.ulRunOffset                       = ulRunOffset;
            rDesc.ulRunLength                       = ulRunLength;
            pInstructions[ulStateIdx].ulExtraOffset = NFA_INST_LITERAL_RUN_FLAG | ulDescIdx;
        };

        for (ULONG ulNodeIdx = 1; ulNodeIdx < ulTrieNodeCount; ulNodeIdx++)
        {
            const TRIE_NODE& rNode = pTrieNodes[ulNodeIdx];
            if ((rNode.ucFlags & TRIE_FLAG_LITERAL_RUN_HEAD) == 0)
            {
                continue;
            }

            ULONG ulBaseOffset = ulRunCharCursor;

            if (rNode.ulCompressedEndNode != MAXULONG)
            {
                ULONG ulRunLen = 0;
                ULONG ulWalk   = ulNodeIdx;
                while (TRUE)
                {
                    pszLiteralRuns[ulRunCharCursor++] = pTrieNodes[ulWalk].chLiteral;
                    ulRunLen++;
                    if (ulWalk == rNode.ulCompressedEndNode)
                    {
                        break;
                    }

                    ulWalk = pTrieNodes[ulWalk].ulFirstChild;
                }

                // Move endNode's precomputed transition into rDesc.EndInst and flag headState
                // as a pure Radix literal-run dispatcher (usTargetWord = MAXUSHORT).
                ULONG                 ulHeadState        = rNode.ulStateIdx;
                const NFA_INSTRUCTION EndInstCopy        = pInstructions[ulHeadState];
                pInstructions[ulHeadState].ullTargetBits = 0;
                pInstructions[ulHeadState].usTargetWord  = MAXUSHORT;
                pInstructions[ulHeadState].usExtraCount  = 0;
                EmitRunDesc(ulHeadState, ulHeadCursor++, EndInstCopy, ulBaseOffset, ulRunLen);
            }
            else
            {
                ULONG ulEndNode  = ulNodeIdx;
                ULONG ulRunLen   = WalkUnbranchedLiteralChain(pTrieNodes, ulNodeIdx, &ulEndNode);
                ULONG ulEndState = pTrieNodes[ulEndNode].ulStateIdx;

                ULONG ulWalk = ulNodeIdx;
                for (ULONG k = 0; k < ulRunLen; k++)
                {
                    pszLiteralRuns[ulRunCharCursor++] = pTrieNodes[ulWalk].chLiteral;
                    ulWalk                            = pTrieNodes[ulWalk].ulFirstChild;
                }

                // Snapshot endState's outgoing instruction (never carries NFA_INST_LITERAL_RUN_FLAG);
                // preserve ullTargetBits/usTargetWord (usExtraCount == 0) for multi-state stepping.
                const NFA_INSTRUCTION EndInstCopy = pInstructions[ulEndState];
                EmitRunDesc(rNode.ulStateIdx, ulHeadCursor++, EndInstCopy, ulBaseOffset, ulRunLen);

                // Emit sparse mid-chain restart checkpoints at the tail of pLiteralRunDescs
                TChar chPrev = rNode.chLiteral;
                ulWalk       = rNode.ulFirstChild;
                for (ULONG k = 1; k + CHARS_PER_QUAD <= ulRunLen; k++)
                {
                    if (IsRestartCheckpoint(chPrev, k))
                    {
                        EmitRunDesc(pTrieNodes[ulWalk].ulStateIdx,
                                    ulCheckpointCursor++,
                                    EndInstCopy,
                                    ulBaseOffset + k,
                                    ulRunLen - k);
                    }

                    chPrev = pTrieNodes[ulWalk].chLiteral;
                    ulWalk = pTrieNodes[ulWalk].ulFirstChild;
                }
            }
        }

        return STATUS_SUCCESS;
    }

    // ---------------------------------------------------------------------------------
    // Configures SWAR Optimization 2 (Steady-State '*' 64-Bit Fast-Forward) when the
    // starting anchor node (virtual root 0 or end of a shared root prefix) has a single
    // default-scope '*' child whose exits are all literals:
    //   - 1 literal exit with 1 literal child (e.g., *system32*): 2-char SWAR digraph
    //   - 1 literal exit with multiple literal children (e.g., *.exe/*.dll): 16-byte LUT
    //   - 1 or 2 literal exits: dual-broadcast SWAR
    //   - 3+ literal exits: direct 1-branch-per-quad parallel Word-0 ASCII SWAR filter
    // ---------------------------------------------------------------------------------
    VOID ConfigureStarSteadyStateSkip(_Inout_ NFA_ENGINE_DATA* __restrict pEngine,
                                      _In_    const TRIE_NODE* __restrict pTrieNodes,
                                      _In_    ULONG                       ulAnchorNode) const noexcept
    {
        ULONG ulRootChild = pTrieNodes[ulAnchorNode].ulFirstChild;
        if (ulRootChild == MAXULONG ||
            pTrieNodes[ulRootChild].ulNextSibling != MAXULONG ||
            pTrieNodes[ulRootChild].eOp != Op::Star ||
            pTrieNodes[ulRootChild].eScope != WILD_CARD_SCOPE::SCOPE_DEFAULT ||
            !HasOnlyWord0InitialStates(pEngine))
        {
            return;
        }

        TChar   chExit1      = 0;
        TChar   chExit2      = 0;
        ULONG   ulExitCount  = 0;
        BOOLEAN bAllLiterals = TRUE;

        // Inspect all children of the root '*' node.
        // Note: Op::Star never has Op::Accept children (patterns ending in '*' attach directly to Op::Star).
        ULONG ulStarChild = pTrieNodes[ulRootChild].ulFirstChild;
        while (ulStarChild != MAXULONG)
        {
            if (pTrieNodes[ulStarChild].eOp == Op::Literal)
            {
                if (ulExitCount == 0)
                {
                    chExit1 = pTrieNodes[ulStarChild].chLiteral;
                }
                else if (ulExitCount == 1)
                {
                    chExit2 = pTrieNodes[ulStarChild].chLiteral;
                }

                ulExitCount++;
            }
            else
            {
                bAllLiterals = FALSE;
                break;
            }

            ulStarChild = pTrieNodes[ulStarChild].ulNextSibling;
        }

        if (!bAllLiterals || ulExitCount == 0)
        {
            return;
        }

        // Case 1: Single literal exit whose children are all Op::Literal
        if (ulExitCount == 1)
        {
            ULONG ulExitNodeIdx = pTrieNodes[ulRootChild].ulFirstChild;
            ULONG ulNextChild   = pTrieNodes[ulExitNodeIdx].ulFirstChild;

            if (pTrieNodes[ulExitNodeIdx].ulFirstMatchIdx == MAXULONG &&
                ulNextChild != MAXULONG)
            {
                // Case 1A: Single literal child (e.g., *system32*, *mimikatz*) -> 2-char SWAR digraph
                if (pTrieNodes[ulNextChild].ulNextSibling == MAXULONG &&
                    pTrieNodes[ulNextChild].eOp == Op::Literal)
                {
                    pEngine->ullSteadyStateWord0   = pEngine->pulInitialStates[0];
                    pEngine->ullStarExitBroadcast1 = CharToUint64(chExit1) * SWAR_LANE_ONES;
                    pEngine->ullStarExitBroadcast2 = CharToUint64(pTrieNodes[ulNextChild].chLiteral) * SWAR_LANE_ONES;
                    pEngine->eRootSteadyStateKind  = RootSteadyStateKind::SingleExitWithNextChar;
                    return;
                }

                // Case 1B: Multiple literal children (e.g., *.exe / *.dll / *.sys) -> 16-byte 2nd-char LUT
                BOOLEAN bAllNextLiterals = TRUE;
                BOOLEAN bStopOnNonAscii2 = (sizeof(TChar) == 2 && m_bCaseInsensitive) ? TRUE : FALSE;
                UCHAR   ucNextLut[16]    = {};

                while (ulNextChild != MAXULONG)
                {
                    if (pTrieNodes[ulNextChild].eOp != Op::Literal)
                    {
                        bAllNextLiterals = FALSE;
                        break;
                    }

                    ULONG ulNextCode = CharToUlong(pTrieNodes[ulNextChild].chLiteral);
                    if (ulNextCode < 0x80UL)
                    {
                        AddAsciiCodeToNibbleLut16(ucNextLut, ulNextCode, m_bCaseInsensitive);
                    }
                    else
                    {
                        bStopOnNonAscii2 = TRUE;
                    }

                    ulNextChild = pTrieNodes[ulNextChild].ulNextSibling;
                }

                if (bAllNextLiterals)
                {
                    RtlCopyMemory(pEngine->ucRootStarNextLut, ucNextLut, sizeof(ucNextLut));
                    pEngine->ullSteadyStateWord0         = pEngine->pulInitialStates[0];
                    pEngine->ullStarExitBroadcast1       = CharToUint64(chExit1) * SWAR_LANE_ONES;
                    pEngine->ullStarExitBroadcast2       = pEngine->ullStarExitBroadcast1;
                    pEngine->bRootStarNextStopOnNonAscii = bStopOnNonAscii2;
                    pEngine->eRootSteadyStateKind        = RootSteadyStateKind::SingleExitWithNextLut;
                    return;
                }
            }
        }

        // Case 2: 1 or 2 literal exits -> dual-broadcast 64-bit SWAR
        if (ulExitCount == 1 || ulExitCount == 2)
        {
            pEngine->ullSteadyStateWord0   = pEngine->pulInitialStates[0];
            pEngine->ullStarExitBroadcast1 = CharToUint64(chExit1) * SWAR_LANE_ONES;
            pEngine->ullStarExitBroadcast2 = (ulExitCount == 2)
                ? (CharToUint64(chExit2) * SWAR_LANE_ONES)
                : pEngine->ullStarExitBroadcast1;
            pEngine->eRootSteadyStateKind  = RootSteadyStateKind::DualBroadcast;
            return;
        }

        // Case 3: 3+ literal exits -> precomputed direct 1-branch-per-quad Word-0 SWAR filter
        pEngine->ullSteadyStateWord0  = pEngine->pulInitialStates[0];
        pEngine->eRootSteadyStateKind = RootSteadyStateKind::SwarFilter;
    }

    // ---------------------------------------------------------------------------------
    // Compiles a contiguous or indexed subset of normalized PATTERN_ENTRY records from
    // m_pPatterns into pEngine without copying raw pattern buffers.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(APC_LEVEL)
    NTSTATUS CompilePatternSubset(_Inout_                       NFA_ENGINE_DATA* __restrict pEngine,
                                  _In_reads_opt_(ulSubsetCount) const ULONG* __restrict     pulSubsetIndices,
                                  _In_                          ULONG                       ulSubsetCount,
                                  _In_                          BOOLEAN                     bAllowLeadingAnyStripping) noexcept
    {
        // Step 0: Decide whether compile-time leading-'?' stripping activates on this subset
        if (bAllowLeadingAnyStripping)
        {
            NTSTATUS ntStripStatus = AnalyzeAndConfigureLeadingAnyStripping(pEngine,
                                                                            pulSubsetIndices,
                                                                            ulSubsetCount);
            if (!NT_SUCCESS(ntStripStatus))
            {
                return ntStripStatus;
            }
        }

        // Step 1: Insert all normalized patterns (past any stripped leading '?') into the prefix Trie
        TRIE_NODE* pTrieNodes      = NULL;
        ULONG      ulTrieNodeCount = 0;
        NTSTATUS   ntStatus        = BuildPrefixTrie(pEngine,
                                                     pulSubsetIndices,
                                                     ulSubsetCount,
                                                     &pTrieNodes,
                                                     &ulTrieNodeCount);
        if (!NT_SUCCESS(ntStatus))
        {
            return ntStatus;
        }

        // Step 2: Detect any shared anchored root literal prefix, Radix-compress strictly
        // deterministic literal chains, and assign state indices using Chain-Contiguous
        // Sibling BFS so live post-prefix states start in Word 0.
        ULONG ulLastPrefNode  = 0;
        ULONG ulRootPrefixLen = FindSharedRootLiteralPrefix(pTrieNodes, &ulLastPrefNode);
        ULONG ulAnchorNode    = (ulRootPrefixLen > 0) ? ulLastPrefNode : 0;
        ULONG ulStateCount    = 0;

        ntStatus = AssignStateIndicesBfs(pTrieNodes,
                                         ulTrieNodeCount,
                                         ulAnchorNode,
                                         &ulStateCount);
        if (!NT_SUCCESS(ntStatus))
        {
            ExFreePoolWithTag(pTrieNodes, NFA_POOL_TAG);
            return ntStatus;
        }

        // Step 3: Allocate and populate runtime NFA instruction, cold state metadata, and SWAR filter tables
        ULONG64* pulScratchTargetBits = NULL;
        ULONG*   pulTouchedWords      = NULL;
        ntStatus = AllocateRuntimeTables(pEngine,
                                         pTrieNodes,
                                         ulTrieNodeCount,
                                         ulStateCount,
                                         &pulScratchTargetBits,
                                         &pulTouchedWords);
        if (!NT_SUCCESS(ntStatus))
        {
            ExFreePoolWithTag(pTrieNodes, NFA_POOL_TAG);
            return ntStatus;
        }

        PopulateInstructionsAndFilters(pEngine,
                                       pTrieNodes,
                                       ulTrieNodeCount,
                                       pulScratchTargetBits,
                                       pulTouchedWords);
        ExFreePoolWithTag(pulTouchedWords, NFA_POOL_TAG);
        ExFreePoolWithTag(pulScratchTargetBits, NFA_POOL_TAG);

        // Step 4: Build exact-sized literal-run buffer (including shared anchored root prefix)
        // and front-loaded 24-byte LITERAL_RUN_DESC table for Radix and mid-Trie literal runs.
        ntStatus = BuildLiteralRunsAndDescriptors(pEngine,
                                                  pTrieNodes,
                                                  ulTrieNodeCount,
                                                  ulRootPrefixLen);
        if (!NT_SUCCESS(ntStatus))
        {
            ExFreePoolWithTag(pTrieNodes, NFA_POOL_TAG);
            return ntStatus;
        }

        // Step 5: Compute initial active states and hierarchy masks directly from ulAnchorNode
        ComputeClosureAndHierarchyMasks(pEngine,
                                        pTrieNodes,
                                        ulAnchorNode,
                                        pEngine->pulInitialStates,
                                        GetInitialWordsMask(pEngine),
                                        &pEngine->ulInitialSuperMask);

        // Step 6: Configure SWAR Optimization 2 (Steady-State '*' 2-Char / Next-LUT / Dual-Broadcast / SWAR Filter)
        ConfigureStarSteadyStateSkip(pEngine, pTrieNodes, ulAnchorNode);

        ExFreePoolWithTag(pTrieNodes, NFA_POOL_TAG);
        return STATUS_SUCCESS;
    }

    // ---------------------------------------------------------------------------------
    // SWAR Optimization 3A: Compares an unbranched run of Op::Literal characters
    // (>= CHARS_PER_QUAD) 8 bytes (4 WCHARs or 8 CHARs) at a time in-register, using
    // an overlapping 64-bit tail load at (ulRunLen - CHARS_PER_QUAD) for unaligned tails.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    static __forceinline BOOLEAN VerifyLiteralRunSwar(_In_reads_(ulRunLen) const TChar* __restrict pszText,
                                                      _In_reads_(ulRunLen) const TChar* __restrict pszExpected,
                                                      _In_                 ULONG                   ulRunLen) noexcept
    {
        // Compare full 64-bit quads (CHARS_PER_QUAD characters per step)
        for (ULONG i = 0; i + CHARS_PER_QUAD <= ulRunLen; i += CHARS_PER_QUAD)
        {
            if (ReadNormalizedQuad<bCaseInsensitive>(pszText + i) != Read64Safe(pszExpected + i))
            {
                return FALSE;
            }
        }

        // Handle remaining unaligned tail characters via an overlapping 64-bit load
        if ((ulRunLen & CHARS_PER_QUAD_MASK) != 0)
        {
            ULONG ulTailIdx = ulRunLen - CHARS_PER_QUAD;
            if (ReadNormalizedQuad<bCaseInsensitive>(pszText + ulTailIdx) != Read64Safe(pszExpected + ulTailIdx))
            {
                return FALSE;
            }
        }

        return TRUE;
    }

    // ---------------------------------------------------------------------------------
    // SWAR Optimization 3B: Verifies a shared anchored literal prefix starting at
    // cchBaseOffset 8 bytes (4 WCHARs or 8 CHARs) at a time before entering the NFA VM.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    static __forceinline BOOLEAN VerifyRootLiteralPrefixSwar(_In_                   const NFA_ENGINE_DATA* __restrict pEngine,
                                                             _In_reads_opt_(cchLen) const TChar* __restrict           pszText,
                                                             _In_                   size_t                            cchLen,
                                                             _In_                   size_t                            cchBaseOffset) noexcept
    {
        // Input shorter than the mandatory shared root prefix cannot match any pattern
        if (pszText == NULL || (cchLen - cchBaseOffset) < pEngine->ulPrefixLength)
        {
            return FALSE;
        }

        return VerifyLiteralRunSwar<bCaseInsensitive>(pszText + cchBaseOffset,
                                                      pEngine->pszLiteralRuns,
                                                      pEngine->ulPrefixLength);
    }

    // ---------------------------------------------------------------------------------
    // Walks ulStateIdx's MATCH_LINK_NODE chain and returns the first match-link index
    // satisfying ulStartReqKey, or MAXULONG if none matches (used strictly when
    // pEngine->pMatchStartReqs != NULL).
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG FindFirstMatchingLinkForStart(_In_ const NFA_ENGINE_DATA* __restrict pEngine,
                                                             _In_ ULONG                             ulStateIdx,
                                                             _In_ ULONG                             ulStartReqKey) noexcept
    {
        const MATCH_LINK_NODE* __restrict pMatchLinks    = pEngine->pMatchLinks;
        const UINT8* __restrict           pStartReqs     = pEngine->pMatchStartReqs;
        ULONG                             ulMatchNodeIdx = pEngine->pStateMetadata[ulStateIdx].ulFirstMatchIdx;

        while (ulMatchNodeIdx != MAXULONG)
        {
            if (MatchesStartRequirement(pStartReqs[ulMatchNodeIdx], ulStartReqKey))
            {
                return ulMatchNodeIdx;
            }

            ulMatchNodeIdx = pMatchLinks[ulMatchNodeIdx].ulNextMatchIdx;
        }

        return MAXULONG;
    }

    // ---------------------------------------------------------------------------------
    // Cold helper restricting ullWord0PermanentAcceptMask to states possessing at least
    // one MATCH_LINK_NODE valid for ulStartReqKey (used strictly when leading-'?'
    // stripping is active on pEngine). Guarantees that any bit remaining in the returned
    // mask yields a valid MatchFirst early-exit.
    // ---------------------------------------------------------------------------------
    static __declspec(noinline) ULONG64 FilterPermAcceptMaskForStart(_In_ const NFA_ENGINE_DATA* __restrict pEngine,
                                                                     _In_ ULONG                             ulStartReqKey) noexcept
    {
        ULONG64 ullWalk     = pEngine->ullWord0PermanentAcceptMask;
        ULONG64 ullFiltered = 0;

        while (ullWalk != 0)
        {
            ULONG ulBit = 0;
            _BitScanForward64(&ulBit, ullWalk);
            ullWalk &= (ullWalk - 1);

            if (FindFirstMatchingLinkForStart(pEngine, ulBit, ulStartReqKey) != MAXULONG)
            {
                ullFiltered |= (1ULL << ulBit);
            }
        }

        return ullFiltered;
    }

    // ---------------------------------------------------------------------------------
    // Hoists the per-VM permanent accepting state bitmask so the hot loop checks a
    // single pre-filtered register mask for both MatchFirst and MatchAll.
    // ---------------------------------------------------------------------------------
    static __forceinline ULONG64 ComputePermAcceptMask(_In_ const NFA_ENGINE_DATA* __restrict pEngine,
                                                       _In_ BOOLEAN                           bMatchFirst,
                                                       _In_ ULONG                             ulStartReqKey) noexcept
    {
        ULONG64 ullPermAcceptMask = bMatchFirst ? pEngine->ullWord0PermanentAcceptMask : 0ULL;
        if (ullPermAcceptMask != 0 && pEngine->pMatchStartReqs != NULL) [[unlikely]]
        {
            ullPermAcceptMask = FilterPermAcceptMaskForStart(pEngine, ulStartReqKey);
        }

        return ullPermAcceptMask;
    }

    // ---------------------------------------------------------------------------------
    // Resolves an active un-killable Word-0 WILD_CARD_SCOPE::SCOPE_DEFAULT Op::Star
    // accepting state during a MatchFirst query. Caller passes pre-masked
    // ullPermAcceptBits = (ullStates0 & ullPermAcceptMask) != 0, guaranteed to contain
    // at least one match valid for ulStartReqKey.
    // ---------------------------------------------------------------------------------
    static __forceinline BOOLEAN CheckWord0PermanentAccept(_In_      const NFA_ENGINE_DATA* __restrict pEngine,
                                                           _In_      ULONG64                           ullPermAcceptBits,
                                                           _Out_opt_ TContext* __restrict              pOutContext,
                                                           _In_      ULONG                             ulStartReqKey) noexcept
    {
        if (pOutContext != NULL)
        {
            ULONG ulStateBit = 0;
            _BitScanForward64(&ulStateBit, ullPermAcceptBits);

            if (pEngine->pMatchStartReqs == NULL) [[likely]]
            {
                ULONG ulMatchNodeIdx = pEngine->pStateMetadata[ulStateBit].ulFirstMatchIdx;
                if (ulMatchNodeIdx != MAXULONG)
                {
                    *pOutContext = pEngine->pMatchLinks[ulMatchNodeIdx].Context;
                }
            }
            else [[unlikely]]
            {
                ULONG ulMatchNodeIdx = FindFirstMatchingLinkForStart(pEngine, ulStateBit, ulStartReqKey);
                if (ulMatchNodeIdx != MAXULONG)
                {
                    *pOutContext = pEngine->pMatchLinks[ulMatchNodeIdx].Context;
                }
            }
        }

        return TRUE;
    }

    // ---------------------------------------------------------------------------------
    // Attempts to fast-forward over an unbranched Op::Literal run >= CHARS_PER_QUAD
    // when only a single NFA state is currently active.
    // Checks NFA_INST_LITERAL_RUN_FLAG directly on the hot 16-byte NFA_INSTRUCTION and
    // indexes the compact 24-byte LITERAL_RUN_DESC (which inlines EndInst), avoiding
    // both pStateMetadata[head] and pInstructions[endState] lookups.
    // Returns:
    //   0 : State does not start a literal run >= CHARS_PER_QUAD (continue normal step).
    //   1 : Run matched and *pcchOffset was advanced; *ppEndInst receives the end state.
    //  -1 : Run failed to match or reached a dead-end state (abort VM with FALSE).
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    _Success_(return > 0)
    static __forceinline INT TryAdvanceLiteralRunSwar(_In_               const NFA_ENGINE_DATA* __restrict  pEngine,
                                                      _In_               ULONG                              ulSingleStateIdx,
                                                      _In_reads_(cchLen) const TChar* __restrict            pszText,
                                                      _In_               size_t                             cchLen,
                                                      _Inout_            size_t* __restrict                 pcchOffset,
                                                      _Outptr_           const NFA_INSTRUCTION** __restrict ppEndInst) noexcept
    {
        // Fast check on the hot instruction word before touching literal-run descriptors
        const NFA_INSTRUCTION& rSingleInst = pEngine->pInstructions[ulSingleStateIdx];
        if ((rSingleInst.ulExtraOffset & NFA_INST_LITERAL_RUN_FLAG) == 0)
        {
            *ppEndInst = NULL;
            return 0;
        }

        const LITERAL_RUN_DESC& rDesc    = pEngine->pLiteralRunDescs[rSingleInst.ulExtraOffset & ~NFA_INST_LITERAL_RUN_FLAG];
        ULONG                   ulRunLen = rDesc.ulRunLength;

        // Fail immediately if remaining input is shorter than the literal run or fails SWAR comparison
        size_t cchOffset = *pcchOffset;
        if (cchLen - cchOffset < ulRunLen ||
            !VerifyLiteralRunSwar<bCaseInsensitive>(pszText + cchOffset,
                                                    pEngine->pszLiteralRuns + rDesc.ulRunOffset,
                                                    ulRunLen))
        {
            *ppEndInst = NULL;
            return -1;
        }

        if (rDesc.EndInst.usTargetWord == MAXUSHORT)
        {
            *ppEndInst = NULL;
            return -1;
        }

        *pcchOffset = cchOffset + ulRunLen;
        *ppEndInst  = &rDesc.EndInst;
        return 1;
    }

    // ---------------------------------------------------------------------------------
    // Applies all outgoing target state bits (primary target word + any overflow target
    // words) of rInst into the Path A (<= 64 state words) state and mask buffers.
    // Derives the 64-bit word-mask bit in-register via (1ULL << (ulTargetWord & 63)).
    // ---------------------------------------------------------------------------------
    static __forceinline VOID ApplyInstructionTargetsStack(_In_                                     const NFA_ENGINE_DATA* __restrict pEngine,
                                                           _In_                                     const NFA_INSTRUCTION& __restrict rInst,
                                                           _Inout_updates_(pEngine->ulStateWords64) ULONG64* __restrict               pTargetStates,
                                                           _Inout_                                  ULONG64& __restrict               rulWordsMask) noexcept
    {
        // Apply primary inline target word and set its corresponding bit in rulWordsMask
        ULONG ulTargetWord           = rInst.usTargetWord;
        pTargetStates[ulTargetWord] |= rInst.ullTargetBits;
        rulWordsMask                |= (1ULL << (ulTargetWord & 63));

        // Apply any overflow target words (masking off NFA_INST_LITERAL_RUN_FLAG defensively)
        if (rInst.usExtraCount != 0)
        {
            const EXTRA_TARGET_WORD* __restrict pExtra = &pEngine->pExtraTargets[rInst.ulExtraOffset & ~NFA_INST_LITERAL_RUN_FLAG];
            for (ULONG e = 0; e < rInst.usExtraCount; e++)
            {
                ULONG ulExtraWord           = pExtra[e].ulTargetWord;
                pTargetStates[ulExtraWord] |= pExtra[e].ullTargetBits;
                rulWordsMask               |= (1ULL << (ulExtraWord & 63));
            }
        }
    }

    // ---------------------------------------------------------------------------------
    // Applies all outgoing target state bits (primary target word + any overflow target
    // words) of rInst into the Path B (> 64 state words) 3-level hierarchy buffers.
    // Derives 2-level and 3-level hierarchy mask bits in-register from ulTargetWord.
    // ---------------------------------------------------------------------------------
    static __forceinline VOID ApplyInstructionTargetsSuper(_In_                                     const NFA_ENGINE_DATA* __restrict pEngine,
                                                           _In_                                     const NFA_INSTRUCTION& __restrict rInst,
                                                           _Inout_updates_(pEngine->ulStateWords64) ULONG64* __restrict               pTargetStates,
                                                           _Inout_                                  ULONG64* __restrict               pTargetWordsMask,
                                                           _Inout_                                  ULONG64& __restrict               rulSuperMask) noexcept
    {
        // Apply primary target word and propagate dirty bits up to 2nd-level mask and 3rd-level supermask
        ULONG ulTargetWord           = rInst.usTargetWord;
        ULONG ulMaskIdx              = ulTargetWord >> 6;

        pTargetStates[ulTargetWord] |= rInst.ullTargetBits;
        pTargetWordsMask[ulMaskIdx] |= (1ULL << (ulTargetWord & 63));
        rulSuperMask                |= (1ULL << (ulMaskIdx & 63));

        // Apply any overflow target words across the 3-level bitset hierarchy
        if (rInst.usExtraCount != 0)
        {
            const EXTRA_TARGET_WORD* __restrict pExtra = &pEngine->pExtraTargets[rInst.ulExtraOffset & ~NFA_INST_LITERAL_RUN_FLAG];
            for (ULONG e = 0; e < rInst.usExtraCount; e++)
            {
                ULONG ulExtraWord              = pExtra[e].ulTargetWord;
                ULONG ulExtraMask              = ulExtraWord >> 6;

                pTargetStates[ulExtraWord]    |= pExtra[e].ullTargetBits;
                pTargetWordsMask[ulExtraMask] |= (1ULL << (ulExtraWord & 63));
                rulSuperMask                  |= (1ULL << (ulExtraMask & 63));
            }
        }
    }

    // ---------------------------------------------------------------------------------
    // Extracts all matching pattern contexts from a surviving state word at the end of
    // input evaluation, enforcing pEngine->pMatchStartReqs when leading-'?' stripping
    // is active. Returns TRUE if bMatchFirst is set and a match was resolved.
    // ---------------------------------------------------------------------------------
    static __forceinline BOOLEAN HarvestWordMatches(_In_                           const NFA_ENGINE_DATA* __restrict pEngine,
                                                    _In_                           ULONG                             ulWordIdx,
                                                    _In_                           ULONG64                           ullWordStates,
                                                    _Out_writes_opt_(ulMaxMatches) TContext* __restrict              pOutContexts,
                                                    _In_                           ULONG                             ulMaxMatches,
                                                    _Inout_                        ULONG& __restrict                 rulMatched,
                                                    _In_                           BOOLEAN                           bMatchFirst,
                                                    _In_                           ULONG                             ulStartReqKey) noexcept
    {
        // Filter surviving active states in this word down to accepting states only
        const ULONG64* __restrict            pulAcceptStates = GetAcceptStates(pEngine);
        const NFA_STATE_METADATA* __restrict pStateMetadata  = pEngine->pStateMetadata;
        const MATCH_LINK_NODE* __restrict    pMatchLinks     = pEngine->pMatchLinks;
        const UINT8* __restrict              pStartReqs      = pEngine->pMatchStartReqs;
        ULONG64                              ulAcceptBits    = ullWordStates & pulAcceptStates[ulWordIdx];
        ULONG                                ulBaseStateIdx  = ulWordIdx << 6;

        while (ulAcceptBits != 0)
        {
            ULONG ulStateBit = 0;
            _BitScanForward64(&ulStateBit, ulAcceptBits);
            ulAcceptBits &= (ulAcceptBits - 1);

            // Walk the singly-linked list of pattern contexts associated with this accepting state
            ULONG ulMatchNodeIdx = pStateMetadata[ulBaseStateIdx + ulStateBit].ulFirstMatchIdx;

            while (ulMatchNodeIdx != MAXULONG)
            {
                const MATCH_LINK_NODE& rMatchLink = pMatchLinks[ulMatchNodeIdx];

                if (pStartReqs != NULL) [[unlikely]]
                {
                    if (!MatchesStartRequirement(pStartReqs[ulMatchNodeIdx], ulStartReqKey))
                    {
                        ulMatchNodeIdx = rMatchLink.ulNextMatchIdx;
                        continue;
                    }
                }

                if (bMatchFirst)
                {
                    if (pOutContexts != NULL)
                    {
                        *pOutContexts = rMatchLink.Context;
                    }

                    return TRUE;
                }

                if (pOutContexts != NULL && rulMatched < ulMaxMatches)
                {
                    pOutContexts[rulMatched] = rMatchLink.Context;
                }

                rulMatched++;
                ulMatchNodeIdx = rMatchLink.ulNextMatchIdx;
            }
        }

        return FALSE;
    }

    // ---------------------------------------------------------------------------------
    // PATH A: <= 64 State Words Stack Fast-Path
    // Outlined from ExecuteVm so Path B does not pay for stack state buffers and small
    // automata (<= 16 state words) execute with a minimal kernel stack frame.
    // Maintains all active states on the stack and tracks non-zero state words
    // inside a single 64-bit register (ulCurrentWordsMask).
    // Bit 31 of ulStartReqKey carries VM_FLAG_MATCH_FIRST to minimize stack args.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive, ULONG MaxStackWords>
    __declspec(noinline)
    _IRQL_requires_max_(DISPATCH_LEVEL)
    static BOOLEAN ExecuteVmStackFastPath(_In_                           const NFA_ENGINE_DATA* __restrict pEngine,
                                          _When_(cchLen > 0, _In_reads_(cchLen))
                                          _When_(cchLen == 0, _In_opt_)
                                                                         const TChar* __restrict           pszText,
                                          _In_                           size_t                            cchLen,
                                          _In_                           size_t                            cchStartOffset,
                                          _Out_writes_opt_(ulMaxMatches) TContext* __restrict              pOutContexts,
                                          _In_                           ULONG                             ulMaxMatches,
                                          _Out_opt_                      ULONG* __restrict                 pulMatchCount,
                                          _In_                           ULONG                             ulStartReqKey) noexcept
    {
        const BOOLEAN                     bMatchFirst   = ((ulStartReqKey & VM_FLAG_MATCH_FIRST) != 0) ? TRUE : FALSE;
        size_t                            cchOffset     = cchStartOffset;
        const ULONG64* __restrict         pulInitStates = pEngine->pulInitialStates;
        const ULONG64* __restrict         pulInitMask   = GetInitialWordsMask(pEngine);
        const NFA_INSTRUCTION* __restrict pInstructions = pEngine->pInstructions;

        ULONG64  StatesBufferA[MaxStackWords];
        ULONG64  StatesBufferB[MaxStackWords];

        ULONG64* pCurrentStates = StatesBufferA;
        ULONG64* pNextStates    = StatesBufferB;
        SIZE_T   cbStateBytes   = static_cast<SIZE_T>(pEngine->ulStateWords64) * sizeof(ULONG64);

        RtlCopyMemory(pCurrentStates, pulInitStates, cbStateBytes);
        RtlZeroMemory(pNextStates, cbStateBytes);

        ULONG64 ulCurrentWordsMask = pulInitMask[0];
        ULONG64 ulNextWordsMask    = 0;

        if (ulCurrentWordsMask == 0)
        {
            return FALSE;
        }

        // Precompute permanent-accept mask once; guard loop load with (ullPermAcceptMask != 0)
        // so anchored patterns and MatchAll never read pCurrentStates[0] after buffer swaps.
        const ULONG64            ullPermAcceptMask = ComputePermAcceptMask(pEngine, bMatchFirst, ulStartReqKey);
        WORD0_DYNAMIC_SKIP_CACHE DynamicCache;

        while (cchOffset < cchLen)
        {
            // Single consolidated early-exit check covering initial states,
            // post-literal-run states, and per-character transition states.
            if (ullPermAcceptMask != 0) [[unlikely]]
            {
                ULONG64 ullPermAcceptBits = pCurrentStates[0] & ullPermAcceptMask;
                if (ullPermAcceptBits != 0) [[unlikely]]
                {
                    return CheckWord0PermanentAccept(pEngine, ullPermAcceptBits, pOutContexts, ulStartReqKey);
                }
            }

            // SWAR Optimization 2: Root & Stack-Cached Dynamic Word-0 '*' Steady-State 64-Bit Skip.
            // Checked lazily inside ulCurrentWordsMask == 1ULL to keep dynamic masks out of loop GPRs.
            if (ulCurrentWordsMask == 1ULL &&
                CanTryWord0SteadySkip(pEngine, pCurrentStates[0], cchOffset, cchLen, DynamicCache))
            {
                cchOffset = TrySkipWord0SteadyStateSwar<bCaseInsensitive>(pEngine,
                                                                          pCurrentStates[0],
                                                                          pszText,
                                                                          cchLen,
                                                                          cchOffset,
                                                                          DynamicCache);

                if (cchOffset >= cchLen)
                {
                    break;
                }
            }

            // SWAR Optimization 3A: Unbranched Literal-Run Fast-Forward when 1 state is active.
            if ((ulCurrentWordsMask & (ulCurrentWordsMask - 1)) == 0)
            {
                ULONG ulSingleWordIdx = 0;
                _BitScanForward64(&ulSingleWordIdx, ulCurrentWordsMask);

                ULONG64 ullSingleWordStates = pCurrentStates[ulSingleWordIdx];
                if ((ullSingleWordStates & (ullSingleWordStates - 1)) == 0)
                {
                    ULONG ulSingleBit = 0;
                    _BitScanForward64(&ulSingleBit, ullSingleWordStates);

                    const NFA_INSTRUCTION* pEndInst   = NULL;
                    INT                    nRunStatus = TryAdvanceLiteralRunSwar<bCaseInsensitive>(pEngine,
                                                                                                   (ulSingleWordIdx << 6) + ulSingleBit,
                                                                                                   pszText,
                                                                                                   cchLen,
                                                                                                   &cchOffset,
                                                                                                   &pEndInst);

                    if (nRunStatus < 0)
                    {
                        return FALSE;
                    }

                    if (nRunStatus > 0)
                    {
                        // Clear the single starting state and apply the end-of-run state's outgoing transitions in-place
                        pCurrentStates[ulSingleWordIdx] = 0;
                        ulCurrentWordsMask              = 0;

                        ApplyInstructionTargetsStack(pEngine,
                                                     *pEndInst,
                                                     pCurrentStates,
                                                     ulCurrentWordsMask);
                        continue;
                    }
                }
            }

            // ASCII characters (0x00..0x7F) are already case-folded inside ullAsciiMatchMask[128];
            // only non-ASCII 16-bit WCHARs (>= 0x80) require runtime UpcaseChar() translation.
            TChar ch = pszText[cchOffset++];
            if constexpr (bCaseInsensitive && sizeof(TChar) == 2)
            {
                if (static_cast<USHORT>(ch) >= 0x80U) [[unlikely]]
                {
                    ch = UpcaseChar(ch);
                }
            }

            // Scoped restricted aliases valid strictly for this character step prior to buffer swap
            {
                ULONG64* __restrict pCurStates   = pCurrentStates;
                ULONG64* __restrict pNxtStates   = pNextStates;
                ULONG64             ulActiveMask = ulCurrentWordsMask;

                // Iterate only over non-zero 64-bit state words using Kernighan bit-clearing
                while (ulActiveMask != 0)
                {
                    ULONG ulWordIdx = 0;
                    _BitScanForward64(&ulWordIdx, ulActiveMask);
                    ulActiveMask &= (ulActiveMask - 1);

                    // Consume and zero pCurStates[ulWordIdx] inline so it is clean when buffers swap
                    ULONG64 ulRawStates   = pCurStates[ulWordIdx];
                    pCurStates[ulWordIdx] = 0;

                    // SWAR Optimization 4: Filter all 64 states in parallel before bit-scan
                    ULONG64 ulActiveStates = FilterActiveStatesSwar(pEngine, ulWordIdx, ulRawStates, ch);
                    ULONG   ulBaseStateIdx = ulWordIdx << 6;

                    while (ulActiveStates != 0)
                    {
                        ULONG ulStateBit = 0;
                        _BitScanForward64(&ulStateBit, ulActiveStates);
                        ulActiveStates &= (ulActiveStates - 1);

                        ApplyInstructionTargetsStack(pEngine,
                                                     pInstructions[ulBaseStateIdx + ulStateBit],
                                                     pNxtStates,
                                                     ulNextWordsMask);
                    }
                }
            }

            // Single-instruction early exit if all active states died out
            if (!ulNextWordsMask)
            {
                return FALSE;
            }

            // Swap current and next state buffers for the next input character
            ULONG64* pTempStates = pCurrentStates;
            pCurrentStates       = pNextStates;
            pNextStates          = pTempStates;

            ulCurrentWordsMask   = ulNextWordsMask;
            ulNextWordsMask      = 0;
        }

        // Extract matched pattern contexts from surviving accepting states
        ULONG ulMatched = 0;

        while (ulCurrentWordsMask != 0)
        {
            ULONG ulWordIdx = 0;
            _BitScanForward64(&ulWordIdx, ulCurrentWordsMask);
            ulCurrentWordsMask &= (ulCurrentWordsMask - 1);

            if (HarvestWordMatches(pEngine,
                                   ulWordIdx,
                                   pCurrentStates[ulWordIdx],
                                   pOutContexts,
                                   ulMaxMatches,
                                   ulMatched,
                                   bMatchFirst,
                                   ulStartReqKey))
            {
                return TRUE;
            }
        }

        if (pulMatchCount != NULL)
        {
            *pulMatchCount = ulMatched;
        }

        return (ulMatched > 0);
    }

    // ---------------------------------------------------------------------------------
    // PATH B: > 64 State Words Hierarchical ulSuperMask Path
    // Outlined from ExecuteVm to avoid allocating Path A's stack buffers on its frame.
    // Uses a 64-bit register (ulSuperMask) where bit m indicates that
    // pCurWordsMask[m] is non-zero. Uses an interleaved lock-free pre-zeroed member
    // scratch buffer ([WordsMask | States] x 2) for first-page TLB locality, fewer
    // callee-saved registers, a 2-pointer swap per step, and a single structured
    // sparse cleanup epilogue (no goto and no duplicated cleanup lambdas).
    // Bit 31 of ulStartReqKey carries VM_FLAG_MATCH_FIRST to minimize stack args.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    __declspec(noinline)
    _IRQL_requires_max_(DISPATCH_LEVEL)
    static BOOLEAN ExecuteVmSuperMaskPath(_Inout_                        NFA_ENGINE_DATA* __restrict pEngine,
                                          _When_(cchLen > 0, _In_reads_(cchLen))
                                          _When_(cchLen == 0, _In_opt_)
                                                                         const TChar* __restrict     pszText,
                                          _In_                           size_t                      cchLen,
                                          _In_                           size_t                      cchStartOffset,
                                          _Out_writes_opt_(ulMaxMatches) TContext* __restrict        pOutContexts,
                                          _In_                           ULONG                       ulMaxMatches,
                                          _Out_opt_                      ULONG* __restrict           pulMatchCount,
                                          _In_                           ULONG                       ulStartReqKey) noexcept
    {
        ULONG64 ulInitSuper = pEngine->ulInitialSuperMask;
        if (!ulInitSuper)
        {
            return FALSE;
        }

        const BOOLEAN                     bMatchFirst         = ((ulStartReqKey & VM_FLAG_MATCH_FIRST) != 0) ? TRUE : FALSE;
        size_t                            cchOffset           = cchStartOffset;
        const ULONG64* __restrict         pulInitStates       = pEngine->pulInitialStates;
        const ULONG64* __restrict         pulInitMask         = GetInitialWordsMask(pEngine);
        const NFA_INSTRUCTION* __restrict pInstructions       = pEngine->pInstructions;
        ULONG                             ulStateWords64      = pEngine->ulStateWords64;
        ULONG                             ulActiveMaskWords64 = GetActiveMaskWords64(pEngine);
        SIZE_T                            cbHalfWords         = static_cast<SIZE_T>(ulActiveMaskWords64) + ulStateWords64;
        ULONG64* __restrict               pScratchBase        = NULL;
        BOOLEAN                           bUsingMemberBuffer  = FALSE;

        // Attempt lock-free acquisition of the pre-zeroed member scratch buffer;
        // fall back to a per-call non-paged pool allocation under concurrency.
        // Uses Acquire semantics to prevent ARM64 from hoisting scratch buffer reads/writes.
        if (pEngine->pulScratchStateBuffer != NULL &&
            InterlockedCompareExchangeAcquire(&pEngine->lScratchBufferInUse, 1, 0) == 0)
        {
            pScratchBase       = pEngine->pulScratchStateBuffer;
            bUsingMemberBuffer = TRUE;
        }
        else
        {
            pScratchBase = static_cast<ULONG64*>(ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                                                 cbHalfWords * 2 * sizeof(ULONG64),
                                                                 NFA_POOL_TAG));

            if (pScratchBase == NULL)
            {
                return FALSE;
            }
        }

        // Partition scratch into two interleaved halves: [WordsMask0 | States0] and
        // [WordsMask1 | States1]. Packing L2 masks ahead of low L1 state words keeps
        // both on the first 4 KB page, frees a callee-saved GPR across the hot loop,
        // and replaces a 4-pointer buffer swap with a 2-pointer swap.
        ULONG64* pCurBuf         = pScratchBase;
        ULONG64* pNxtBuf         = pScratchBase + cbHalfWords;
        ULONG64  ulSuperMask     = ulInitSuper;
        ULONG64  ulNextSuperMask = 0;

        // Sparse ulSuperMask initialization: touch only active mask and state words
        {
            ULONG64* pInitMask       = pCurBuf;
            ULONG64* pInitStates     = pCurBuf + ulActiveMaskWords64;
            ULONG64  ulInitSuperWalk = ulInitSuper;

            while (ulInitSuperWalk != 0)
            {
                ULONG ulM = 0;
                _BitScanForward64(&ulM, ulInitSuperWalk);
                ulInitSuperWalk &= (ulInitSuperWalk - 1);

                ULONG64 ulWordsMask = pulInitMask[ulM];
                pInitMask[ulM]      = ulWordsMask;
                ULONG ulBaseWordIdx = ulM << 6;

                while (ulWordsMask != 0)
                {
                    ULONG ulWordBit = 0;
                    _BitScanForward64(&ulWordBit, ulWordsMask);
                    ulWordsMask &= (ulWordsMask - 1);

                    ULONG ulWordIdx        = ulBaseWordIdx + ulWordBit;
                    pInitStates[ulWordIdx] = pulInitStates[ulWordIdx];
                }
            }
        }

        // Structured early-exit state eliminating both goto and duplicated cleanup lambdas:
        // bSkipHarvest is only written immediately before break, adding zero register pressure
        // inside the loop while funneling all exit paths into one compact DSB-friendly cleanup.
        const ULONG64            ullPermAcceptMask = ComputePermAcceptMask(pEngine, bMatchFirst, ulStartReqKey);
        WORD0_DYNAMIC_SKIP_CACHE DynamicCache;
        BOOLEAN                  bFinalResult      = FALSE;
        BOOLEAN                  bSkipHarvest      = FALSE;

        while (cchOffset < cchLen)
        {
            // Single consolidated early-exit check covering initial states,
            // post-literal-run states, and per-character transition states.
            // Guarding on ullPermAcceptMask != 0 avoids loading Word 0 on every buffer swap
            // for anchored rule sets and MatchAll queries.
            if (ullPermAcceptMask != 0) [[unlikely]]
            {
                ULONG64 ullPermAcceptBits = pCurBuf[ulActiveMaskWords64] & ullPermAcceptMask;
                if (ullPermAcceptBits != 0) [[unlikely]]
                {
                    bFinalResult = CheckWord0PermanentAccept(pEngine, ullPermAcceptBits, pOutContexts, ulStartReqKey);
                    bSkipHarvest = TRUE;
                    break;
                }
            }

            // SWAR Optimization 2: Root & Stack-Cached Dynamic Word-0 '*' Steady-State 64-Bit Skip.
            // Evaluated lazily inside (ulSuperMask == 1ULL && pCurBuf[0] == 1ULL) so Word 1+
            // iterations incur zero extra loop-live registers for dynamic '*' bitmasks.
            if (ulSuperMask == 1ULL && pCurBuf[0] == 1ULL)
            {
                ULONG64 ullStates0 = pCurBuf[ulActiveMaskWords64];
                if (CanTryWord0SteadySkip(pEngine, ullStates0, cchOffset, cchLen, DynamicCache))
                {
                    cchOffset = TrySkipWord0SteadyStateSwar<bCaseInsensitive>(pEngine,
                                                                              ullStates0,
                                                                              pszText,
                                                                              cchLen,
                                                                              cchOffset,
                                                                              DynamicCache);
                    if (cchOffset >= cchLen)
                    {
                        break;
                    }
                }
            }

            // SWAR Optimization 3A: Unbranched Literal-Run Fast-Forward when 1 state is active
            if ((ulSuperMask & (ulSuperMask - 1)) == 0)
            {
                ULONG ulSingleM = 0;
                _BitScanForward64(&ulSingleM, ulSuperMask);

                ULONG64 ullSingleWordsMask = pCurBuf[ulSingleM];
                if ((ullSingleWordsMask & (ullSingleWordsMask - 1)) == 0)
                {
                    ULONG ulSingleWordBit = 0;
                    _BitScanForward64(&ulSingleWordBit, ullSingleWordsMask);

                    ULONG    ulSingleWordIdx     = (ulSingleM << 6) + ulSingleWordBit;
                    ULONG64* pSingleStates       = pCurBuf + ulActiveMaskWords64;
                    ULONG64  ullSingleWordStates = pSingleStates[ulSingleWordIdx];

                    if ((ullSingleWordStates & (ullSingleWordStates - 1)) == 0)
                    {
                        ULONG ulSingleBit = 0;
                        _BitScanForward64(&ulSingleBit, ullSingleWordStates);

                        const NFA_INSTRUCTION* pEndInst   = NULL;
                        INT                    nRunStatus = TryAdvanceLiteralRunSwar<bCaseInsensitive>(pEngine,
                                                                                                       (ulSingleWordIdx << 6) + ulSingleBit,
                                                                                                       pszText,
                                                                                                       cchLen,
                                                                                                       &cchOffset,
                                                                                                       &pEndInst);

                        if (nRunStatus < 0)
                        {
                            bSkipHarvest = TRUE;
                            break;
                        }

                        if (nRunStatus > 0)
                        {
                            // Clear the single active state across all 3 hierarchy levels and apply end-of-run targets
                            pSingleStates[ulSingleWordIdx] = 0;
                            pCurBuf[ulSingleM]             = 0;
                            ulSuperMask                    = 0;

                            ApplyInstructionTargetsSuper(pEngine,
                                                         *pEndInst,
                                                         pSingleStates,
                                                         pCurBuf,
                                                         ulSuperMask);
                            continue;
                        }
                    }
                }
            }

            // ASCII characters (0x00..0x7F) are already case-folded inside ullAsciiMatchMask[128];
            // only non-ASCII 16-bit WCHARs (>= 0x80) require runtime UpcaseChar() translation.
            TChar ch = pszText[cchOffset++];
            if constexpr (bCaseInsensitive && sizeof(TChar) == 2)
            {
                if (static_cast<USHORT>(ch) >= 0x80U) [[unlikely]]
                {
                    ch = UpcaseChar(ch);
                }
            }

            // Scoped restricted aliases valid strictly for this character step prior to buffer swap
            {
                ULONG64* __restrict pCurWordsMask = pCurBuf;
                ULONG64* __restrict pCurStates    = pCurBuf + ulActiveMaskWords64;
                ULONG64* __restrict pNxtWordsMask = pNxtBuf;
                ULONG64* __restrict pNxtStates    = pNxtBuf + ulActiveMaskWords64;
                ULONG64             ulActiveSuper = ulSuperMask;

                // Traverse the 3-level hierarchy (SuperMask -> WordsMask -> StateWord), zeroing consumed words inline
                while (ulActiveSuper != 0)
                {
                    ULONG ulM = 0;
                    _BitScanForward64(&ulM, ulActiveSuper);
                    ulActiveSuper &= (ulActiveSuper - 1);

                    ULONG64 ulWordsMask   = pCurWordsMask[ulM];
                    pCurWordsMask[ulM]    = 0;
                    ULONG   ulBaseWordIdx = ulM << 6;

                    while (ulWordsMask != 0)
                    {
                        ULONG ulWordBit = 0;
                        _BitScanForward64(&ulWordBit, ulWordsMask);
                        ulWordsMask &= (ulWordsMask - 1);

                        ULONG   ulWordIdx      = ulBaseWordIdx + ulWordBit;
                        ULONG64 ulRawStates    = pCurStates[ulWordIdx];
                        pCurStates[ulWordIdx]  = 0;

                        // SWAR Optimization 4: Filter all 64 states in parallel before bit-scan
                        ULONG64 ulActiveStates = FilterActiveStatesSwar(pEngine, ulWordIdx, ulRawStates, ch);
                        ULONG   ulBaseStateIdx = ulWordIdx << 6;

                        while (ulActiveStates != 0)
                        {
                            ULONG ulStateBit = 0;
                            _BitScanForward64(&ulStateBit, ulActiveStates);
                            ulActiveStates &= (ulActiveStates - 1);

                            ApplyInstructionTargetsSuper(pEngine,
                                                         pInstructions[ulBaseStateIdx + ulStateBit],
                                                         pNxtStates,
                                                         pNxtWordsMask,
                                                         ulNextSuperMask);
                        }
                    }
                }
            }

            // Single-instruction early exit check when all states die out
            // Note: pCurBuf masks and states were zeroed inline above
            if (!ulNextSuperMask)
            {
                ulSuperMask  = 0;
                bSkipHarvest = TRUE;
                break;
            }

            // Swap current and next interleaved [WordsMask | States] buffers with 2 pointers
            ULONG64* pTempBuf = pCurBuf;
            pCurBuf           = pNxtBuf;
            pNxtBuf           = pTempBuf;

            ulSuperMask       = ulNextSuperMask;
            ulNextSuperMask   = 0;
        }

        // Extract matched pattern contexts using a copy of ulSuperMask so the single
        // cleanup epilogue below can perform sparse zeroing uniformly across all paths.
        if (!bSkipHarvest)
        {
            ULONG          ulMatched     = 0;
            ULONG64        ulAcceptSuper = ulSuperMask;
            const ULONG64* pFinalStates  = pCurBuf + ulActiveMaskWords64;
            BOOLEAN        bHitFirst     = FALSE;

            while (ulAcceptSuper != 0 && !bHitFirst)
            {
                ULONG ulM = 0;
                _BitScanForward64(&ulM, ulAcceptSuper);
                ulAcceptSuper &= (ulAcceptSuper - 1);

                ULONG64 ulWordsMask   = pCurBuf[ulM];
                ULONG   ulBaseWordIdx = ulM << 6;

                while (ulWordsMask != 0)
                {
                    ULONG ulWordBit = 0;
                    _BitScanForward64(&ulWordBit, ulWordsMask);
                    ulWordsMask &= (ulWordsMask - 1);

                    ULONG ulWordIdx = ulBaseWordIdx + ulWordBit;

                    if (HarvestWordMatches(pEngine,
                                           ulWordIdx,
                                           pFinalStates[ulWordIdx],
                                           pOutContexts,
                                           ulMaxMatches,
                                           ulMatched,
                                           bMatchFirst,
                                           ulStartReqKey))
                    {
                        bFinalResult = TRUE;
                        bHitFirst    = TRUE;
                        break;
                    }
                }
            }

            if (!bHitFirst)
            {
                if (pulMatchCount != NULL)
                {
                    *pulMatchCount = ulMatched;
                }

                bFinalResult = (ulMatched > 0);
            }
        }

        // Single unified sparse ulSuperMask cleanup epilogue so the member scratch buffer
        // remains strictly pre-zeroed for the next caller. Uses WriteRelease so all zeroing
        // writes are globally visible on ARM64/x64 before lScratchBufferInUse is cleared.
        if (bUsingMemberBuffer)
        {
            ULONG64* pCleanStates = pCurBuf + ulActiveMaskWords64;

            while (ulSuperMask != 0)
            {
                ULONG ulM = 0;
                _BitScanForward64(&ulM, ulSuperMask);
                ulSuperMask &= (ulSuperMask - 1);

                ULONG64 ulWordsMask = pCurBuf[ulM];
                pCurBuf[ulM]        = 0;
                ULONG ulBaseWordIdx = ulM << 6;

                while (ulWordsMask != 0)
                {
                    ULONG ulWordBit = 0;
                    _BitScanForward64(&ulWordBit, ulWordsMask);
                    ulWordsMask &= (ulWordsMask - 1);

                    pCleanStates[ulBaseWordIdx + ulWordBit] = 0;
                }
            }

            WriteRelease(&pEngine->lScratchBufferInUse, 0);
        }
        else
        {
            ExFreePoolWithTag(pScratchBase, NFA_POOL_TAG);
        }

        return bFinalResult;
    }

    // ---------------------------------------------------------------------------------
    // Shared tier-dispatch core executing a single engine pass from cchBaseOffset with
    // optional shared anchored literal prefix verification and ulStartReqKey filter.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    _IRQL_requires_max_(DISPATCH_LEVEL)
    static __forceinline BOOLEAN ExecuteVmRunForStart(_Inout_                        NFA_ENGINE_DATA* __restrict pEngine,
                                                      _In_reads_opt_(cchLen)         const TChar* __restrict     pszText,
                                                      _In_                           size_t                      cchLen,
                                                      _In_                           size_t                      cchBaseOffset,
                                                      _Out_writes_opt_(ulMaxMatches) TContext* __restrict        pOutContexts,
                                                      _In_                           ULONG                       ulMaxMatches,
                                                      _Out_opt_                      ULONG* __restrict           pulMatchCount,
                                                      _In_                           BOOLEAN                     bMatchFirst,
                                                      _In_                           ULONG                       ulStartReqKey) noexcept
    {
        // SWAR Optimization 3: Fast-forward over shared anchored literal prefix (if any).
        // When ulPrefixLength > 0, pulInitialStates, GetInitialWordsMask(), and
        // ulInitialSuperMask already hold the precomputed post-prefix closure.
        if (pEngine->ulPrefixLength > 0 &&
            !VerifyRootLiteralPrefixSwar<bCaseInsensitive>(pEngine, pszText, cchLen, cchBaseOffset))
        {
            return FALSE;
        }

        size_t cchStartOffset = cchBaseOffset + pEngine->ulPrefixLength;
        ULONG  ulPackedVmKey  = ulStartReqKey | (bMatchFirst ? VM_FLAG_MATCH_FIRST : 0UL);

        // Dispatch to outlined Path A (tiered stack fast-path) or Path B (ulSuperMask path)
        if (pEngine->ulStateWords64 <= STACK_SMALL_FAST_PATH_WORDS)
        {
            return ExecuteVmStackFastPath<bCaseInsensitive, STACK_SMALL_FAST_PATH_WORDS>(pEngine,
                                                                                         pszText,
                                                                                         cchLen,
                                                                                         cchStartOffset,
                                                                                         pOutContexts,
                                                                                         ulMaxMatches,
                                                                                         pulMatchCount,
                                                                                         ulPackedVmKey);
        }

        if (pEngine->ulStateWords64 <= STACK_FAST_PATH_WORDS)
        {
            return ExecuteVmStackFastPath<bCaseInsensitive, STACK_FAST_PATH_WORDS>(pEngine,
                                                                                   pszText,
                                                                                   cchLen,
                                                                                   cchStartOffset,
                                                                                   pOutContexts,
                                                                                   ulMaxMatches,
                                                                                   pulMatchCount,
                                                                                   ulPackedVmKey);
        }

        return ExecuteVmSuperMaskPath<bCaseInsensitive>(pEngine,
                                                        pszText,
                                                        cchLen,
                                                        cchStartOffset,
                                                        pOutContexts,
                                                        ulMaxMatches,
                                                        pulMatchCount,
                                                        ulPackedVmKey);
    }

    // ---------------------------------------------------------------------------------
    // Extended VM path invoked strictly when compile-time Anchored / Leading-'*'
    // partitioning (m_pStarEngine != NULL) and/or compile-time Leading-'?' stripping
    // (m_ucStrippedStartCount > 0) is active. Outlined so normal automata pay zero
    // frame or I-cache overhead and zero kCFG indirect-call cost.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    __declspec(noinline)
    _IRQL_requires_max_(DISPATCH_LEVEL)
    BOOLEAN ExecuteVmExtended(_In_reads_opt_(cchLen)         const TChar* __restrict pszText,
                              _In_                           size_t                  cchLen,
                              _Out_writes_opt_(ulMaxMatches) TContext* __restrict    pOutContexts,
                              _In_                           ULONG                   ulMaxMatches,
                              _Out_opt_                      ULONG* __restrict       pulMatchCount,
                              _In_                           BOOLEAN                 bMatchFirst) const noexcept
    {
        ULONG ulTotalMatched = 0;

        auto RunSubPass = [&](NFA_ENGINE_DATA* pTarget,
                              size_t           cchBaseOffset,
                              ULONG            ulStartReqKey) noexcept -> BOOLEAN
        {
            ULONG     ulRunMatched = 0;
            TContext* pRunOut      = bMatchFirst
                ? pOutContexts
                : ((pOutContexts != NULL && ulTotalMatched < ulMaxMatches) ? (pOutContexts + ulTotalMatched) : NULL);
            ULONG     ulRunMax     = bMatchFirst
                ? 1UL
                : ((ulTotalMatched < ulMaxMatches) ? (ulMaxMatches - ulTotalMatched) : 0UL);

            if (ExecuteVmRunForStart<bCaseInsensitive>(pTarget,
                                                       pszText,
                                                       cchLen,
                                                       cchBaseOffset,
                                                       pRunOut,
                                                       ulRunMax,
                                                       bMatchFirst ? NULL : &ulRunMatched,
                                                       bMatchFirst,
                                                       ulStartReqKey))
            {
                if (bMatchFirst)
                {
                    return TRUE;
                }

                ulTotalMatched += ulRunMatched;
            }

            return FALSE;
        };

        // Step 1A: Evaluate primary start == 0 patterns (always when m_ucStrippedStartCount == 0,
        // or when start == 0 patterns coexist alongside stripped leading-'?' patterns).
        if (m_ucStrippedStartCount == 0 || m_bHasStart0Patterns)
        {
            if (RunSubPass(&m_PrimaryEngine, 0, 0UL))
            {
                return TRUE;
            }
        }

        // Step 1B: Evaluate each distinct ascending stripped leading-'?' start offset with
        // O(1) 128-bit first-character prefiltering before touching the VM or Path B scratch.
        if (m_ucStrippedStartCount != 0)
        {
            size_t  cchPos        = 0;
            BOOLEAN bPrefixHadSep = FALSE;

            for (ULONG ulSIdx = 0; ulSIdx < m_ucStrippedStartCount; ulSIdx++)
            {
                const STRIPPED_START_INFO& rInfo = m_pStrippedStarts[ulSIdx];
                if (cchLen < rInfo.ucStartChars)
                {
                    break;
                }

                // Fixed-width CHAR/WCHAR: incrementally scan [cchPos .. ucStartChars - 1] for '\\'
                while (cchPos < rInfo.ucStartChars)
                {
                    if (pszText[cchPos] == kBackslash)
                    {
                        bPrefixHadSep = TRUE;
                    }

                    cchPos++;
                }

                if (bPrefixHadSep && !rInfo.bHasDefaultPattern)
                {
                    continue;
                }

                if (cchPos == cchLen)
                {
                    if (!rInfo.bCanAcceptAtStart)
                    {
                        continue;
                    }
                }
                else if (!MatchesStrippedStartFirstChar(rInfo, pszText[cchPos]))
                {
                    continue;
                }

                ULONG ulStartReqKey = static_cast<ULONG>(rInfo.ucStartChars) |
                                      (bPrefixHadSep ? static_cast<ULONG>(MATCH_REQ_PATH_SEG_BIT) : 0UL);
                if (RunSubPass(&m_PrimaryEngine, cchPos, ulStartReqKey))
                {
                    return TRUE;
                }
            }
        }

        // Step 2: Evaluate the partitioned leading-'*' sub-engine directly
        // (m_pStarEngine->pMatchStartReqs is strictly NULL whenever non-null).
        if (m_pStarEngine != NULL && RunSubPass(m_pStarEngine, 0, 0UL))
        {
            return TRUE;
        }

        if (pulMatchCount != NULL)
        {
            *pulMatchCount = ulTotalMatched;
        }

        return (ulTotalMatched > 0);
    }

    // ---------------------------------------------------------------------------------
    // Core VM execution engine shared by MatchFirst and MatchAll.
    // Integrates register-direct 64-bit SWAR scanning, 2-char digraph / 16-byte next-LUT
    // skipping, stack-cached dynamic Word-0 skipping, permanent accept early-exit,
    // Radix-compressed literal-run fast-forwarding, and lock-free sparse scratch pooling.
    // ---------------------------------------------------------------------------------
    template <BOOLEAN bCaseInsensitive>
    _IRQL_requires_max_(DISPATCH_LEVEL)
    BOOLEAN ExecuteVm(_In_reads_opt_(cchLen)         const TChar* __restrict pszText,
                      _In_                           size_t                  cchLen,
                      _Out_writes_opt_(ulMaxMatches) TContext* __restrict    pOutContexts,
                      _In_                           ULONG                   ulMaxMatches,
                      _Out_opt_                      ULONG* __restrict       pulMatchCount,
                      _In_                           BOOLEAN                 bMatchFirst) const noexcept
    {
        if (pulMatchCount != NULL)
        {
            *pulMatchCount = 0;
        }

        // Pair with WriteBooleanRelease in Compile() to ensure all NFA tables are visible
        if (!ReadBooleanAcquire(&m_bCompiled))
        {
            return FALSE;
        }

        if (pszText == NULL && cchLen > 0)
        {
            return FALSE;
        }

        // Single predictable Cache-Line-0 branch avoids indirect-call kCFG overhead
        if (!m_bUseExtendedDispatch) [[likely]]
        {
            return ExecuteVmRunForStart<bCaseInsensitive>(&m_PrimaryEngine,
                                                          pszText,
                                                          cchLen,
                                                          0,
                                                          pOutContexts,
                                                          ulMaxMatches,
                                                          pulMatchCount,
                                                          bMatchFirst,
                                                          0UL);
        }

        return ExecuteVmExtended<bCaseInsensitive>(pszText,
                                                   cchLen,
                                                   pOutContexts,
                                                   ulMaxMatches,
                                                   pulMatchCount,
                                                   bMatchFirst);
    }

public:

    // ---------------------------------------------------------------------------------
    // Constructs an empty NFA instance configured for case-insensitive or exact mode.
    // ---------------------------------------------------------------------------------
    explicit KmWildcardNfa(_In_ BOOLEAN bCaseInsensitive = TRUE) noexcept : m_bCaseInsensitive(bCaseInsensitive),
                                                                            m_bCompiled(FALSE),
                                                                            m_bUseExtendedDispatch(FALSE),
                                                                            m_bHasStart0Patterns(FALSE),
                                                                            m_ucStrippedStartCount(0),
                                                                            m_pStarEngine(NULL),
                                                                            m_pStrippedStarts(NULL),
                                                                            m_PrimaryEngine{},
                                                                            m_pPatterns(NULL),
                                                                            m_ulPatternCount(0),
                                                                            m_ulPatternCapacity(0)
    {
    }

    // ---------------------------------------------------------------------------------
    // Destructor freeing all pattern allocations and compiled NFA state tables.
    // ---------------------------------------------------------------------------------
    ~KmWildcardNfa() noexcept
    {
        Clear();
    }

    KmWildcardNfa(const KmWildcardNfa&) = delete;
    KmWildcardNfa& operator=(const KmWildcardNfa&) = delete;

    // ---------------------------------------------------------------------------------
    // Clears all registered patterns and frees compiled state, returning the engine
    // to a clean slate without requiring destruction and reallocation.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(DISPATCH_LEVEL)
    VOID Clear() noexcept
    {
        FreeCompiledBuffers();

        // Free each pattern's individual character buffer followed by the staging array
        if (m_pPatterns != NULL)
        {
            for (ULONG i = 0; i < m_ulPatternCount; i++)
            {
                if (m_pPatterns[i].pszPattern != NULL)
                {
                    ExFreePoolWithTag(m_pPatterns[i].pszPattern, NFA_POOL_TAG);
                }
            }

            ExFreePoolWithTag(m_pPatterns, NFA_POOL_TAG);
            m_pPatterns = NULL;
        }

        m_ulPatternCount    = 0;
        m_ulPatternCapacity = 0;
    }

    // ---------------------------------------------------------------------------------
    // Adds a wildcard pattern and associated context to the staging array.
    // Pre-normalizes pattern casing at insertion time via 64-bit SWAR if
    // m_bCaseInsensitive is enabled.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(APC_LEVEL)
    NTSTATUS AddPattern(_In_reads_opt_(cchLen) const TChar* __restrict    pszPattern,
                        _In_                   size_t                     cchLen,
                        _In_                   WILD_CARD_SCOPE            eScope,
                        _In_                   const TContext& __restrict rContext) noexcept
    {
        // Validate pointer, byte-size overflow limits, and wildcard scope enumerator
        if ((pszPattern == NULL && cchLen > 0) ||
            cchLen > (MAXULONG / sizeof(TChar)) ||
            (eScope != WILD_CARD_SCOPE::SCOPE_DEFAULT && eScope != WILD_CARD_SCOPE::SCOPE_PATH_SEGMENT))
        {
            return STATUS_INVALID_PARAMETER;
        }

        // Adding a new pattern invalidates any previously compiled NFA tables
        if (ReadBooleanAcquire(&m_bCompiled))
        {
            FreeCompiledBuffers();
        }

        // Grow the pattern staging array geometrically (starting at 16 entries) when full
        if (m_ulPatternCount == m_ulPatternCapacity)
        {
            if (m_ulPatternCapacity > (MAXULONG / 2))
            {
                return STATUS_INSUFFICIENT_RESOURCES;
            }

            ULONG                     ulNewCapacity = (m_ulPatternCapacity == 0) ? 16 : (m_ulPatternCapacity * 2);
            SIZE_T                    cbAllocSize   = static_cast<SIZE_T>(ulNewCapacity) * sizeof(PATTERN_ENTRY);
            PATTERN_ENTRY* __restrict pNewPatterns  = static_cast<PATTERN_ENTRY*>(ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED,
                                                                                                  cbAllocSize,
                                                                                                  NFA_POOL_TAG));
            if (pNewPatterns == NULL)
            {
                return STATUS_INSUFFICIENT_RESOURCES;
            }

            if (m_pPatterns != NULL)
            {
                RtlCopyMemory(pNewPatterns,
                              m_pPatterns,
                              static_cast<SIZE_T>(m_ulPatternCount) * sizeof(PATTERN_ENTRY));
                ExFreePoolWithTag(m_pPatterns, NFA_POOL_TAG);
            }

            m_pPatterns         = pNewPatterns;
            m_ulPatternCapacity = ulNewCapacity;
        }

        TChar* __restrict pszCopy = NULL;

        // Allocate and copy (or SWAR case-fold) the pattern string into non-paged pool
        if (cchLen > 0)
        {
            pszCopy = static_cast<TChar*>(ExAllocatePool2(POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED,
                                                          cchLen * sizeof(TChar),
                                                          NFA_POOL_TAG));
            if (pszCopy == NULL)
            {
                return STATUS_INSUFFICIENT_RESOURCES;
            }

            if (m_bCaseInsensitive)
            {
                SwarUpcaseBuffer(pszCopy, pszPattern, cchLen);
            }
            else
            {
                RtlCopyMemory(pszCopy, pszPattern, cchLen * sizeof(TChar));
            }
        }

        m_pPatterns[m_ulPatternCount].pszPattern = pszCopy;
        m_pPatterns[m_ulPatternCount].ulLength   = static_cast<ULONG>(cchLen);
        m_pPatterns[m_ulPatternCount].eScope     = eScope;
        m_pPatterns[m_ulPatternCount].Context    = rContext;
        m_ulPatternCount++;

        return STATUS_SUCCESS;
    }

    // ---------------------------------------------------------------------------------
    // Compiles all staged patterns into a prefix-deduplicated Trie NFA (applying
    // compile-time Anchored / Leading-'*' partitioning, leading-'?' stripping, and
    // deterministic Radix compression) and builds all 64-bit SWAR acceleration tables.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(APC_LEVEL)
    NTSTATUS Compile() noexcept
    {
        PAGED_CODE();

        FreeCompiledBuffers();

        if (m_ulPatternCount == 0)
        {
            return STATUS_SUCCESS;
        }

        // Partition mixed anchored + leading-'*' pattern sets so anchored patterns retain
        // full Radix compression, shared literal prefixes, and mid-Trie literal runs while
        // leading-'*' patterns compile into a compact dedicated sub-engine with full SWAR skip.
        ULONG ulStarCount = 0;
        for (ULONG i = 0; i < m_ulPatternCount; i++)
        {
            if (IsPatternLeadingStar(m_pPatterns[i]))
            {
                ulStarCount++;
            }
        }

        ULONG ulAnchoredCount = m_ulPatternCount - ulStarCount;
        if (ulStarCount > 0 && ulAnchoredCount > 0)
        {
            ULONG* __restrict pulAnchoredIdx = static_cast<ULONG*>(
                ExAllocatePool2(POOL_FLAG_PAGED | POOL_FLAG_UNINITIALIZED,
                                static_cast<SIZE_T>(ulAnchoredCount) * sizeof(ULONG),
                                NFA_POOL_TAG));

            ULONG* __restrict pulStarIdx = static_cast<ULONG*>(
                ExAllocatePool2(POOL_FLAG_PAGED | POOL_FLAG_UNINITIALIZED,
                                static_cast<SIZE_T>(ulStarCount) * sizeof(ULONG),
                                NFA_POOL_TAG));

            // Zero-initialized Non-Paged allocation for trivial NFA_ENGINE_DATA (zero new/delete)
            NFA_ENGINE_DATA* pStarEngine = static_cast<NFA_ENGINE_DATA*>(
                ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                sizeof(NFA_ENGINE_DATA),
                                NFA_POOL_TAG));

            if (pulAnchoredIdx == NULL || pulStarIdx == NULL || pStarEngine == NULL)
            {
                if (pulAnchoredIdx != NULL) ExFreePoolWithTag(pulAnchoredIdx, NFA_POOL_TAG);
                if (pulStarIdx != NULL)     ExFreePoolWithTag(pulStarIdx, NFA_POOL_TAG);
                if (pStarEngine != NULL)    ExFreePoolWithTag(pStarEngine, NFA_POOL_TAG);
                return STATUS_INSUFFICIENT_RESOURCES;
            }

            ULONG ulAnchoredCursor = 0;
            ULONG ulStarCursor     = 0;
            for (ULONG i = 0; i < m_ulPatternCount; i++)
            {
                if (IsPatternLeadingStar(m_pPatterns[i]))
                {
                    pulStarIdx[ulStarCursor++] = i;
                }
                else
                {
                    pulAnchoredIdx[ulAnchoredCursor++] = i;
                }
            }

            // Attach pStarEngine early so FreeCompiledBuffers() cleans it up uniformly on any error
            m_pStarEngine = pStarEngine;

            NTSTATUS ntStarStatus = CompilePatternSubset(pStarEngine,
                                                         pulStarIdx,
                                                         ulStarCount,
                                                         FALSE);
            ExFreePoolWithTag(pulStarIdx, NFA_POOL_TAG);

            if (!NT_SUCCESS(ntStarStatus))
            {
                ExFreePoolWithTag(pulAnchoredIdx, NFA_POOL_TAG);
                FreeCompiledBuffers();
                return ntStarStatus;
            }

            NTSTATUS ntAnchoredStatus = CompilePatternSubset(&m_PrimaryEngine,
                                                             pulAnchoredIdx,
                                                             ulAnchoredCount,
                                                             TRUE);
            ExFreePoolWithTag(pulAnchoredIdx, NFA_POOL_TAG);

            if (!NT_SUCCESS(ntAnchoredStatus))
            {
                FreeCompiledBuffers();
                return ntAnchoredStatus;
            }

            m_bUseExtendedDispatch = TRUE;

            // Publish compiled state with Release semantics so all populated NFA tables
            // across both engines are globally visible on ARM64 before readers observe TRUE.
            WriteBooleanRelease(&m_bCompiled, TRUE);
            return STATUS_SUCCESS;
        }

        NTSTATUS ntStatus = CompilePatternSubset(&m_PrimaryEngine,
                                                 NULL,
                                                 m_ulPatternCount,
                                                 TRUE);
        if (!NT_SUCCESS(ntStatus))
        {
            FreeCompiledBuffers();
            return ntStatus;
        }

        m_bUseExtendedDispatch = (m_ucStrippedStartCount > 0) ? TRUE : FALSE;

        // Publish compiled state with Release semantics so all populated NFA tables
        // are globally visible on ARM64 before concurrent readers observe m_bCompiled == TRUE.
        WriteBooleanRelease(&m_bCompiled, TRUE);
        return STATUS_SUCCESS;
    }

    // ---------------------------------------------------------------------------------
    // Evaluates input text against all compiled patterns and returns immediately upon
    // resolving the first matching pattern context.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(DISPATCH_LEVEL)
    BOOLEAN MatchFirst(_In_reads_opt_(cchLen) const TChar* __restrict pszText,
                       _In_                   size_t                  cchLen,
                       _Out_opt_              TContext* __restrict    pOutContext) const noexcept
    {
        if (m_bCaseInsensitive)
        {
            return ExecuteVm<TRUE>(pszText, cchLen, pOutContext, 1, NULL, TRUE);
        }
        else
        {
            return ExecuteVm<FALSE>(pszText, cchLen, pOutContext, 1, NULL, TRUE);
        }
    }

    // ---------------------------------------------------------------------------------
    // Evaluates input text against all compiled patterns and populates pOutContexts
    // with all matching pattern contexts up to ulMaxMatches.
    // ---------------------------------------------------------------------------------
    _IRQL_requires_max_(DISPATCH_LEVEL)
    BOOLEAN MatchAll(_In_reads_opt_(cchLen)         const TChar* __restrict pszText,
                     _In_                           size_t                  cchLen,
                     _Out_writes_opt_(ulMaxMatches) TContext* __restrict    pOutContexts,
                     _In_                           ULONG                   ulMaxMatches,
                     _Out_opt_                      ULONG* __restrict       pulMatchCount) const noexcept
    {
        if (m_bCaseInsensitive)
        {
            return ExecuteVm<TRUE>(pszText, cchLen, pOutContexts, ulMaxMatches, pulMatchCount, FALSE);
        }
        else
        {
            return ExecuteVm<FALSE>(pszText, cchLen, pOutContexts, ulMaxMatches, pulMatchCount, FALSE);
        }
    }
};

// Convenience type aliases matching KmStringPatternMatchW / KmStringPatternMatchA
template <typename TContext>
using KmWildcardNfaW = KmWildcardNfa<TContext, WCHAR>;

template <typename TContext>
using KmWildcardNfaA = KmWildcardNfa<TContext, CHAR>;