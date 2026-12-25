// Two crashes of the base game's campaign UI, both a null object handed to the game's handle getter
// (fn 0x10716ee0, "mov eax,[ecx+4]; test eax,eax; ... mov eax,[eax]") by a caller that never checked it.
//
// 1. EnableRecruitCardEncyclopediaFix. Right-clicking a card of the recruitment panel's agent list
//    ("Recruit Agent - Priest") opens its encyclopedia page. The advice component callback (fn 0x113df500,
//    thiscall with one stack argument) builds the address "/character/%S/%S" from the character it holds at
//    this+0x40 and reads that character's handle at +0x1c8. A recruit card has no character yet, so this+0x40
//    is null and the handle read faults at 0x1cc. While enabled the callback returns without doing anything
//    when it has no character (the right-click opens nothing). MinHook detour.
//
// 2. EnableRegionlessCharacterPanelFix. The campaign character info panel (fn 0x1158c4d0, also run for the
//    hover tooltip of a general) shows the character's location as the name of the province of the character's
//    region: character +0x5c8 handle -> REGION, REGION +0x350 handle -> province, name. A general standing in a
//    region without a settlement has no region in that handle, so the second handle read faults at 0x354. While
//    enabled the 25 bytes of that sequence (push 1 / call / lea ecx,[eax+0x350] / call / mov ecx,eax / call)
//    jump to a code cave that makes the same calls but takes the game's own "no location text" branch (the
//    text is left empty, as for a character without a location) when the region or the province is null.
//
// Both only add a null check: nothing changes when the objects exist. Both are removed on Lua teardown.
#include "../common/tw.h"
#include "../common/log.h"
#include "game_api.h"
#include "tw_types.h"
#include <MinHook.h>

#include <windows.h>
#include <cstdint>
#include <cstring>

namespace {
using AdviceCharacterPageFn = void(__fastcall*)(twdll::TW_AdviceComponent* self, void* edx, void* arg);
AdviceCharacterPageFn g_orig_advice_page = nullptr;
uintptr_t             g_advice_page_hooked = 0;
int                   g_advice_skips = 0;

// How many skipped calls are logged, so the log shows the fix working without flooding it.
constexpr int kLogCalls = 8;

void __fastcall hooked_advice_page(twdll::TW_AdviceComponent* self, void* edx, void* arg) {
    if (self && !self->m_character) {
        if (g_advice_skips < kLogCalls) {
            ++g_advice_skips;
            Log("[twdll] EnableRecruitCardEncyclopediaFix: component %p has no character - encyclopedia page skipped", self);
        }
        return;
    }
    g_orig_advice_page(self, edx, arg);
}

// ---- Character panel location cave ----------------------------------------------------------------
// Layout of the game's code at the signature (site):
//   +00 push 1                      +07 lea ecx,[eax+0x350]       +12 mov ecx,eax
//   +02 call region_of_character    +0D call handle_get           +14 call province_name
//   +19 mov ecx,[esp+0x14]; or ecx,4    the game's code after the sequence
//   +30 mov ecx,[esp+0x14]; or ecx,8    the game's "no location text" branch
constexpr size_t kSiteSize = 0x19;
constexpr size_t kContinueOffset = 0x19;
constexpr size_t kNoTextOffset = 0x30;
constexpr size_t kCaveSize = 64;
constexpr uint8_t kNoTextBytes[] = {0x8B, 0x4C, 0x24, 0x14, 0x83, 0xC9, 0x08};   // mov ecx,[esp+0x14]; or ecx,8

uint8_t* g_cave = nullptr;
uint8_t  g_site_original[kSiteSize] = {};
bool     g_panel_fix_on = false;

void put_rel32(uint8_t* at, const void* target) {
    const int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(target) - reinterpret_cast<intptr_t>(at + 4));
    memcpy(at, &rel, 4);
}

// The call target of the "E8 rel32" whose opcode is at `call`.
const uint8_t* call_target(const uint8_t* call) {
    int32_t rel = 0;
    memcpy(&rel, call + 1, 4);
    return call + 5 + rel;
}

bool write_code(void* dst, const void* src, size_t n) {
    DWORD old_protect = 0;
    if (!VirtualProtect(dst, n, PAGE_EXECUTE_READWRITE, &old_protect)) {
        Log("[twdll] EnableRegionlessCharacterPanelFix: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    memcpy(dst, src, n);
    VirtualProtect(dst, n, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), dst, n);
    return true;
}
} // namespace

bool recruit_card_encyclopedia_fix_available() { return g_advice_character_page_addr != 0; }

bool install_recruit_card_encyclopedia_fix() {
    if (g_advice_page_hooked) return true;
    if (!g_advice_character_page_addr) return false;
    void* target = reinterpret_cast<void*>(g_advice_character_page_addr);
    const MH_STATUS mhs = MH_CreateHook(target, reinterpret_cast<void*>(&hooked_advice_page),
                                        reinterpret_cast<void**>(&g_orig_advice_page));
    if (mhs != MH_OK) {
        Log("[twdll] MH_CreateHook (advice character page) failed (%d)", mhs);
        g_orig_advice_page = nullptr;
        return false;
    }
    if (MH_EnableHook(target) != MH_OK) {
        MH_RemoveHook(target);
        g_orig_advice_page = nullptr;
        return false;
    }
    g_advice_page_hooked = g_advice_character_page_addr;
    g_advice_skips = 0;
    return true;
}

void remove_recruit_card_encyclopedia_fix() {
    if (!g_advice_page_hooked) return;
    MH_DisableHook(reinterpret_cast<void*>(g_advice_page_hooked));
    MH_RemoveHook(reinterpret_cast<void*>(g_advice_page_hooked));
    g_advice_page_hooked = 0;
    g_orig_advice_page = nullptr;
}

bool regionless_character_panel_fix_available() { return g_char_panel_region_name_addr != 0; }

bool install_regionless_character_panel_fix() {
    if (g_panel_fix_on) return true;
    if (!g_char_panel_region_name_addr) return false;
    uint8_t* site = reinterpret_cast<uint8_t*>(g_char_panel_region_name_addr);

    // The game's own "no location text" branch must be where the signature's layout puts it.
    if (memcmp(site + kNoTextOffset, kNoTextBytes, sizeof(kNoTextBytes)) != 0) {
        Log("[twdll] EnableRegionlessCharacterPanelFix: the no-location-text branch does not match - not patched");
        return false;
    }
    // The three calls the cave repeats must be where the layout puts them.
    if (site[0x02] != 0xE8 || site[0x0D] != 0xE8 || site[0x14] != 0xE8) {
        Log("[twdll] EnableRegionlessCharacterPanelFix: the call sites do not match - not patched");
        return false;
    }
    const uint8_t* region_of_character = call_target(site + 0x02);
    const uint8_t* handle_get          = call_target(site + 0x0D);
    const uint8_t* province_name       = call_target(site + 0x14);

    if (!g_cave) {
        g_cave = static_cast<uint8_t*>(VirtualAlloc(nullptr, kCaveSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!g_cave) {
            Log("[twdll] EnableRegionlessCharacterPanelFix: VirtualAlloc failed (%lu)", GetLastError());
            return false;
        }
    }
    uint8_t* c = g_cave;
    // 00 push 1; call region_of_character; test eax,eax; jz empty
    const uint8_t body[] = {
        0x6A, 0x01,                               // 00 push 1
        0xE8, 0, 0, 0, 0,                         // 02 call region_of_character
        0x85, 0xC0,                               // 07 test eax, eax
        0x74, 0x1B,                               // 09 jz empty (+0x26)
        0x8D, 0x88, 0x50, 0x03, 0x00, 0x00,       // 0B lea ecx, [eax+0x350]
        0xE8, 0, 0, 0, 0,                         // 11 call handle_get
        0x85, 0xC0,                               // 16 test eax, eax
        0x74, 0x0C,                               // 18 jz empty (+0x26)
        0x8B, 0xC8,                               // 1A mov ecx, eax
        0xE8, 0, 0, 0, 0,                         // 1C call province_name
        0xE9, 0, 0, 0, 0,                         // 21 jmp continue
        0xE9, 0, 0, 0, 0,                         // 26 empty: jmp no_location_text
    };
    static_assert(sizeof(body) == 0x2B, "cave layout");
    memcpy(c, body, sizeof(body));
    put_rel32(c + 0x03, region_of_character);
    put_rel32(c + 0x12, handle_get);
    put_rel32(c + 0x1D, province_name);
    put_rel32(c + 0x22, site + kContinueOffset);
    put_rel32(c + 0x27, site + kNoTextOffset);
    FlushInstructionCache(GetCurrentProcess(), c, kCaveSize);

    // "jmp cave" and nops over the game's 25 bytes.
    uint8_t jump[kSiteSize];
    memset(jump, 0x90, sizeof(jump));
    jump[0] = 0xE9;
    const int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(c) - reinterpret_cast<intptr_t>(site + 5));
    memcpy(jump + 1, &rel, 4);
    memcpy(g_site_original, site, kSiteSize);
    if (!write_code(site, jump, kSiteSize)) return false;
    g_panel_fix_on = true;
    return true;
}

void remove_regionless_character_panel_fix() {
    if (!g_panel_fix_on) return;
    write_code(reinterpret_cast<void*>(g_char_panel_region_name_addr), g_site_original, kSiteSize);
    // The cave stays allocated (and is reused): a thread could still be inside it for a few instructions.
    g_panel_fix_on = false;
}
