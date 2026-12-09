// Building scale (twdll.battle.EnableBuildingScale): battle map buildings take the scale of their
// building list entry (BATTLEFIELD_BUILDING::m_scale), which the game reads from the map but never
// applies. BUILDING's setup makes the world matrix from the position and orientation only; right
// after, before the building's pieces are made from it, this multiplies the matrix's three axes by
// the entry's scale. Everything placed from that matrix follows: the drawn model and its shadow,
// collision, the camera's collision and pathfinding. A negative scale mirrors the model, which the
// game draws inside out. Entries at scale 1 are left as they are.
#include "../common/tw.h"
#include "game_api.h"
#include "tw_types.h"

#include <windows.h>
#include <cstdint>
#include <cstring>

using twdll::TW_BattleBuilding;
using twdll::TW_BattlefieldBuilding;

namespace {
constexpr size_t kPatchOffset = 0x7;  // after the signature's matrix store
constexpr size_t kPatchSize = 6;      // cmp dword ptr [eax+0x80], esi

uint8_t   g_original[kPatchSize] = {};
uint8_t*  g_patch_at = nullptr;
uintptr_t g_resume = 0;
bool      g_on = false;

void __cdecl scale_building_matrix(TW_BattleBuilding* building) {
    const float* s = TW_BattlefieldBuilding::from_info(building->m_battlefield_building_info)->m_scale;
    if (s[0] == 1.0f && s[1] == 1.0f && s[2] == 1.0f) return;
    for (int r = 0; r < 3; ++r)
        for (int c = 0; c < 3; ++c) building->m_world_matrix[r * 4 + c] *= s[c];
}

// EBX = the BUILDING. No SSE register is live here (the piece loop calls out right after).
__declspec(naked) void BuildingScaleStub() {
    __asm {
        pushad
        push ebx
        call scale_building_matrix
        add esp, 4
        popad
        cmp dword ptr [eax + 0x80], esi     // the replaced instruction
        jmp dword ptr [g_resume]
    }
}

bool write_code(void* dst, const void* src, size_t n) {
    DWORD old_protect = 0;
    if (!VirtualProtect(dst, n, PAGE_EXECUTE_READWRITE, &old_protect)) return false;
    memcpy(dst, src, n);
    VirtualProtect(dst, n, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), dst, n);
    return true;
}
} // namespace

bool building_scale_available() {
    return g_building_world_matrix_set_addr != 0;
}

bool install_building_scale() {
    if (g_on) return true;
    uint8_t* at = reinterpret_cast<uint8_t*>(g_building_world_matrix_set_addr) + kPatchOffset;
    uint8_t code[kPatchSize] = {0xE9, 0, 0, 0, 0, 0x90};
    const int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(&BuildingScaleStub) -
                                             reinterpret_cast<intptr_t>(at + 5));
    memcpy(code + 1, &rel, 4);
    memcpy(g_original, at, kPatchSize);
    g_resume = reinterpret_cast<uintptr_t>(at + kPatchSize);
    if (!write_code(at, code, kPatchSize)) return false;
    g_patch_at = at;
    g_on = true;
    return true;
}

void remove_building_scale() {
    if (!g_on) return;
    write_code(g_patch_at, g_original, kPatchSize);
    g_on = false;
}
