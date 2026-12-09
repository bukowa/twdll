// Building scale (twdll.battle.EnableBuildingScale): battle map buildings take the scale of their
// building list entry (BATTLEFIELD_BUILDING::m_scale), which the game reads from the map but never
// applies. BUILDING's setup makes the world matrix from the position and orientation only; right
// after, before the building's pieces are made from it, this multiplies the matrix's three axes by
// the entry's scale. Everything placed from that matrix follows: the drawn model and its shadow,
// collision, the camera's collision and pathfinding. A negative scale mirrors the model, which the
// game draws inside out. Entries at scale 1 are left as they are. Lite buildings (those outside the
// playable area) get the same from a second hook in BUILDING_LITE's constructor, after it makes its
// matrix and before its pieces. Far buildings come from the tile's outfield list, which has no scale.
#include "../common/tw.h"
#include "game_api.h"
#include "tw_types.h"

#include <windows.h>
#include <cstdint>
#include <cstring>

using twdll::TW_BattleBuilding;
using twdll::TW_BattleBuildingLite;
using twdll::TW_BattlefieldBuilding;

namespace {
// A jump from game code to a stub, and the bytes it replaced.
struct JumpPatch {
    size_t    offset;            // from the signature's match
    size_t    size;              // bytes replaced: jmp rel32, then nops
    uint8_t   original[8] = {};
    uint8_t*  at = nullptr;
    uintptr_t resume = 0;
};

JumpPatch g_building{0x7, 6};    // cmp dword ptr [eax+0x80], esi
JumpPatch g_lite{0xD, 5};        // movss xmm2, dword ptr [eax+0x4c]
bool      g_on = false;

void scale_matrix(float* m, const float* s) {
    if (s[0] == 1.0f && s[1] == 1.0f && s[2] == 1.0f) return;
    for (int r = 0; r < 3; ++r)
        for (int c = 0; c < 3; ++c) m[r * 4 + c] *= s[c];
}

void __cdecl scale_building_matrix(TW_BattleBuilding* building) {
    scale_matrix(building->m_world_matrix,
                 TW_BattlefieldBuilding::from_info(building->m_battlefield_building_info)->m_scale);
}

void __cdecl scale_lite_matrix(TW_BattleBuildingLite* lite, const TW_BattlefieldBuilding* entry) {
    scale_matrix(lite->m_world_matrix, entry->m_scale);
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
        jmp dword ptr [g_building.resume]
    }
}

// EDI = the BUILDING_LITE, EAX = its map entry. The constructor keeps floats in SSE registers
// around here, so all eight are saved, with the flags.
__declspec(naked) void LiteScaleStub() {
    __asm {
        pushfd
        pushad
        sub esp, 0x80
        movups [esp], xmm0
        movups [esp + 0x10], xmm1
        movups [esp + 0x20], xmm2
        movups [esp + 0x30], xmm3
        movups [esp + 0x40], xmm4
        movups [esp + 0x50], xmm5
        movups [esp + 0x60], xmm6
        movups [esp + 0x70], xmm7
        push eax
        push edi
        call scale_lite_matrix
        add esp, 8
        movups xmm0, [esp]
        movups xmm1, [esp + 0x10]
        movups xmm2, [esp + 0x20]
        movups xmm3, [esp + 0x30]
        movups xmm4, [esp + 0x40]
        movups xmm5, [esp + 0x50]
        movups xmm6, [esp + 0x60]
        movups xmm7, [esp + 0x70]
        add esp, 0x80
        popad
        popfd
        movss xmm2, dword ptr [eax + 0x4c]  // the replaced instruction
        jmp dword ptr [g_lite.resume]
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

bool apply(JumpPatch& p, uintptr_t match, void* stub) {
    uint8_t* at = reinterpret_cast<uint8_t*>(match) + p.offset;
    uint8_t code[8] = {0xE9, 0, 0, 0, 0, 0x90, 0x90, 0x90};
    const int32_t rel = static_cast<int32_t>(reinterpret_cast<intptr_t>(stub) -
                                             reinterpret_cast<intptr_t>(at + 5));
    memcpy(code + 1, &rel, 4);
    memcpy(p.original, at, p.size);
    p.resume = reinterpret_cast<uintptr_t>(at + p.size);
    if (!write_code(at, code, p.size)) return false;
    p.at = at;
    return true;
}

void restore(JumpPatch& p) {
    if (!p.at) return;
    write_code(p.at, p.original, p.size);
    p.at = nullptr;
}
} // namespace

bool building_scale_available() {
    return g_building_world_matrix_set_addr != 0 && g_building_lite_world_matrix_set_addr != 0;
}

bool install_building_scale() {
    if (g_on) return true;
    if (!apply(g_building, g_building_world_matrix_set_addr, reinterpret_cast<void*>(&BuildingScaleStub)))
        return false;
    if (!apply(g_lite, g_building_lite_world_matrix_set_addr, reinterpret_cast<void*>(&LiteScaleStub))) {
        restore(g_building);
        return false;
    }
    g_on = true;
    return true;
}

void remove_building_scale() {
    if (!g_on) return;
    restore(g_lite);
    restore(g_building);
    g_on = false;
}
