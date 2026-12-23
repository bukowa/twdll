// Boxes of far-distance unit sprites ("imposters") per skeleton (twdll.battle.SetImposterBox).
//
// IMPOSTER_SCENE_NODE's generator (fn 0x119137e0, vtable slot at 0x11cd0d2c) draws each animated model
// from 8 sides into cells of a shared 1024 px texture. It never measures an animated model: at
// 0x119148a9 it takes one of three constant boxes by the sprite's type (unit, mount, elephant), fits the
// cell to it, and later draws the sprite with the box's bottom on the ground. Nothing clips a model to
// its cell. The boxes are measured from the skeleton's first bone, whose height the animation loader
// subtracts (AF_SUBTRACT_REFERENCE_ROOT_TRANSLATION, 0x1167ec0d), and assume that bone is the hips
// (1.40 m for horse_r2, 2.65 m for elephant). A skeleton whose first bone is on the ground is drawn with
// its feet in the middle of the cell, so its sprite floats; a model larger than the box is drawn over
// the neighbouring cells, so sprites show pieces of other sides and frames.
//
// The hook sits where the three branches meet (0x11914adf), with the chosen box in the generator's
// frame. For a skeleton that has a box here it writes that box instead, moved from "above the ground" to
// "above the first bone" with the height of that bone in the skeleton's reference pose. Every other
// model keeps the game's box.
//
// The sprite camera's depth range starts only 5 m in front of the model's origin (z = (z + 5) / 1005),
// which cuts the front off a longer model. While any box is set the range starts at 25 m.
#include "../common/tw.h"
#include "../common/log.h"
#include "game_api.h"
#include "tw_types.h"
#include <MinHook.h>

#include <windows.h>
#include <cstdint>
#include <cstring>

using twdll::TW_Animation;
using twdll::TW_AnimationReferencePose;
using twdll::TW_ImposterEntry;
using twdll::TW_ImposterGeneratorFrame;

namespace {
// The replaced instruction (cmp dword ptr [esp+0x78], 0) in IMPOSTER_BOX_CHOSEN_SIG.
constexpr size_t kHookOffset = 0x0B;
// The two operands in IMPOSTER_DEPTH_RANGE_SIG: 1 / depth and near / depth.
constexpr size_t kDepthScaleOffset = 0x07;
constexpr size_t kDepthNearOffset  = 0x33;
constexpr uint32_t kGameDepth[2] = {0x3A826B7F, 0x3BA3065F};   // 1/1005 and 5/1005 as the game rounds them
constexpr float    kWideDepth[2] = {1.0f / 1025.0f, 25.0f / 1025.0f};

constexpr int kMaxBoxes = 32;

struct SkeletonBox {
    char  skeleton[64];
    float half_size;
    float bottom;
    float top;
    bool  logged;
};
SkeletonBox g_boxes[kMaxBoxes];
int         g_box_count = 0;

void*     g_resume = nullptr;   // MinHook's trampoline: the replaced instruction, then the game's code
uintptr_t g_hooked = 0;
bool      g_depth_patched = false;

SkeletonBox* find_box(const char* skeleton, size_t length) {
    for (int i = 0; i < g_box_count; ++i) {
        if (strlen(g_boxes[i].skeleton) == length && memcmp(g_boxes[i].skeleton, skeleton, length) == 0)
            return &g_boxes[i];
    }
    return nullptr;
}

void __cdecl choose_box(TW_ImposterGeneratorFrame* frame, const TW_ImposterEntry* entry, const TW_Animation* animation) {
    if (!entry->m_variant || !animation || !animation->m_reference_pose) return;   // no variant: measured by the game
    const TW_AnimationReferencePose* pose = animation->m_reference_pose;
    if (!pose->m_skeleton_name.m_data || !pose->m_key_frame) return;
    SkeletonBox* box = find_box(pose->m_skeleton_name.m_data, pose->m_skeleton_name.m_len);
    if (!box) return;

    const float ground = -pose->m_key_frame->m_root_translation[1];
    if (!box->logged) {
        box->logged = true;
        Log("[twdll] SetImposterBox: %s (type %d): height %.2f..%.2f -> %.2f..%.2f, half size %.2f -> %.2f",
            box->skeleton, entry->m_type, frame->m_min_y, frame->m_max_y, ground + box->bottom, ground + box->top,
            frame->m_max_x, box->half_size);
    }
    frame->m_min_x = -box->half_size;
    frame->m_max_x = box->half_size;
    frame->m_min_y = ground + box->bottom;
    frame->m_max_y = ground + box->top;
    frame->m_min_z = -box->half_size;
    frame->m_max_z = box->half_size;
}

// ESI = the IMPOSTER_ENTRY, EDI = the ANIMATION, ESP = the generator's frame.
__declspec(naked) void ImposterBoxStub() {
    __asm {
        pushfd
        pushad
        mov eax, esp
        add eax, 0x24                       // the frame: before pushfd (4) and pushad (0x20)
        sub esp, 0x80
        movups [esp], xmm0
        movups [esp + 0x10], xmm1
        movups [esp + 0x20], xmm2
        movups [esp + 0x30], xmm3
        movups [esp + 0x40], xmm4
        movups [esp + 0x50], xmm5
        movups [esp + 0x60], xmm6
        movups [esp + 0x70], xmm7
        push edi
        push esi
        push eax
        cld
        call choose_box
        add esp, 0x0C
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
        jmp dword ptr [g_resume]
    }
}

bool write_depth_range(const void* from, const void* to) {   // two 32-bit values each
    uint8_t* site = reinterpret_cast<uint8_t*>(g_imposter_depth_range_addr);
    const uint8_t* old_values = static_cast<const uint8_t*>(from);
    const uint8_t* new_values = static_cast<const uint8_t*>(to);
    if (memcmp(site + kDepthScaleOffset, old_values, 4) != 0 || memcmp(site + kDepthNearOffset, old_values + 4, 4) != 0) {
        Log("[twdll] SetImposterBox: unexpected depth range constants - not patched");
        return false;
    }
    const size_t length = kDepthNearOffset + 4;
    DWORD old_protect = 0;
    if (!VirtualProtect(site, length, PAGE_EXECUTE_READWRITE, &old_protect)) {
        Log("[twdll] SetImposterBox: VirtualProtect failed (%lu)", GetLastError());
        return false;
    }
    memcpy(site + kDepthScaleOffset, new_values, 4);
    memcpy(site + kDepthNearOffset, new_values + 4, 4);
    VirtualProtect(site, length, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), site, length);
    return true;
}

bool install_hook() {
    if (g_hooked) return true;
    void* target = reinterpret_cast<void*>(g_imposter_box_chosen_addr + kHookOffset);
    MH_STATUS mhs = MH_CreateHook(target, reinterpret_cast<void*>(&ImposterBoxStub), &g_resume);
    if (mhs != MH_OK) {
        Log("[twdll] MH_CreateHook (imposter box) failed (%d)", mhs);
        return false;
    }
    mhs = MH_EnableHook(target);
    if (mhs != MH_OK) {
        Log("[twdll] MH_EnableHook (imposter box) failed (%d)", mhs);
        MH_RemoveHook(target);
        return false;
    }
    g_hooked = reinterpret_cast<uintptr_t>(target);
    g_depth_patched = write_depth_range(kGameDepth, kWideDepth);   // without it only long models lose their front
    return true;
}
} // namespace

bool imposter_boxes_available() {
    return g_imposter_box_chosen_addr != 0 && g_imposter_depth_range_addr != 0;
}

void remove_imposter_boxes() {
    g_box_count = 0;
    if (!g_hooked) return;
    MH_DisableHook(reinterpret_cast<void*>(g_hooked));
    MH_RemoveHook(reinterpret_cast<void*>(g_hooked));
    g_hooked = 0;
    if (g_depth_patched) {
        write_depth_range(kWideDepth, kGameDepth);
        g_depth_patched = false;
    }
}

void clear_imposter_box(const char* skeleton) {
    SkeletonBox* box = find_box(skeleton, strlen(skeleton));
    if (!box) return;
    *box = g_boxes[--g_box_count];
    if (g_box_count == 0) remove_imposter_boxes();
}

bool set_imposter_box(const char* skeleton, float half_size, float bottom, float top) {
    const size_t length = strlen(skeleton);
    SkeletonBox* box = find_box(skeleton, length);
    if (!box) {
        if (g_box_count >= kMaxBoxes || length == 0 || length >= sizeof(g_boxes[0].skeleton)) {
            Log("[twdll] SetImposterBox: no room for '%s' (at most %d skeletons)", skeleton, kMaxBoxes);
            return false;
        }
        box = &g_boxes[g_box_count];
        memcpy(box->skeleton, skeleton, length + 1);
    }
    box->half_size = half_size;
    box->bottom    = bottom;
    box->top       = top;
    box->logged    = false;
    if (box == &g_boxes[g_box_count]) ++g_box_count;
    if (install_hook()) return true;
    remove_imposter_boxes();
    return false;
}
